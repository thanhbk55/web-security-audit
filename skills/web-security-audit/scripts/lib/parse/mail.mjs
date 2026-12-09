// Parsers for e-mail authentication DNS records (SPF, DMARC, DKIM, MTA-STS, TLS-RPT).
// Pure functions; DNS access is injected where a parser needs to follow references.

const SPF_MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
const SPF_LOOKUP_TERMS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);
export const SPF_LOOKUP_LIMIT = 10;
export const SPF_VOID_LIMIT = 2;

/** Parse a single SPF record (RFC 7208). */
export function parseSpf(record) {
  const out = { raw: record, terms: [], redirect: null, all: null, errors: [], usesPtr: false };
  const tokens = String(record).trim().split(/\s+/);
  if (tokens.shift()?.toLowerCase() !== 'v=spf1') {
    out.errors.push('missing v=spf1');
    return out;
  }
  for (const token of tokens) {
    const modifier = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(token);
    if (modifier && !/^[+?~-]?(ip4|ip6|a|mx|include|exists|ptr)[:/]/i.test(token)) {
      const name = modifier[1].toLowerCase();
      if (name === 'redirect') {
        if (out.redirect !== null) out.errors.push('redirect appears more than once');
        out.redirect = modifier[2].toLowerCase();
      }
      continue; // unknown modifiers are ignored by the standard
    }
    const m = /^([+?~-])?([a-z0-9]+)(?:([:/])(.*))?$/i.exec(token);
    if (!m || !SPF_MECHANISMS.has(m[2].toLowerCase())) {
      out.errors.push(`unknown term "${token.slice(0, 60)}"`);
      continue;
    }
    const mechanism = m[2].toLowerCase();
    const qualifier = m[1] ?? '+';
    const value = m[3] === ':' ? m[4] : m[3] === '/' ? `/${m[4]}` : '';
    if ((mechanism === 'include' || mechanism === 'exists') && !value) out.errors.push(`${mechanism} without a domain`);
    if ((mechanism === 'ip4' || mechanism === 'ip6') && !value) out.errors.push(`${mechanism} without an address`);
    if (mechanism === 'ptr') out.usesPtr = true;
    if (mechanism === 'all' && out.all === null) out.all = qualifier;
    out.terms.push({ qualifier, mechanism, value: value.toLowerCase() });
  }
  return out;
}

/**
 * Fetch and evaluate the SPF policy of a domain, following include/redirect
 * the way a receiving mail server does, to count DNS lookups.
 * @param {string} domain
 * @param {(name: string, type: string) => Promise<object>} lookup resolver.lookup-compatible
 */
export async function evaluateSpf(domain, lookup) {
  const result = {
    domain,
    status: 'unknown', // found | missing | multiple | error
    record: null,
    records: [],
    parsed: null,
    lookups: 0,
    voidLookups: 0,
    lookupLimitExceeded: false,
    includes: [],
    errors: [],
    effectiveAll: null,
    observedAt: null,
  };
  const top = await lookup(domain, 'TXT');
  result.observedAt = top.observedAt;
  if (top.status === 'error') {
    result.status = 'error';
    result.errors.push(`TXT lookup failed (${top.reason})`);
    return result;
  }
  const spfRecords = top.records.map((r) => r.text).filter((t) => /^v=spf1(\s|$)/i.test(t));
  result.records = spfRecords;
  if (spfRecords.length === 0) {
    result.status = 'missing';
    return result;
  }
  if (spfRecords.length > 1) {
    result.status = 'multiple';
    return result;
  }
  result.status = 'found';
  result.record = spfRecords[0];
  result.parsed = parseSpf(spfRecords[0]);
  result.errors.push(...result.parsed.errors);

  const visited = new Set([domain]);
  const walk = async (parsed, depth) => {
    for (const term of parsed.terms) {
      if (!SPF_LOOKUP_TERMS.has(term.mechanism)) continue;
      result.lookups += 1;
      if (result.lookups > SPF_LOOKUP_LIMIT + 5 || depth > 10) return; // stop counting well past the limit
      if (term.mechanism !== 'include') continue;
      await follow(term.value, depth, 'include');
    }
    if (parsed.redirect && parsed.all === null) {
      result.lookups += 1;
      if (result.lookups <= SPF_LOOKUP_LIMIT + 5 && depth <= 10) await follow(parsed.redirect, depth, 'redirect');
    }
  };
  const follow = async (name, depth, via) => {
    if (!name || name.includes('%')) return; // macros cannot be evaluated statically
    if (visited.has(name)) {
      result.errors.push(`${via} loop via ${name}`);
      return;
    }
    visited.add(name);
    const res = await lookup(name, 'TXT');
    const records = res.records.map((r) => r.text).filter((t) => /^v=spf1(\s|$)/i.test(t));
    result.includes.push({ domain: name, via, found: records.length === 1 });
    if (res.status === 'nxdomain' || (res.status !== 'error' && records.length === 0)) {
      result.voidLookups += 1;
      result.errors.push(`${via} target ${name} has no SPF record`);
      return;
    }
    if (records.length !== 1) return;
    const parsed = parseSpf(records[0]);
    if (via === 'redirect') result.effectiveAll = parsed.all;
    await walk(parsed, depth + 1);
  };
  await walk(result.parsed, 0);
  if (result.effectiveAll === null) result.effectiveAll = result.parsed.all;
  result.lookupLimitExceeded = result.lookups > SPF_LOOKUP_LIMIT;
  return result;
}

/** Parse a tag=value list as used by DMARC, DKIM, MTA-STS and TLS-RPT records. */
export function parseTagList(record) {
  const tags = {};
  const order = [];
  for (const part of String(record).split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    if (!key) continue;
    order.push(key);
    if (!(key in tags)) tags[key] = part.slice(eq + 1).trim();
  }
  return { tags, order };
}

const DMARC_POLICIES = new Set(['none', 'quarantine', 'reject']);

/** Parse a DMARC record (RFC 7489 and its successor, DMARCbis). */
export function parseDmarc(record) {
  const { tags, order } = parseTagList(record);
  const out = {
    raw: record,
    valid: true,
    errors: [],
    policy: null,
    subdomainPolicy: null,
    nonexistentPolicy: null,
    pct: null,
    testing: null,
    rua: [],
    ruf: [],
    adkim: 'r',
    aspf: 'r',
  };
  if (order[0] !== 'v' || (tags.v ?? '').toUpperCase() !== 'DMARC1') {
    out.valid = false;
    out.errors.push('record must start with v=DMARC1');
    return out;
  }
  const p = (tags.p ?? '').toLowerCase();
  if (DMARC_POLICIES.has(p)) out.policy = p;
  else if (tags.p === undefined) {
    // RFC 9989: a record without p= is processed as p=none.
    out.policy = 'none';
    out.errors.push('p= tag is missing (treated as p=none)');
  } else {
    out.valid = false;
    out.errors.push(`invalid policy p=${tags.p.slice(0, 20)}`);
  }
  const sp = (tags.sp ?? '').toLowerCase();
  if (tags.sp !== undefined) {
    if (DMARC_POLICIES.has(sp)) out.subdomainPolicy = sp;
    else out.errors.push(`invalid sp=${tags.sp.slice(0, 20)}`);
  }
  const np = (tags.np ?? '').toLowerCase();
  if (DMARC_POLICIES.has(np)) out.nonexistentPolicy = np;
  if (tags.pct !== undefined) {
    if (/^\d{1,3}$/.test(tags.pct) && Number(tags.pct) <= 100) out.pct = Number(tags.pct);
    else out.errors.push(`invalid pct=${tags.pct.slice(0, 10)}`);
  }
  if (tags.t !== undefined) out.testing = tags.t.toLowerCase() === 'y';
  const uris = (value) => String(value ?? '').split(',').map((u) => u.trim().replace(/!\d+[kmgt]?$/i, '')).filter(Boolean).slice(0, 10);
  out.rua = uris(tags.rua);
  out.ruf = uris(tags.ruf);
  for (const uri of [...out.rua, ...out.ruf]) {
    if (!/^mailto:[^@\s]+@[^@\s]+$/i.test(uri) && !/^https:\/\//i.test(uri)) out.errors.push(`invalid report URI ${uri.slice(0, 60)}`);
  }
  if (tags.adkim) out.adkim = tags.adkim.toLowerCase() === 's' ? 's' : 'r';
  if (tags.aspf) out.aspf = tags.aspf.toLowerCase() === 's' ? 's' : 'r';
  return out;
}

/** Parse a DKIM key record and estimate the RSA modulus size. */
export function parseDkim(record) {
  const { tags } = parseTagList(record);
  const out = { raw: record, keyType: (tags.k ?? 'rsa').toLowerCase(), revoked: false, testing: /(^|:)y(:|$)/.test(tags.t ?? ''), keyBits: null, valid: true };
  if (tags.v !== undefined && tags.v.toUpperCase() !== 'DKIM1') out.valid = false;
  if (tags.p === undefined) {
    out.valid = false;
    return out;
  }
  const p = tags.p.replace(/\s+/g, '');
  if (p === '') {
    out.revoked = true;
    return out;
  }
  if (!/^[A-Za-z0-9+/]+=*$/.test(p)) {
    out.valid = false;
    return out;
  }
  const der = Buffer.from(p, 'base64');
  if (out.keyType === 'ed25519') out.keyBits = 256;
  else out.keyBits = rsaModulusBits(der);
  return out;
}

// Walk the SubjectPublicKeyInfo DER just far enough to read the RSA modulus length.
function rsaModulusBits(der) {
  try {
    let pos = 0;
    const readLen = () => {
      let len = der[pos++];
      if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n; i++) len = (len << 8) | der[pos++];
      }
      return len;
    };
    const expect = (tag) => {
      if (der[pos++] !== tag) throw new Error('unexpected tag');
      return readLen();
    };
    expect(0x30); // SubjectPublicKeyInfo
    const algLen = expect(0x30); // AlgorithmIdentifier
    pos += algLen;
    expect(0x03); // BIT STRING
    pos += 1; // unused bits
    expect(0x30); // RSAPublicKey
    let modLen = expect(0x02); // modulus INTEGER
    if (der[pos] === 0x00) modLen -= 1;
    return modLen > 0 && modLen < 2048 ? modLen * 8 : null;
  } catch {
    return null;
  }
}

/** MTA-STS policy file (RFC 8461). */
export function parseMtaStsPolicy(text) {
  const out = { version: null, mode: null, maxAge: null, mx: [], errors: [] };
  for (const line of String(text).split(/\r?\n/)) {
    const m = /^\s*([a-z_]+)\s*:\s*(.+?)\s*$/i.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    if (key === 'version') out.version = m[2];
    else if (key === 'mode') out.mode = m[2].toLowerCase();
    else if (key === 'max_age') out.maxAge = /^\d+$/.test(m[2]) ? Number(m[2]) : null;
    else if (key === 'mx') out.mx.push(m[2].toLowerCase().slice(0, 255));
  }
  if (out.version !== 'STSv1') out.errors.push('version must be STSv1');
  if (!['enforce', 'testing', 'none'].includes(out.mode ?? '')) out.errors.push('mode is missing or invalid');
  if (out.maxAge === null) out.errors.push('max_age is missing or invalid');
  if (out.mode !== 'none' && out.mx.length === 0) out.errors.push('no mx patterns listed');
  return out;
}

export function mxMatchesPolicy(mxHost, patterns) {
  const host = mxHost.toLowerCase().replace(/\.$/, '');
  return patterns.some((pattern) => {
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1);
      return host.endsWith(suffix) && !host.slice(0, -suffix.length).includes('.');
    }
    return host === pattern;
  });
}
