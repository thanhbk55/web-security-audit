// E-mail authentication evidence, gathered from DNS (plus the one HTTPS
// fetch MTA-STS requires). No SMTP connections are made.

import { evaluateSpf, parseDmarc, parseDkim, parseTagList, parseMtaStsPolicy, mxMatchesPolicy } from '../parse/mail.mjs';
import { fetchChain, decodeBody } from '../net/http-client.mjs';
import { normalizeName } from '../net/dns-client.mjs';
import { COMMON_DKIM_SELECTORS, MAIL_PROVIDERS } from '../data/signatures.mjs';
import { clip, mapLimit, uniq } from '../util.mjs';

const txtValues = (res, test) => res.records.map((r) => r.text).filter((t) => test.test(t));

async function collectMx(resolver, domain) {
  const res = await resolver.lookup(domain, 'MX');
  const out = { status: res.status, records: [], nullMx: false, provider: null, unresolvable: [], observedAt: res.observedAt };
  if (res.status !== 'found') return out;
  out.records = res.records
    .map((r) => ({ preference: r.preference, exchange: r.exchange }))
    .sort((a, b) => a.preference - b.preference)
    .slice(0, 20);
  out.nullMx = out.records.length === 1 && out.records[0].exchange === '';
  if (out.nullMx) return out;
  const provider = MAIL_PROVIDERS.find((p) => out.records.some((r) => p.mx.test(r.exchange)));
  if (provider) out.provider = { id: provider.id, name: provider.name, spfInclude: provider.spf };
  await mapLimit(out.records.slice(0, 5), 3, async (mx) => {
    const a = await resolver.lookup(mx.exchange, 'A');
    if (a.status === 'found') return;
    const aaaa = await resolver.lookup(mx.exchange, 'AAAA');
    // Only "both lookups answered, neither has an address" proves the target does not resolve.
    if (aaaa.status !== 'found' && a.status !== 'error' && aaaa.status !== 'error') out.unresolvable.push(mx.exchange);
  });
  return out;
}

/** DMARC policy discovery: the domain itself, then its parents (DNS tree walk). */
async function collectDmarc(resolver, domain) {
  const labels = normalizeName(domain).split('.');
  const out = { status: 'missing', at: null, inherited: false, record: null, records: [], parsed: null, externalReports: [], observedAt: null };
  for (let i = 0; i < labels.length - 1 && i < 6; i++) {
    const name = `_dmarc.${labels.slice(i).join('.')}`;
    const res = await resolver.lookup(name, 'TXT');
    out.observedAt = res.observedAt;
    if (res.status === 'error') {
      if (i === 0) return { ...out, status: 'error', detail: res.reason };
      break;
    }
    const records = txtValues(res, /^v\s*=\s*DMARC1\b/i);
    if (records.length === 0) continue;
    out.at = name;
    out.inherited = i > 0;
    out.records = records.map((r) => clip(r, 600));
    if (records.length > 1) {
      out.status = 'multiple';
      return out;
    }
    out.status = 'found';
    out.record = clip(records[0], 600);
    const { raw: _raw, ...parsed } = parseDmarc(records[0]);
    out.parsed = { ...parsed, rua: parsed.rua.map((u) => clip(u, 200)), ruf: parsed.ruf.map((u) => clip(u, 200)), errors: parsed.errors.map((e) => clip(e, 160)) };
    break;
  }
  if (out.parsed) {
    // Reports sent to another organisation only arrive if that organisation authorises them.
    const policyDomain = out.at.replace(/^_dmarc\./, '');
    const related = (host) => host === policyDomain || host.endsWith(`.${policyDomain}`) || policyDomain.endsWith(`.${host}`);
    const externals = uniq(
      out.parsed.rua
        .map((uri) => /^mailto:[^@]+@([^?!,\s]+)/i.exec(uri)?.[1]?.toLowerCase())
        .filter((host) => host && !related(host)),
    ).slice(0, 3);
    for (const host of externals) {
      const res = await resolver.lookup(`${policyDomain}._report._dmarc.${host}`, 'TXT');
      const wildcard = res.status === 'found' ? res : await resolver.lookup(`*._report._dmarc.${host}`, 'TXT');
      out.externalReports.push({
        host,
        authorized: wildcard.status === 'error' ? null : txtValues(wildcard, /^v\s*=\s*DMARC1\b/i).length > 0,
      });
    }
  }
  return out;
}

async function collectDkim(resolver, domain, selectors, provider) {
  const out = { status: 'unknown', subtree: null, selectorsTried: [], keys: [], userSupplied: selectors.length > 0, observedAt: new Date().toISOString() };
  // NXDOMAIN for _domainkey means no name exists beneath it (RFC 8020).
  const subtree = await resolver.lookup(`_domainkey.${domain}`, 'TXT');
  out.subtree = subtree.status;
  out.observedAt = subtree.observedAt;
  const providerSelectors = MAIL_PROVIDERS.find((p) => p.id === provider?.id)?.selectors ?? [];
  const candidates = uniq([...selectors, ...providerSelectors, ...COMMON_DKIM_SELECTORS]).slice(0, 40);
  if (subtree.status === 'nxdomain' && selectors.length === 0) {
    out.status = 'none-published';
    return out;
  }
  // A wildcard under _domainkey answers for every selector, so probing proves nothing.
  const probe = await resolver.lookup(`wsa-nonexistent-selector._domainkey.${domain}`, 'TXT');
  const wildcard = probe.records.map((r) => r.text).find((t) => /(^|;)\s*p\s*=/.test(t));
  if (wildcard && selectors.length === 0) {
    out.status = 'wildcard';
    out.wildcardRevoked = parseDkim(wildcard).revoked;
    return out;
  }
  out.selectorsTried = candidates;
  let errors = 0;
  await mapLimit(candidates, 5, async (selector) => {
    const res = await resolver.lookup(`${selector}._domainkey.${domain}`, 'TXT');
    if (res.status === 'error') {
      errors += 1;
      return;
    }
    const record = res.records.map((r) => r.text).find((t) => /(^|;)\s*p\s*=/.test(t));
    if (!record) return;
    const parsed = parseDkim(record);
    out.keys.push({
      selector,
      keyType: parsed.keyType,
      keyBits: parsed.keyBits,
      revoked: parsed.revoked,
      testing: parsed.testing,
      valid: parsed.valid,
      viaCname: res.cnames.length > 0 ? res.cnames.at(-1).to : null,
    });
  });
  out.keys.sort((a, b) => candidates.indexOf(a.selector) - candidates.indexOf(b.selector));
  if (out.keys.length > 0) out.status = 'found';
  else if (errors === candidates.length) out.status = 'error';
  else out.status = 'not-found';
  return out;
}

async function collectMtaSts(resolver, domain, mx, ctx) {
  const res = await resolver.lookup(`_mta-sts.${domain}`, 'TXT');
  const out = { status: 'missing', record: null, id: null, policy: null, policyError: null, mxMismatch: [], observedAt: res.observedAt };
  if (res.status === 'error') return { ...out, status: 'error', detail: res.reason };
  const records = txtValues(res, /^v\s*=\s*STSv1\b/i);
  if (records.length === 0) return out;
  out.record = clip(records[0], 200);
  if (records.length > 1) return { ...out, status: 'invalid', policyError: 'multiple _mta-sts TXT records' };
  out.id = parseTagList(records[0]).tags.id ?? null;
  if (!out.id) return { ...out, status: 'invalid', policyError: 'TXT record has no id' };
  if (ctx.options.offlineHttp) return { ...out, status: 'found' };

  const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
  const fetched = await fetchChain(url, { guard: ctx.guard, maxRedirects: 0, maxBytes: 20_000, timeoutMs: ctx.options.timeoutMs, userAgent: ctx.options.userAgent, ca: ctx.options.ca });
  const final = fetched.final;
  if (fetched.error || !final) {
    const error = fetched.error ?? { code: 'no-response', message: 'no response' };
    // Confirmed faults: the policy host does not exist, or the URL redirects (senders must not follow redirects).
    if (error.code === 'unresolvable' && error.dnsStatus !== 'error') return { ...out, status: 'invalid', policyError: `the policy host mta-sts.${domain} does not resolve` };
    if (error.code === 'too-many-redirects') return { ...out, status: 'invalid', policyError: 'the policy URL answers with a redirect, which sending servers do not follow' };
    // Anything else (timeout, reset, refused) may be specific to where this check runs.
    return { ...out, status: 'fetch-error', policyError: clip(error.message, 120) };
  }
  if (final.status !== 200) return { ...out, status: 'invalid', policyError: `policy file returned HTTP ${final.status}` };
  if (final.tls && !final.tls.authorized) return { ...out, status: 'invalid', policyError: `policy host certificate is not valid (${final.tls.authorizationError})` };
  const policy = parseMtaStsPolicy(decodeBody(final.body, final.headers['content-type']?.[0]));
  out.policy = { mode: policy.mode, maxAge: policy.maxAge, mx: policy.mx.slice(0, 20) };
  if (policy.errors.length) return { ...out, status: 'invalid', policyError: policy.errors.join('; ') };
  if (policy.mode !== 'none') {
    out.mxMismatch = mx.records.map((r) => r.exchange).filter((host) => host && !mxMatchesPolicy(host, policy.mx));
  }
  out.status = out.mxMismatch.length ? 'invalid' : 'found';
  if (out.mxMismatch.length) out.policyError = 'some MX hosts are not covered by the policy';
  return out;
}

async function collectTlsRpt(resolver, domain) {
  const res = await resolver.lookup(`_smtp._tls.${domain}`, 'TXT');
  const out = { status: 'missing', record: null, observedAt: res.observedAt };
  if (res.status === 'error') return { ...out, status: 'error', detail: res.reason };
  const records = txtValues(res, /^v\s*=\s*TLSRPTv1\b/i);
  if (records.length === 0) return out;
  out.record = clip(records[0], 300);
  const rua = parseTagList(records[0]).tags.rua ?? '';
  const valid = records.length === 1 && rua.split(',').every((u) => /^(mailto:[^@\s]+@[^@\s]+|https:\/\/\S+)$/i.test(u.trim()));
  out.status = valid ? 'found' : 'invalid';
  return out;
}

export async function collectEmail(domain, ctx) {
  const { resolver } = ctx;
  const lookup = (name, type) => resolver.lookup(name, type);
  const mx = await collectMx(resolver, domain);
  const [spf, dmarc, dkim, mtaSts, tlsRpt] = await Promise.all([
    evaluateSpf(domain, lookup),
    collectDmarc(resolver, domain),
    collectDkim(resolver, domain, ctx.options.dkimSelectors ?? [], mx.provider),
    collectMtaSts(resolver, domain, mx, ctx),
    collectTlsRpt(resolver, domain),
  ]);
  if (spf.record) spf.record = clip(spf.record, 600);
  spf.records = spf.records.map((r) => clip(r, 600));
  if (spf.parsed) spf.parsed = { all: spf.parsed.all, redirect: spf.parsed.redirect, usesPtr: spf.parsed.usesPtr, termCount: spf.parsed.terms.length };
  spf.errors = spf.errors.slice(0, 10).map((e) => clip(e, 160));
  spf.includes = spf.includes.slice(0, 30).map((entry) => ({ ...entry, domain: clip(entry.domain, 255) }));
  return { domain, observedAt: mx.observedAt, mx, spf, dmarc, dkim, mtaSts, tlsRpt };
}
