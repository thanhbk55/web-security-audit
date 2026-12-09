// DNS evidence: address resolution, zone apex, name servers, DNSSEC, CAA.

import net from 'node:net';
import { dsDigest, normalizeName } from '../net/dns-client.mjs';
import { classifyIp } from '../net/guard.mjs';
import { mapLimit } from '../util.mjs';

/** Parent names of `host` from the host itself up to (not including) the TLD. */
export function ancestors(host) {
  const labels = normalizeName(host).split('.');
  const names = [];
  for (let i = 0; i < labels.length - 1 && names.length < 8; i++) names.push(labels.slice(i).join('.'));
  return names;
}

/**
 * Lookup that survives DNSSEC validation failures: when a validating
 * resolver answers SERVFAIL, retry with Checking Disabled. A query that only
 * succeeds with CD set is strong evidence of a broken DNSSEC chain.
 */
export async function robustLookup(resolver, name, type) {
  const normal = await resolver.lookup(name, type);
  if (normal.status !== 'error' || normal.reason !== 'servfail') return normal;
  // One SERVFAIL can be a hiccup. Ask again before drawing any conclusion.
  const again = await resolver.lookup(name, type, { fresh: true });
  if (again.status !== 'error' || again.reason !== 'servfail') return again;
  const unchecked = await resolver.lookup(name, type, { cd: true });
  if (unchecked.status === 'error') return normal;
  return { ...unchecked, cdOnly: true };
}

export async function findApex(resolver, host) {
  let sawCdOnly = false;
  for (const candidate of ancestors(host)) {
    const res = await robustLookup(resolver, candidate, 'SOA');
    if (res.cdOnly) sawCdOnly = true;
    // The apex is the first name that itself owns an SOA record (a name
    // reached through a CNAME does not count).
    if (res.status === 'found' && res.cnames.length === 0) {
      return { name: candidate, method: 'soa', soa: res.records[0], ad: res.ad, cdOnly: sawCdOnly, observedAt: res.observedAt };
    }
  }
  const labels = normalizeName(host).split('.');
  return { name: labels.slice(-2).join('.'), method: 'fallback', soa: null, ad: false, cdOnly: sawCdOnly, observedAt: new Date().toISOString() };
}

async function checkNameServers(resolver, apex, nsHosts, { allowPrivate }) {
  return mapLimit(nsHosts.slice(0, 6), 3, async (ns) => {
    const entry = { ns, address: null, status: 'error', serial: null, authoritative: null, detail: null };
    const a = await resolver.lookup(ns, 'A');
    const address = a.records[0]?.address ?? (await resolver.lookup(ns, 'AAAA')).records[0]?.address;
    if (!address) {
      entry.detail = 'name server has no address record';
      entry.status = 'unresolvable';
      return entry;
    }
    entry.address = address;
    if (!classifyIp(address).public && !allowPrivate) {
      entry.status = 'skipped';
      entry.detail = 'name server address is not public';
      return entry;
    }
    try {
      const reply = await resolver.query(apex, 'SOA', { servers: [{ address, port: resolver.authoritativePort ?? 53 }], rd: false });
      const soa = reply.answers.find((r) => r.type === 'SOA');
      entry.authoritative = reply.flags.aa;
      if (reply.rcodeName === 'NOERROR' && soa) {
        entry.status = 'ok';
        entry.serial = soa.serial;
      } else {
        entry.status = 'no-answer';
        entry.detail = reply.rcodeName;
      }
    } catch (err) {
      entry.status = 'unreachable';
      entry.detail = err.code ?? 'error';
    }
    return entry;
  });
}

async function collectDnssec(resolver, apex, now) {
  const [ds, dnskey, root] = await Promise.all([
    robustLookup(resolver, apex, 'DS'),
    resolver.lookup(apex, 'DNSKEY', { cd: true }),
    resolver.lookup('.', 'SOA'),
  ]);
  const out = {
    observedAt: ds.observedAt,
    dsStatus: ds.status,
    dnskeyStatus: dnskey.status,
    ds: ds.records.map(({ keyTag, algorithm, digestType, digest }) => ({ keyTag, algorithm, digestType, digest: `${digest.slice(0, 16)}…` })),
    dnskeys: dnskey.records.map(({ flags, algorithm, keyTag, sep }) => ({ flags, algorithm, keyTag, sep })),
    // A resolver that sets AD for the signed root zone performs validation.
    resolverValidates: root.status === 'found' ? root.ad === true : null,
    dsMatchesDnskey: null,
    expiredSignatures: false,
  };
  if (ds.status === 'found' && dnskey.status === 'found') {
    out.dsMatchesDnskey = ds.records.some((d) =>
      dnskey.records.some((k) => {
        if (k.keyTag !== d.keyTag || k.algorithm !== d.algorithm) return false;
        const digest = dsDigest(apex, k.rdata, d.digestType);
        return digest === null ? true : digest === d.digest;
      }),
    );
  }
  const nowSeconds = Math.floor(now.getTime() / 1000);
  if (dnskey.rrsigs?.length) out.expiredSignatures = dnskey.rrsigs.every((s) => s.expiration < nowSeconds);
  return out;
}

async function collectCaa(resolver, host, apex) {
  const out = { status: 'missing', at: null, records: [], observedAt: new Date().toISOString() };
  const names = ancestors(host);
  const stopAt = names.indexOf(apex);
  for (const name of stopAt >= 0 ? names.slice(0, stopAt + 1) : names.slice(0, 1).concat(apex)) {
    const res = await resolver.lookup(name, 'CAA');
    out.observedAt = res.observedAt;
    if (res.status === 'error') {
      return { ...out, status: 'error', detail: res.reason };
    }
    if (res.status === 'found') {
      return {
        ...out,
        status: 'found',
        at: name,
        records: res.records.slice(0, 20).map(({ flags, tag, value }) => ({ flags, tag, value: value.slice(0, 200) })),
      };
    }
  }
  return out;
}

export async function collectDns(target, ctx) {
  const { resolver, guard } = ctx;
  const out = {
    observedAt: new Date().toISOString(),
    resolverServers: resolver.servers.map((s) => s.address),
    host: { status: 'ok', addresses: [], cnames: [], detail: null },
    apex: null,
    ns: { status: 'unknown', records: [] },
    nsChecks: [],
    dnssec: null,
    caa: null,
    validationFailure: false,
  };
  try {
    const pinned = await guard.resolve(target.host);
    out.host.addresses = pinned.addresses.map((a) => a.address);
    out.host.cnames = pinned.cnames;
  } catch (err) {
    out.host.status = err.code === 'blocked-address' ? 'blocked' : err.dnsStatus === 'nxdomain' ? 'nxdomain' : err.dnsStatus === 'error' ? 'error' : 'no-address';
    out.host.detail = err.message;
    out.host.cnames = err.cnames ?? [];
    if (err.address) out.host.addresses = [err.address];
  }
  if (target.isIp || net.isIP(target.host)) return out;

  if (out.host.status === 'error') {
    // Distinguish "resolver is broken" from "DNSSEC validation fails".
    const probe = await robustLookup(resolver, target.host, 'A');
    if (probe.cdOnly) out.validationFailure = true;
  }

  out.apex = await findApex(resolver, target.host);
  if (out.apex.cdOnly) out.validationFailure = true;
  // Without a confirmed zone apex, zone-level lookups would be aimed at a guess.
  if (out.apex.method !== 'soa') return out;
  const apex = out.apex.name;

  const [ns, dnssec, caa] = await Promise.all([
    robustLookup(resolver, apex, 'NS'),
    collectDnssec(resolver, apex, ctx.now()),
    collectCaa(resolver, target.host, apex),
  ]);
  out.ns = { status: ns.status, records: ns.records.map((r) => r.target).sort(), observedAt: ns.observedAt };
  out.dnssec = dnssec;
  out.caa = caa;
  if (ns.status === 'found' && ctx.options.nsChecks !== false) {
    out.nsChecks = await checkNameServers(resolver, apex, out.ns.records, { allowPrivate: ctx.options.allowPrivate });
  }
  return out;
}
