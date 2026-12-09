// Rules: DNS configuration and domain registration.

import { daysBetween } from '../util.mjs';
import { E, unverified, notApplicable, zoneGate } from './helpers.mjs';

// RFC 9905 / RFC 9904: SHA-1 based algorithms and other retired ones must not be used.
const WEAK_DNSSEC_ALGORITHMS = new Set([1, 3, 5, 6, 7, 12]);
const ALGORITHM_NAMES = { 5: 'RSASHA1', 7: 'RSASHA1-NSEC3-SHA1', 8: 'RSASHA256', 10: 'RSASHA512', 13: 'ECDSAP256SHA256', 14: 'ECDSAP384SHA384', 15: 'ED25519', 16: 'ED448' };
const algName = (n) => (ALGORITHM_NAMES[n] ? `${ALGORITHM_NAMES[n]} (${n})` : `algorithm ${n}`);

const HOLD_STATUSES = /hold$|^inactive$|^suspended$/;
const DELETION_STATUSES = /redemption|pending ?delete/;
// EPP "transfer prohibited" codes, and JPRS's lock names for .jp domains.
const LOCK_STATUSES = /transfer ?prohibited|transferlocked|agentchangelocked/i;

export default [
  {
    id: 'dns.dangling-cname',
    category: 'dns',
    refs: ['mdn-subdomain-takeover', 'owasp-subdomain-takeover'],
    run(ev) {
      if (ev.target.isIp) return notApplicable('ip_target');
      const host = ev.dns?.host;
      if (!host) return unverified('not_collected');
      const chain = host.cnames.map((c) => E(`CNAME ${c.from}`, c.to));
      if (!host.cnames.length) return { status: 'not_applicable', variant: 'no_cname', observedAt: ev.dns.observedAt };
      if (host.status === 'nxdomain' || host.status === 'no-address') {
        return {
          status: 'issue',
          severity: 'high',
          variant: 'dangling',
          params: { host: ev.target.host, target: host.cnames.at(-1).to },
          evidence: [...chain, E(`Resolving ${host.cnames.at(-1).to}`, host.status === 'nxdomain' ? 'NXDOMAIN' : 'no address record')],
          observedAt: ev.dns.observedAt,
        };
      }
      if (host.status !== 'ok') return { ...unverified('dns_error'), evidence: chain, observedAt: ev.dns.observedAt };
      return { status: 'pass', variant: 'ok', params: { target: host.cnames.at(-1).to }, evidence: chain, observedAt: ev.dns.observedAt };
    },
  },
  {
    id: 'dns.dnssec',
    category: 'dns',
    refs: ['rfc9364', 'rfc9905', 'icann-dnssec', 'jprs-dnssec'],
    run(ev) {
      const gate = zoneGate(ev);
      if (gate) return gate;
      const d = ev.dns?.dnssec;
      const apex = ev.dns?.apex?.name;
      if (!d || !apex) return unverified('not_collected');
      const observedAt = d.observedAt;
      const evidence = [
        E(`DS ${apex}`, d.dsStatus === 'found' ? d.ds.map((r) => `key tag ${r.keyTag}, ${algName(r.algorithm)}, digest type ${r.digestType}`).join(' | ') : d.dsStatus),
        E(`DNSKEY ${apex}`, d.dnskeyStatus === 'found' ? `${d.dnskeys.length} key(s): ${d.dnskeys.map((k) => `${k.keyTag}${k.sep ? ' (KSK)' : ''}`).join(', ')}` : d.dnskeyStatus),
      ];
      const base = { evidence, observedAt, params: { domain: apex } };
      if (ev.dns.validationFailure) {
        // "Fails normally, works with checking disabled" only proves a DNSSEC fault when the resolver validates.
        if (d.resolverValidates === true) return { status: 'issue', severity: 'high', variant: 'validation_fails', ...base };
        return { ...unverified('dns_error', { domain: apex }), evidence, observedAt };
      }
      if (d.dsStatus === 'error') return { ...unverified('dns_error', { domain: apex }), evidence, observedAt };
      if (d.dsStatus !== 'found') {
        if (d.dnskeyStatus === 'found') return { status: 'recommendation', severity: 'low', variant: 'not_delegated', ...base };
        return { status: 'recommendation', severity: 'low', variant: 'unsigned', ...base };
      }
      if (d.dnskeyStatus === 'nodata' || d.dnskeyStatus === 'nxdomain') return { status: 'issue', severity: 'high', variant: 'no_dnskey', ...base };
      if (d.dsMatchesDnskey === false) return { status: 'issue', severity: 'high', variant: 'ds_mismatch', ...base };
      if (d.expiredSignatures) return { status: 'issue', severity: 'high', variant: 'expired_signatures', ...base };
      const weakAlgo = d.ds.every((r) => WEAK_DNSSEC_ALGORITHMS.has(r.algorithm)) || d.ds.every((r) => r.digestType === 1);
      if (weakAlgo) return { status: 'recommendation', severity: 'low', variant: 'weak_algorithm', ...base };
      evidence.push(E('Resolver validation (AD flag)', d.resolverValidates ? (ev.dns.apex.ad ? 'validated' : 'not set for this zone') : 'resolver does not validate'));
      if (d.resolverValidates && ev.dns.apex.ad) return { status: 'pass', variant: 'ok_validated', ...base };
      return { status: 'pass', variant: 'ok_signed', ...base };
    },
  },
  {
    id: 'dns.caa',
    category: 'dns',
    refs: ['rfc8659', 'cabf-br'],
    run(ev) {
      const gate = zoneGate(ev);
      if (gate) return gate;
      const caa = ev.dns?.caa;
      if (!caa) return unverified('not_collected');
      const observedAt = caa.observedAt;
      const domain = ev.dns.apex.name;
      if (caa.status === 'error') return { ...unverified('dns_error', { domain }), observedAt };
      if (caa.status !== 'found') return { status: 'recommendation', severity: 'low', variant: 'missing', params: { domain }, evidence: [E(`CAA ${ev.target.host} … ${domain}`, 'no CAA record')], observedAt };
      const evidence = caa.records.slice(0, 8).map((r) => E(`CAA ${caa.at}`, `${r.flags} ${r.tag} "${r.value}"`));
      const issuers = caa.records.filter((r) => r.tag === 'issue' || r.tag === 'issuewild').map((r) => r.value.split(';')[0].trim() || '(none)');
      return { status: 'pass', variant: 'ok', params: { issuers: [...new Set(issuers)].join(', '), at: caa.at }, evidence, observedAt };
    },
  },
  {
    id: 'dns.nameservers',
    category: 'dns',
    refs: ['rfc2182', 'rfc1912'],
    run(ev) {
      const gate = zoneGate(ev);
      if (gate) return gate;
      const ns = ev.dns?.ns;
      const apex = ev.dns?.apex?.name;
      if (!ns || !apex) return unverified('not_collected');
      const observedAt = ns.observedAt ?? ev.dns.observedAt;
      if (ns.status !== 'found') return { ...unverified('dns_error', { domain: apex }), observedAt };
      const checks = ev.dns.nsChecks ?? [];
      const evidence = [E(`NS ${apex}`, ns.records.join(', '))];
      for (const c of checks) {
        evidence.push(E(`SOA from ${c.ns}`, c.status === 'ok' ? `serial ${c.serial}${c.authoritative ? '' : ' (not authoritative)'}` : `${c.status}${c.detail ? ` (${c.detail})` : ''}`));
      }
      const base = { evidence, observedAt };
      if (ns.records.length < 2) return { status: 'recommendation', severity: 'low', variant: 'single', params: { domain: apex }, ...base };
      const answered = checks.filter((c) => c.status === 'ok');
      const failing = checks.filter((c) => ['unreachable', 'no-answer', 'unresolvable'].includes(c.status) || (c.status === 'ok' && c.authoritative === false));
      if (failing.length && answered.length) {
        return { status: 'risk', severity: failing.length >= checks.length - 1 ? 'medium' : 'low', variant: 'unresponsive', params: { hosts: failing.map((c) => c.ns).join(', ') }, ...base };
      }
      if (failing.length && !answered.length) return { ...unverified('ns_unreachable', { domain: apex }), ...base };
      const serials = new Set(answered.map((c) => c.serial));
      if (serials.size > 1) return { status: 'risk', severity: 'low', variant: 'serial_mismatch', params: { serials: [...serials].join(', ') }, ...base };
      return { status: 'pass', variant: 'ok', params: { count: ns.records.length }, ...base };
    },
  },
  {
    id: 'domain.expiry',
    category: 'dns',
    refs: ['icann-rdap', 'jprs-whois'],
    run(ev, ctx) {
      const gate = zoneGate(ev);
      if (gate) return gate;
      const reg = ev.domain;
      if (!reg) return unverified('not_collected');
      const observedAt = reg.observedAt;
      const evidence = [];
      if (reg.source) evidence.push(E('Source', `${reg.source.toUpperCase()} record for ${reg.domain}`));
      if (reg.registrar) evidence.push(E('Registrar', reg.registrar));
      if (reg.statuses.length) evidence.push(E('Status', reg.statuses.join(', ')));
      const deletion = reg.statuses.find((s) => DELETION_STATUSES.test(s));
      const hold = reg.statuses.find((s) => HOLD_STATUSES.test(s));
      if (deletion) return { status: 'issue', severity: 'critical', variant: 'pending_deletion', params: { domain: reg.domain, state: deletion }, evidence, observedAt };
      if (hold) return { status: 'issue', severity: 'high', variant: 'on_hold', params: { domain: reg.domain, state: hold }, evidence, observedAt };
      if (!reg.expiresAt) {
        return { ...unverified('no_data', { domain: reg.domain, detail: reg.detail ?? '' }), evidence, observedAt };
      }
      const days = daysBetween(ctx.now, reg.expiresAt);
      const date = reg.expiresAt.slice(0, 10);
      evidence.push(E('Expires', reg.expiresAt));
      const params = { domain: reg.domain, days: Math.abs(days), date };
      if (days < 0) return { status: 'issue', severity: 'critical', variant: 'expired', params, evidence, observedAt };
      if (days <= 7) return { status: 'risk', severity: 'high', variant: 'expiring', params, evidence, observedAt };
      if (days <= 30) return { status: 'risk', severity: 'medium', variant: 'expiring', params, evidence, observedAt };
      return { status: 'pass', variant: 'ok', params, evidence, observedAt };
    },
  },
  {
    id: 'domain.lock',
    category: 'dns',
    refs: ['icann-epp-status'],
    run(ev) {
      const gate = zoneGate(ev);
      if (gate) return gate;
      const reg = ev.domain;
      if (!reg) return unverified('not_collected');
      const observedAt = reg.observedAt;
      // Only RDAP reliably lists EPP status codes; WHOIS formats vary too much to conclude "no lock".
      if (reg.source !== 'rdap' || !reg.statuses.length) {
        const locked = reg.statuses.find((s) => LOCK_STATUSES.test(s));
        if (locked) return { status: 'pass', variant: 'ok', params: { domain: reg.domain }, evidence: [E('Status', reg.statuses.join(', '))], observedAt };
        return { ...unverified('no_data', { domain: reg.domain }), observedAt };
      }
      const evidence = [E('Status', reg.statuses.join(', '))];
      if (reg.statuses.some((s) => LOCK_STATUSES.test(s))) return { status: 'pass', variant: 'ok', params: { domain: reg.domain }, evidence, observedAt };
      return { status: 'recommendation', severity: 'low', variant: 'unlocked', params: { domain: reg.domain }, evidence, observedAt };
    },
  },
];
