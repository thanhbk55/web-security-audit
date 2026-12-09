// Rules: e-mail authentication published in DNS (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT).

import { SPF_LOOKUP_LIMIT, SPF_VOID_LIMIT } from '../parse/mail.mjs';
import { E, unverified, notApplicable, zoneGate } from './helpers.mjs';

function emailGate(ev) {
  const gate = zoneGate(ev);
  if (gate) return gate;
  if (!ev.email) return unverified('not_collected');
  return null;
}

export default [
  {
    id: 'email.mx',
    category: 'email',
    refs: ['rfc5321', 'rfc7505'],
    run(ev) {
      const gate = emailGate(ev);
      if (gate) return gate;
      const mx = ev.email.mx;
      const domain = ev.email.domain;
      const observedAt = mx.observedAt;
      if (mx.status === 'error') return { ...unverified('dns_error', { domain }), observedAt };
      if (mx.status !== 'found') return { status: 'info', variant: 'none', params: { domain }, evidence: [E(`MX ${domain}`, 'no MX record')], observedAt };
      const evidence = mx.records.slice(0, 6).map((r) => E(`MX ${domain}`, `${r.preference} ${r.exchange || '.'}`));
      if (mx.nullMx) return { status: 'info', variant: 'null_mx', params: { domain }, evidence, observedAt };
      if (mx.unresolvable.length) {
        return { status: 'issue', severity: 'medium', variant: 'unresolvable', params: { hosts: mx.unresolvable.join(', ') }, evidence, observedAt };
      }
      return { status: 'info', variant: mx.provider ? 'found_provider' : 'found', params: { domain, count: mx.records.length, provider: mx.provider?.name ?? '' }, evidence, observedAt };
    },
  },
  {
    id: 'email.spf',
    category: 'email',
    refs: ['rfc7208', 'google-sender', 'yahoo-sender'],
    run(ev, ctx) {
      const gate = emailGate(ev);
      if (gate) return gate;
      const spf = ev.email.spf;
      const domain = ev.email.domain;
      const observedAt = spf.observedAt;
      if (spf.status === 'error') return { ...unverified('dns_error', { domain }), observedAt };
      if (spf.status === 'multiple') {
        return { status: 'issue', severity: 'high', variant: 'multiple', params: { count: spf.records.length }, evidence: spf.records.slice(0, 4).map((r) => E(`TXT ${domain}`, r)), observedAt };
      }
      if (spf.status === 'missing') {
        const evidence = [E(`TXT ${domain}`, 'no record starting with v=spf1')];
        if (ctx.flags.hasMx) return { status: 'risk', severity: 'medium', variant: 'missing', params: { domain }, evidence, observedAt };
        return { status: 'recommendation', severity: 'low', variant: 'missing_no_mail', params: { domain }, evidence, observedAt };
      }
      const evidence = [E(`TXT ${domain}`, spf.record), E('DNS lookups needed to evaluate', `${spf.lookups} (limit ${SPF_LOOKUP_LIMIT})`)];
      const base = { evidence, observedAt };
      const all = spf.effectiveAll;
      if (all === '+') return { status: 'issue', severity: 'high', variant: 'allow_all', ...base };
      const syntax = spf.errors.filter((e) => !/has no SPF record|loop/.test(e));
      if (syntax.length) return { status: 'issue', severity: 'medium', variant: 'syntax', params: { detail: syntax.slice(0, 3).join('; ') }, ...base };
      if (spf.lookupLimitExceeded) return { status: 'issue', severity: 'medium', variant: 'too_many_lookups', params: { lookups: spf.lookups, limit: SPF_LOOKUP_LIMIT }, ...base };
      if (spf.voidLookups > SPF_VOID_LIMIT) return { status: 'issue', severity: 'low', variant: 'void_lookups', params: { count: spf.voidLookups }, ...base };
      if (all === null || all === '?') return { status: 'recommendation', severity: 'low', variant: 'neutral', ...base };
      if (spf.parsed?.usesPtr) return { status: 'recommendation', severity: 'low', variant: 'ptr', ...base };
      return { status: 'pass', variant: all === '-' ? 'ok_hardfail' : 'ok_softfail', params: { lookups: spf.lookups }, ...base };
    },
  },
  {
    id: 'email.dmarc',
    category: 'email',
    refs: ['rfc9989', 'google-sender', 'jp-dmarc-request'],
    run(ev, ctx) {
      const gate = emailGate(ev);
      if (gate) return gate;
      const dmarc = ev.email.dmarc;
      const domain = ev.email.domain;
      const observedAt = dmarc.observedAt;
      if (dmarc.status === 'error') return { ...unverified('dns_error', { domain }), observedAt };
      if (dmarc.status === 'missing') {
        return { status: 'risk', severity: 'medium', variant: 'missing', params: { domain }, evidence: [E(`TXT _dmarc.${domain}`, 'no DMARC record (parent domains were also checked)')], observedAt };
      }
      if (dmarc.status === 'multiple') {
        return { status: 'issue', severity: 'medium', variant: 'multiple', params: { count: dmarc.records.length }, evidence: dmarc.records.slice(0, 3).map((r) => E(`TXT ${dmarc.at}`, r)), observedAt };
      }
      const p = dmarc.parsed;
      const evidence = [E(`TXT ${dmarc.at}`, dmarc.record)];
      const base = { evidence, observedAt };
      if (!p.valid) return { status: 'issue', severity: 'medium', variant: 'invalid', params: { detail: p.errors.slice(0, 3).join('; ') }, ...base };
      const params = { policy: p.policy, at: dmarc.at, inherited: dmarc.inherited };
      if (p.policy === 'none') return { status: 'recommendation', severity: 'medium', variant: p.rua.length ? 'monitoring' : 'monitoring_no_reports', params, ...base };
      if (p.pct !== null && p.pct < 100) return { status: 'recommendation', severity: 'low', variant: 'partial', params: { ...params, pct: p.pct }, ...base };
      if (p.testing) return { status: 'recommendation', severity: 'low', variant: 'testing', params, ...base };
      if (p.subdomainPolicy === 'none') return { status: 'recommendation', severity: 'low', variant: 'weak_subdomains', params, ...base };
      const unauthorized = dmarc.externalReports.filter((r) => r.authorized === false).map((r) => r.host);
      if (unauthorized.length) return { status: 'issue', severity: 'low', variant: 'reports_not_authorized', params: { ...params, hosts: unauthorized.join(', ') }, ...base };
      if (!p.rua.length && ctx.flags.hasMx) return { status: 'recommendation', severity: 'low', variant: 'no_reports', params, ...base };
      return { status: 'pass', variant: dmarc.inherited ? 'ok_inherited' : 'ok', params, ...base };
    },
  },
  {
    id: 'email.dkim',
    category: 'email',
    refs: ['rfc6376', 'rfc8301', 'google-sender'],
    run(ev, ctx) {
      const gate = emailGate(ev);
      if (gate) return gate;
      const dkim = ev.email.dkim;
      const domain = ev.email.domain;
      const observedAt = dkim.observedAt;
      const sendsMail = ctx.flags.hasMx || ev.email.spf.status === 'found';
      if (dkim.status === 'error') return { ...unverified('dns_error', { domain }), observedAt };
      if (dkim.status === 'none-published') {
        const evidence = [E(`_domainkey.${domain}`, 'NXDOMAIN (no DKIM selector can exist below this name)')];
        if (!sendsMail) return { ...notApplicable('no_mail', { domain }, evidence), observedAt };
        return { status: 'recommendation', severity: 'low', variant: 'none_published', params: { domain }, evidence, observedAt };
      }
      if (dkim.status === 'wildcard') {
        const evidence = [E(`*._domainkey.${domain}`, dkim.wildcardRevoked ? 'wildcard record with an empty key (p=)' : 'wildcard record answers for every selector')];
        if (dkim.wildcardRevoked) return { status: 'info', variant: 'wildcard_revoked', params: { domain }, evidence, observedAt };
        return { ...unverified('wildcard', { domain }), evidence, observedAt };
      }
      if (dkim.status !== 'found') {
        return {
          ...unverified('selector_unknown', { tried: dkim.selectorsTried.length, domain }),
          evidence: [E('Selectors tried', dkim.selectorsTried.slice(0, 40).join(', '))],
          observedAt,
        };
      }
      const active = dkim.keys.filter((k) => !k.revoked && k.valid);
      const evidence = dkim.keys.slice(0, 6).map((k) =>
        E(`${k.selector}._domainkey.${domain}`, k.revoked ? 'revoked key (empty p=)' : `${k.keyType.toUpperCase()}${k.keyBits ? ` ${k.keyBits} bits` : ''}${k.testing ? ', testing flag (t=y)' : ''}`),
      );
      const params = { selectors: dkim.keys.map((k) => k.selector).join(', ') };
      if (!active.length) return { status: 'info', variant: 'revoked_only', params, evidence, observedAt };
      const rsa = active.filter((k) => k.keyType === 'rsa' && k.keyBits);
      const weakest = rsa.length ? Math.min(...rsa.map((k) => k.keyBits)) : null;
      if (weakest !== null && weakest < 1024) return { status: 'issue', severity: 'medium', variant: 'weak_key', params: { ...params, bits: weakest }, evidence, observedAt };
      if (weakest !== null && weakest < 2048) return { status: 'recommendation', severity: 'low', variant: 'short_key', params: { ...params, bits: weakest }, evidence, observedAt };
      return { status: 'pass', variant: 'ok', params, evidence, observedAt };
    },
  },
  {
    id: 'email.mta-sts',
    category: 'email',
    refs: ['rfc8461'],
    run(ev, ctx) {
      const gate = emailGate(ev);
      if (gate) return gate;
      const sts = ev.email.mtaSts;
      const domain = ev.email.domain;
      const observedAt = sts.observedAt;
      if (!ctx.flags.hasMx) return notApplicable('no_mail', { domain });
      if (sts.status === 'error') return { ...unverified('dns_error', { domain }), observedAt };
      if (sts.status === 'missing') return { status: 'recommendation', severity: 'low', variant: 'missing', params: { domain }, evidence: [E(`TXT _mta-sts.${domain}`, 'no record')], observedAt };
      const evidence = [E(`TXT _mta-sts.${domain}`, sts.record)];
      if (sts.policy) evidence.push(E('Policy file', `mode: ${sts.policy.mode}; max_age: ${sts.policy.maxAge}; mx: ${sts.policy.mx.join(', ')}`));
      if (sts.status === 'fetch-error') return { ...unverified('fetch_error', { detail: sts.policyError ?? '' }), evidence, observedAt };
      if (sts.status === 'invalid') return { status: 'issue', severity: 'medium', variant: 'invalid', params: { detail: sts.policyError ?? '' }, evidence, observedAt };
      if (sts.policy?.mode === 'enforce') return { status: 'pass', variant: 'ok', evidence, observedAt };
      return { status: 'recommendation', severity: 'low', variant: 'not_enforcing', params: { mode: sts.policy?.mode ?? 'unknown' }, evidence, observedAt };
    },
  },
  {
    id: 'email.tls-rpt',
    category: 'email',
    refs: ['rfc8460'],
    run(ev, ctx) {
      const gate = emailGate(ev);
      if (gate) return gate;
      const rpt = ev.email.tlsRpt;
      const domain = ev.email.domain;
      const observedAt = rpt.observedAt;
      if (!ctx.flags.hasMx) return notApplicable('no_mail', { domain });
      if (rpt.status === 'error') return { ...unverified('dns_error', { domain }), observedAt };
      if (rpt.status === 'missing') {
        const evidence = [E(`TXT _smtp._tls.${domain}`, 'no record')];
        // Reports only carry information once MTA-STS (or DANE) is deployed.
        if (['found', 'invalid', 'fetch-error'].includes(ev.email.mtaSts.status)) {
          return { status: 'recommendation', severity: 'low', variant: 'missing', params: { domain }, evidence, observedAt };
        }
        return { status: 'info', variant: 'optional', params: { domain }, evidence, observedAt };
      }
      const evidence = [E(`TXT _smtp._tls.${domain}`, rpt.record)];
      if (rpt.status === 'invalid') return { status: 'issue', severity: 'low', variant: 'invalid', evidence, observedAt };
      return { status: 'pass', variant: 'ok', evidence, observedAt };
    },
  },
];
