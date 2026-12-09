// Rules: HTTPS availability, certificate, protocol versions, redirect, HSTS, mixed content.
//
// A rule is a pure function of the collected evidence. It returns
//   { status, severity?, variant, params?, evidence?, observedAt? }
// and never performs I/O. Texts live in the locale files, keyed by
// `checks[id].variants[variant]`.

import { daysBetween } from '../util.mjs';
import { parseHsts, parseCsp } from '../parse/headers.mjs';
import { E, unverified, httpsGate, tlsGate } from './helpers.mjs';

const SIX_MONTHS = 15_552_000;

const CHAIN_ERRORS = new Set(['UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_GET_ISSUER_CERT']);

function certEvidence(tls) {
  const leaf = tls.chain?.[0];
  if (!leaf) return [];
  return [
    E('Subject', leaf.subject),
    E('Issuer', leaf.issuer),
    E('Valid', `${leaf.validFrom?.slice(0, 10) ?? '?'} → ${leaf.validTo?.slice(0, 10) ?? '?'}`),
    E('Certificates sent by server', tls.chain.length),
  ];
}

export default [
  {
    id: 'tls.https-available',
    category: 'transport',
    refs: ['mdn-tls', 'ipa-secure-website'],
    run(ev) {
      const tls = ev.tls;
      if (tls?.reachable) {
        return {
          status: 'pass',
          variant: 'ok',
          params: { protocol: tls.protocol },
          evidence: [E('Connected to', `${tls.ip} port ${tls.port}`), E('Negotiated', `${tls.protocol}, ${tls.cipher}`)],
          observedAt: tls.observedAt,
        };
      }
      const host = ev.dns?.host;
      if (host?.status === 'blocked') return unverified('blocked', {}, [E('Resolution', host.detail)]);
      if (host && host.status !== 'ok') return unverified('unresolvable', {}, [E('Resolution', host.detail ?? host.status)]);
      const error = tls?.error ? [E('TLS connection', `${tls.error.code}: ${tls.error.message}`)] : [];
      const plain = ev.http?.plain;
      if (plain?.status && !plain.endsOnHttps) {
        return {
          status: 'issue',
          severity: 'critical',
          variant: 'http_only',
          evidence: [...error, E('Plain HTTP', `${plain.finalUrl} answered ${plain.status}`)],
          observedAt: tls?.observedAt,
        };
      }
      return unverified('unreachable', {}, error);
    },
  },
  {
    id: 'tls.cert-trust',
    category: 'transport',
    refs: ['rfc5280', 'mdn-tls'],
    run(ev, ctx) {
      const gate = tlsGate(ev);
      if (gate) return gate;
      const tls = ev.tls;
      const leaf = tls.chain?.[0];
      const base = { evidence: certEvidence(tls), observedAt: tls.observedAt };
      if (tls.authorized) return { status: 'pass', variant: 'ok', params: { issuer: leaf?.issuerOrg ?? '' }, ...base };
      const code = tls.authorizationError ?? 'UNKNOWN';
      // Node reports a name mismatch here once the chain itself has verified;
      // that problem belongs to tls.cert-hostname.
      if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') return { status: 'pass', variant: 'ok', params: { issuer: leaf?.issuerOrg ?? '' }, ...base };
      base.evidence.push(E('Validation result', code));
      const leafExpired = Boolean(leaf?.validTo) && new Date(leaf.validTo) < ctx.now;
      const leafNotYet = Boolean(leaf?.validFrom) && new Date(leaf.validFrom) > ctx.now;
      if ((code === 'CERT_HAS_EXPIRED' && leafExpired) || (code === 'CERT_NOT_YET_VALID' && leafNotYet)) {
        // The validity-date error is the last one the TLS library records, so it hides
        // whatever it found about the chain. The date problem itself is reported by
        // tls.cert-validity; trust can only be judged where the certificate is plainly self-signed.
        if (leaf.selfIssued && tls.chain.length === 1) return { status: 'issue', severity: 'critical', variant: 'self_signed', ...base };
        return { ...unverified('masked_by_dates'), ...base };
      }
      if (code === 'DEPTH_ZERO_SELF_SIGNED_CERT') return { status: 'issue', severity: 'critical', variant: 'self_signed', ...base };
      if (code === 'SELF_SIGNED_CERT_IN_CHAIN') return { status: 'issue', severity: 'critical', variant: 'untrusted_root', ...base };
      if (CHAIN_ERRORS.has(code)) return { status: 'issue', severity: 'high', variant: 'incomplete_chain', params: { sent: tls.chain?.length ?? 0 }, ...base };
      if (code === 'CERT_HAS_EXPIRED') return { status: 'issue', severity: 'high', variant: 'chain_expired', ...base };
      return { status: 'issue', severity: 'high', variant: 'other', params: { code }, ...base };
    },
  },
  {
    id: 'tls.cert-validity',
    category: 'transport',
    refs: ['cabf-br', 'rfc5280'],
    run(ev, ctx) {
      const gate = tlsGate(ev);
      if (gate) return gate;
      const leaf = ev.tls.chain?.[0];
      if (!leaf || !leaf.validFrom || !leaf.validTo) return unverified('no_certificate');
      const notAfter = leaf.validTo.slice(0, 10);
      const remaining = daysBetween(ctx.now, leaf.validTo);
      const lifetime = Math.max(1, daysBetween(leaf.validFrom, leaf.validTo));
      const base = {
        params: { days: Math.abs(remaining), date: notAfter, lifetime },
        evidence: [E('Not before', leaf.validFrom), E('Not after', leaf.validTo), E('Days remaining', remaining)],
        observedAt: ev.tls.observedAt,
      };
      if (new Date(leaf.validFrom) > ctx.now) return { status: 'issue', severity: 'critical', variant: 'not_yet_valid', ...base, params: { date: leaf.validFrom.slice(0, 10) } };
      if (new Date(leaf.validTo) <= ctx.now) return { status: 'issue', severity: 'critical', variant: 'expired', ...base };
      // Thresholds scale with the certificate lifetime so that short-lived,
      // automatically renewed certificates are not flagged needlessly.
      const urgent = lifetime <= 10 ? 1 : 7;
      const soon = lifetime <= 10 ? 2 : lifetime <= 100 ? 14 : 30;
      if (remaining <= urgent) return { status: 'risk', severity: 'high', variant: 'expiring', ...base };
      if (remaining <= soon) return { status: 'risk', severity: 'medium', variant: 'expiring', ...base };
      return { status: 'pass', variant: 'ok', ...base };
    },
  },
  {
    id: 'tls.cert-hostname',
    category: 'transport',
    refs: ['rfc9525', 'rfc5280'],
    run(ev) {
      const gate = tlsGate(ev);
      if (gate) return gate;
      const leaf = ev.tls.chain?.[0];
      const evidence = [E('Requested host', ev.target.host), E('Certificate names', (leaf?.subjectAltNames ?? []).slice(0, 12).join(', ') || leaf?.subjectCN || '(none)')];
      if (ev.tls.hostnameMatch) return { status: 'pass', variant: 'ok', evidence, observedAt: ev.tls.observedAt };
      return { status: 'issue', severity: 'critical', variant: 'mismatch', params: { host: ev.target.host }, evidence, observedAt: ev.tls.observedAt };
    },
  },
  {
    id: 'tls.cert-key',
    category: 'transport',
    refs: ['cabf-br', 'ipa-tls'],
    run(ev) {
      const gate = tlsGate(ev);
      if (gate) return gate;
      const leaf = ev.tls.chain?.[0];
      if (!leaf || !leaf.keyBits) return unverified('no_certificate');
      const params = { type: leaf.keyType, bits: leaf.keyBits };
      const evidence = [E('Public key', `${leaf.keyType} ${leaf.keyBits} bits${leaf.curve ? ` (${leaf.curve})` : ''}`)];
      const weak = (leaf.keyType === 'RSA' && leaf.keyBits < 2048) || (leaf.keyType === 'EC' && leaf.keyBits < 256);
      if (weak) return { status: 'issue', severity: 'high', variant: 'weak', params, evidence, observedAt: ev.tls.observedAt };
      return { status: 'pass', variant: 'ok', params, evidence, observedAt: ev.tls.observedAt };
    },
  },
  {
    id: 'tls.legacy-versions',
    category: 'transport',
    refs: ['rfc8996', 'ipa-tls', 'mdn-tls'],
    run(ev) {
      const gate = tlsGate(ev);
      if (gate) return gate;
      const v = ev.tls.versions;
      if (!v) return unverified('not_probed');
      const legacy = ['TLSv1', 'TLSv1.1'];
      const label = (name) => (name === 'TLSv1' ? 'TLS 1.0' : 'TLS 1.1');
      const evidence = legacy.map((name) => E(label(name), v[name]?.status ?? 'unknown'));
      const enabled = legacy.filter((name) => v[name]?.status === 'supported').map(label);
      const observedAt = v.TLSv1?.observedAt ?? ev.tls.observedAt;
      if (enabled.length) return { status: 'issue', severity: 'low', variant: 'enabled', params: { versions: enabled.join(', ') }, evidence, observedAt };
      if (legacy.some((name) => v[name]?.status !== 'not-supported')) return { ...unverified('client_cannot_probe', {}, evidence), observedAt };
      return { status: 'pass', variant: 'ok', evidence, observedAt };
    },
  },
  {
    id: 'tls.modern-versions',
    category: 'transport',
    refs: ['rfc9846', 'ipa-tls', 'mdn-tls'],
    run(ev) {
      const gate = tlsGate(ev);
      if (gate) return gate;
      const v = ev.tls.versions;
      if (!v) return unverified('not_probed');
      const s13 = v['TLSv1.3']?.status;
      const s12 = v['TLSv1.2']?.status;
      const evidence = [E('TLS 1.3', s13 ?? 'unknown'), E('TLS 1.2', s12 ?? 'unknown')];
      const observedAt = v['TLSv1.3']?.observedAt ?? ev.tls.observedAt;
      if (s13 === 'supported') return { status: 'pass', variant: 'ok', evidence, observedAt };
      if (s13 === 'unknown' || s12 === 'unknown') return { ...unverified('client_cannot_probe', {}, evidence), observedAt };
      if (s12 === 'supported') return { status: 'recommendation', severity: 'low', variant: 'no_tls13', evidence, observedAt };
      return { status: 'issue', severity: 'high', variant: 'legacy_only', evidence, observedAt };
    },
  },
  {
    id: 'https.redirect',
    category: 'transport',
    refs: ['mdn-tls-guide', 'ipa-secure-website'],
    run(ev, ctx) {
      const plain = ev.http?.plain;
      if (!plain) return unverified('no_response');
      const evidence = plain.hops.slice(0, 6).map((hop, i) =>
        E(`Request ${i + 1}`, hop.error ? `${hop.url} → ${hop.error.code}` : `${hop.url} → ${hop.status}${hop.redirectTo ? ` → ${hop.redirectTo}` : ''}`),
      );
      const base = { evidence, observedAt: plain.observedAt };
      const first = plain.hops[0];
      if (plain.error && (!first || first.error)) {
        // The very first request got no answer. Only a connection-level failure
        // means that nothing listens on plain HTTP (visitors can then only use HTTPS).
        const closed = /^(ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|timeout)$/.test(first?.error?.code ?? '');
        if (closed && ev.tls?.reachable) return { status: 'pass', variant: 'http_closed', ...base };
        return { ...unverified('no_response'), ...base };
      }
      if (plain.error) {
        // HTTP answered, but the chain could not be followed to its end. A first
        // redirect to HTTPS is still direct evidence of the redirect itself.
        if (plain.firstRedirect?.startsWith('https:')) {
          return { status: 'pass', variant: plain.firstRedirectSameHostHttps === false ? 'ok_indirect' : 'ok', ...base };
        }
        return { ...unverified('redirect_error', { detail: plain.error.code }), ...base };
      }
      if (plain.endsOnHttps) {
        return { status: 'pass', variant: plain.firstRedirectSameHostHttps === false ? 'ok_indirect' : 'ok', ...base };
      }
      return { status: 'issue', severity: ctx.flags.interactive ? 'high' : 'medium', variant: 'no_redirect', params: { status: plain.status }, ...base };
    },
  },
  {
    id: 'https.hsts',
    category: 'transport',
    refs: ['rfc6797', 'mdn-hsts', 'owasp-headers', 'hsts-preload'],
    run(ev, ctx) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const https = ev.http.https;
      const values = https.headers['strict-transport-security'] ?? [];
      const firstHop = https.hops[0];
      const evidence = [E(`Response from ${https.finalUrl}`, values.length ? `Strict-Transport-Security: ${values[0]}` : 'no Strict-Transport-Security header')];
      const base = { evidence, observedAt: https.observedAt };
      if (values.length === 0) {
        return { status: 'recommendation', severity: ctx.flags.interactive ? 'medium' : 'low', variant: 'missing', ...base };
      }
      const hsts = parseHsts(values[0]);
      if (!hsts.valid) return { status: 'issue', severity: 'low', variant: 'invalid', params: { detail: hsts.errors.join('; ') }, ...base };
      const params = { days: Math.round(hsts.maxAge / 86400), includeSubDomains: hsts.includeSubDomains, preload: hsts.preload };
      if (hsts.maxAge === 0) return { status: 'recommendation', severity: 'low', variant: 'disabled', params, ...base };
      if (hsts.maxAge < SIX_MONTHS) return { status: 'recommendation', severity: 'low', variant: 'short', params, ...base };
      if (https.hops.length > 1 && firstHop && !firstHop.hsts && new URL(firstHop.url).hostname !== new URL(https.finalUrl).hostname) {
        evidence.push(E(`Response from ${firstHop.url}`, 'no Strict-Transport-Security header'));
        return { status: 'recommendation', severity: 'low', variant: 'redirect_gap', params: { ...params, host: new URL(firstHop.url).hostname }, ...base };
      }
      return { status: 'pass', variant: hsts.includeSubDomains ? 'ok' : 'ok_no_subdomains', params, ...base };
    },
  },
  {
    id: 'https.mixed-content',
    category: 'transport',
    refs: ['mdn-mixed-content', 'w3c-mixed-content'],
    run(ev) {
      const page = ev.http?.page;
      if (!page?.analyzed) return unverified('not_analyzed', { reason: page?.reason ?? '' });
      const { active, passive, forms } = page.mixed;
      const evidence = [
        ...forms.slice(0, 3).map((u) => E('Form posts to', u)),
        ...active.slice(0, 5).map((r) => E(`<${r.tag}>`, r.url)),
        ...passive.slice(0, 5).map((r) => E(`<${r.tag}>`, r.url)),
      ];
      const base = { evidence, observedAt: ev.http.https.observedAt };
      const csp = ev.http.https.headers['content-security-policy']?.[0];
      const upgrades = csp ? 'upgrade-insecure-requests' in parseCsp(csp) : false;
      const params = { active: active.length, passive: passive.length, forms: forms.length };
      if (forms.length) return { status: 'issue', severity: 'medium', variant: 'insecure_form', params, ...base };
      if (active.length && !upgrades) return { status: 'issue', severity: 'medium', variant: 'active', params, ...base };
      if (active.length || passive.length) return { status: 'recommendation', severity: 'low', variant: upgrades ? 'upgraded' : 'passive', params, ...base };
      return { status: 'pass', variant: 'ok', params, ...base };
    },
  },
];
