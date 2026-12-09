// Rules: HTTP response headers, CORS and cookie attributes.

import { parseCsp, analyzeCsp } from '../parse/headers.mjs';
import { E, unverified, notApplicable, httpsGate, firstHeader, allHeaders } from './helpers.mjs';

const SAFE_REFERRER = new Set(['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'origin', 'origin-when-cross-origin']);
const LEAKY_REFERRER = new Set(['unsafe-url', 'no-referrer-when-downgrade']);
const MAJOR_CSP_WEAKNESSES = new Set(['no-script-restriction', 'unsafe-inline', 'wildcard-source', 'data-scheme']);

const names = (cookies) => cookies.map((c) => c.name).slice(0, 8).join(', ');
const cookieEvidence = (cookies) =>
  cookies.slice(0, 8).map((c) =>
    E(`Cookie ${c.name}`, [c.secure ? 'Secure' : 'no Secure', c.httpOnly ? 'HttpOnly' : 'no HttpOnly', c.sameSite ? `SameSite=${c.sameSite}` : 'no SameSite'].join('; ')),
  );

export default [
  {
    id: 'headers.csp',
    category: 'headers',
    refs: ['mdn-csp', 'owasp-csp', 'w3c-csp3'],
    run(ev, ctx) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const enforced = firstHeader(ev, 'content-security-policy');
      const reportOnly = firstHeader(ev, 'content-security-policy-report-only');
      const meta = ev.http.page?.metaCsp ?? null;
      const observedAt = ev.http.https.observedAt;
      const value = enforced ?? meta;
      if (!value) {
        if (reportOnly) return { status: 'recommendation', severity: 'low', variant: 'report_only', evidence: [E('Content-Security-Policy-Report-Only', reportOnly)], observedAt };
        return {
          status: 'recommendation',
          severity: ctx.flags.interactive ? 'medium' : 'low',
          variant: 'missing',
          evidence: [E(`Response from ${ev.http.https.finalUrl}`, 'no Content-Security-Policy header')],
          observedAt,
        };
      }
      const analysis = analyzeCsp(parseCsp(value));
      const evidence = [E(enforced ? 'Content-Security-Policy' : '<meta http-equiv="Content-Security-Policy">', value)];
      const major = analysis.weaknesses.filter((w) => MAJOR_CSP_WEAKNESSES.has(w));
      const params = { weaknesses: analysis.weaknesses.join(', ') };
      if (major.length) return { status: 'recommendation', severity: 'low', variant: 'weak', params: { weaknesses: major.join(', ') }, evidence, observedAt };
      if (!enforced) return { status: 'pass', variant: 'ok_meta', params, evidence, observedAt };
      return { status: 'pass', variant: analysis.weaknesses.length ? 'ok_minor' : 'ok', params, evidence, observedAt };
    },
  },
  {
    id: 'headers.x-content-type-options',
    category: 'headers',
    refs: ['mdn-xcto', 'owasp-headers'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const value = firstHeader(ev, 'x-content-type-options');
      const observedAt = ev.http.https.observedAt;
      if (!value) return { status: 'recommendation', severity: 'low', variant: 'missing', evidence: [E(`Response from ${ev.http.https.finalUrl}`, 'no X-Content-Type-Options header')], observedAt };
      const evidence = [E('X-Content-Type-Options', value)];
      // Duplicate headers arrive joined by commas; browsers act on the first item.
      if (value.split(',')[0].trim().toLowerCase() === 'nosniff') return { status: 'pass', variant: 'ok', evidence, observedAt };
      return { status: 'issue', severity: 'low', variant: 'invalid', evidence, observedAt };
    },
  },
  {
    id: 'headers.clickjacking',
    category: 'headers',
    refs: ['mdn-xfo', 'mdn-frame-ancestors', 'ipa-secure-website', 'owasp-headers'],
    run(ev, ctx) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const observedAt = ev.http.https.observedAt;
      const xfo = allHeaders(ev, 'x-frame-options').flatMap((v) => v.split(',')).map((v) => v.trim().toLowerCase()).filter(Boolean);
      const csp = firstHeader(ev, 'content-security-policy');
      const frameAncestors = csp ? parseCsp(csp)['frame-ancestors'] : null;
      const evidence = [];
      if (xfo.length) evidence.push(E('X-Frame-Options', xfo.join(', ')));
      if (frameAncestors) evidence.push(E('CSP frame-ancestors', frameAncestors.join(' ') || "(empty)"));
      if (frameAncestors) {
        // frame-ancestors overrides X-Frame-Options in current browsers, so a value that lets everyone in protects nothing.
        const open = frameAncestors.some((s) => s === '*' || /^https?:$/i.test(s) || /^https?:\/\/\*$/i.test(s));
        if (!open) return { status: 'pass', variant: 'ok', params: { mechanism: 'Content-Security-Policy frame-ancestors' }, evidence, observedAt };
        return { status: 'recommendation', severity: ctx.flags.interactive ? 'medium' : 'low', variant: 'permissive', params: { value: frameAncestors.join(' ') }, evidence, observedAt };
      }
      const valid = xfo.filter((v) => v === 'deny' || v === 'sameorigin');
      if (valid.length && new Set(xfo).size === 1) return { status: 'pass', variant: 'ok', params: { mechanism: 'X-Frame-Options' }, evidence, observedAt };
      if (xfo.length) {
        const variant = xfo.some((v) => v.startsWith('allow-from')) ? 'obsolete' : 'invalid';
        return { status: 'issue', severity: 'low', variant, evidence, observedAt };
      }
      evidence.push(E(`Response from ${ev.http.https.finalUrl}`, 'no X-Frame-Options header and no CSP frame-ancestors directive'));
      return { status: 'recommendation', severity: ctx.flags.interactive ? 'medium' : 'low', variant: 'missing', evidence, observedAt };
    },
  },
  {
    id: 'headers.referrer-policy',
    category: 'headers',
    refs: ['mdn-referrer-policy', 'owasp-headers'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const observedAt = ev.http.https.observedAt;
      const header = allHeaders(ev, 'referrer-policy').join(',');
      const tokens = header.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
      if (!tokens.length) return { status: 'info', variant: 'browser_default', evidence: [E(`Response from ${ev.http.https.finalUrl}`, 'no Referrer-Policy header')], observedAt };
      // Browsers use the last value they understand.
      const effective = [...tokens].reverse().find((t) => SAFE_REFERRER.has(t) || LEAKY_REFERRER.has(t));
      const evidence = [E('Referrer-Policy', header)];
      if (!effective) return { status: 'issue', severity: 'low', variant: 'invalid', evidence, observedAt };
      if (LEAKY_REFERRER.has(effective)) return { status: 'recommendation', severity: 'low', variant: 'leaky', params: { value: effective }, evidence, observedAt };
      return { status: 'pass', variant: 'ok', params: { value: effective }, evidence, observedAt };
    },
  },
  {
    id: 'headers.permissions-policy',
    category: 'headers',
    refs: ['mdn-permissions-policy', 'owasp-headers'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const observedAt = ev.http.https.observedAt;
      const value = firstHeader(ev, 'permissions-policy');
      if (value) return { status: 'pass', variant: 'ok', evidence: [E('Permissions-Policy', value)], observedAt };
      const thirdParty = ev.http.page?.thirdPartyScriptHosts?.length ?? 0;
      const evidence = [E(`Response from ${ev.http.https.finalUrl}`, 'no Permissions-Policy header')];
      if (firstHeader(ev, 'feature-policy')) evidence.push(E('Feature-Policy (obsolete)', firstHeader(ev, 'feature-policy')));
      // Mostly useful to restrain third-party code; without any, it is optional hardening.
      if (thirdParty > 0) return { status: 'recommendation', severity: 'low', variant: 'missing', params: { hosts: thirdParty }, evidence, observedAt };
      return { status: 'info', variant: 'optional', evidence, observedAt };
    },
  },
  {
    id: 'headers.cross-origin-policies',
    category: 'headers',
    refs: ['mdn-coop', 'mdn-corp', 'owasp-headers'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const observedAt = ev.http.https.observedAt;
      const set = ['cross-origin-opener-policy', 'cross-origin-resource-policy', 'cross-origin-embedder-policy']
        .map((name) => [name, firstHeader(ev, name)])
        .filter(([, value]) => value);
      const evidence = set.map(([name, value]) => E(name, value));
      if (set.some(([name]) => name === 'cross-origin-opener-policy')) return { status: 'pass', variant: 'ok', params: { count: set.length }, evidence, observedAt };
      return { status: 'info', variant: 'optional', params: { count: set.length }, evidence, observedAt };
    },
  },
  {
    id: 'headers.cors',
    category: 'headers',
    refs: ['mdn-cors', 'owasp-cors', 'portswigger-cors'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const cors = ev.http.cors;
      if (!cors?.tested) return unverified('not_tested', {}, cors?.error ? [E('CORS request', cors.error.code)] : []);
      const { allowOrigin, allowCredentials, probeOrigin, observedAt } = cors;
      const evidence = [
        E('Request header', `Origin: ${probeOrigin}`),
        E('Access-Control-Allow-Origin', allowOrigin ?? '(not sent)'),
        E('Access-Control-Allow-Credentials', allowCredentials ? 'true' : '(not sent)'),
      ];
      const base = { evidence, observedAt };
      if (!allowOrigin) return { status: 'pass', variant: 'ok', ...base };
      const reflects = allowOrigin === probeOrigin;
      if (reflects && allowCredentials) return { status: 'issue', severity: 'high', variant: 'reflect_credentials', ...base };
      if (allowOrigin === 'null' && allowCredentials) return { status: 'issue', severity: 'medium', variant: 'null_credentials', ...base };
      if (allowOrigin === '*' && allowCredentials) return { status: 'issue', severity: 'low', variant: 'wildcard_credentials', ...base };
      if (reflects || allowOrigin === '*') return { status: 'info', variant: 'public', ...base };
      return { status: 'pass', variant: 'ok_restricted', ...base };
    },
  },
  {
    id: 'cookies.secure',
    category: 'headers',
    refs: ['mdn-set-cookie', 'ipa-secure-website', 'owasp-session'],
    run(ev, ctx) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const cookies = ev.http.https.cookies.filter((c) => c.overHttps);
      const observedAt = ev.http.https.observedAt;
      if (!cookies.length) return notApplicable('no_cookies');
      const rejected = cookies.filter((c) => c.problems.length);
      const insecure = cookies.filter((c) => !c.secure);
      const session = insecure.filter((c) => c.sessionLike);
      if (session.length) {
        // HSTS keeps browsers that have seen it on HTTPS, which limits the exposure.
        return { status: 'issue', severity: ctx.flags.hstsActive ? 'low' : 'medium', variant: 'session', params: { names: names(session) }, evidence: cookieEvidence(session), observedAt };
      }
      if (rejected.length) return { status: 'issue', severity: 'low', variant: 'rejected', params: { names: names(rejected) }, evidence: cookieEvidence(rejected), observedAt };
      if (insecure.length) return { status: 'recommendation', severity: 'low', variant: 'other', params: { names: names(insecure) }, evidence: cookieEvidence(insecure), observedAt };
      return { status: 'pass', variant: 'ok', params: { count: cookies.length }, evidence: cookieEvidence(cookies), observedAt };
    },
  },
  {
    id: 'cookies.httponly',
    category: 'headers',
    refs: ['mdn-set-cookie', 'ipa-secure-website', 'owasp-session'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const cookies = ev.http.https.cookies;
      const observedAt = ev.http.https.observedAt;
      if (!cookies.length) return notApplicable('no_cookies');
      const session = cookies.filter((c) => c.sessionLike && !c.scriptReadable);
      const exposed = session.filter((c) => !c.httpOnly);
      if (exposed.length) return { status: 'recommendation', severity: 'medium', variant: 'session', params: { names: names(exposed) }, evidence: cookieEvidence(exposed), observedAt };
      if (!session.length) return { status: 'pass', variant: 'ok_no_session', params: { count: cookies.length }, evidence: cookieEvidence(cookies), observedAt };
      return { status: 'pass', variant: 'ok', params: { names: names(session) }, evidence: cookieEvidence(session), observedAt };
    },
  },
  {
    id: 'cookies.samesite',
    category: 'headers',
    refs: ['mdn-samesite', 'owasp-csrf'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const cookies = ev.http.https.cookies;
      const observedAt = ev.http.https.observedAt;
      if (!cookies.length) return notApplicable('no_cookies');
      const session = cookies.filter((c) => c.sessionLike);
      const unset = session.filter((c) => !c.sameSite);
      if (unset.length) return { status: 'recommendation', severity: 'low', variant: 'session', params: { names: names(unset) }, evidence: cookieEvidence(unset), observedAt };
      return { status: 'pass', variant: session.length ? 'ok' : 'ok_no_session', params: { count: cookies.length }, evidence: cookieEvidence(session.length ? session : cookies), observedAt };
    },
  },
  {
    id: 'headers.deprecated',
    category: 'headers',
    refs: ['owasp-headers', 'mdn-x-xss-protection'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const observedAt = ev.http.https.observedAt;
      const found = [];
      const xss = firstHeader(ev, 'x-xss-protection');
      if (xss && !/^\s*0\s*$/.test(xss)) found.push(['X-XSS-Protection', xss]);
      for (const [name, label] of [['public-key-pins', 'Public-Key-Pins'], ['expect-ct', 'Expect-CT'], ['feature-policy', 'Feature-Policy']]) {
        const value = firstHeader(ev, name);
        if (value) found.push([label, value]);
      }
      if (!found.length) return { status: 'pass', variant: 'ok', observedAt };
      return {
        status: 'recommendation',
        severity: 'low',
        variant: 'present',
        params: { names: found.map(([name]) => name).join(', ') },
        evidence: found.map(([name, value]) => E(name, value)),
        observedAt,
      };
    },
  },
  {
    id: 'web.security-txt',
    category: 'headers',
    refs: ['rfc9116', 'securitytxt-org'],
    run(ev, ctx) {
      const st = ev.http?.securityTxt;
      if (!st) return unverified('no_response');
      const base = { evidence: [E('Requested', st.url), E('Result', st.httpStatus ? `HTTP ${st.httpStatus}` : st.detail ?? st.status)], observedAt: st.observedAt };
      if (st.status === 'error') return { ...unverified('fetch_error', { detail: st.detail ?? '' }), ...base };
      if (st.status !== 'found') return { status: 'info', variant: 'missing', ...base };
      if (!st.hasExpiresField || !st.expires) return { status: 'recommendation', severity: 'low', variant: 'no_expires', ...base };
      base.evidence.push(E('Expires', st.expires));
      if (new Date(st.expires) < ctx.now) return { status: 'recommendation', severity: 'low', variant: 'expired', params: { date: st.expires.slice(0, 10) }, ...base };
      return { status: 'pass', variant: 'ok', params: { date: st.expires.slice(0, 10) }, ...base };
    },
  },
];
