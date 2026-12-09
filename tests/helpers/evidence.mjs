// Hand-written evidence for rule tests: a well-configured site that passes
// every check. Tests copy it and change one thing at a time.

import { parseTarget } from '../../skills/web-security-audit/scripts/lib/target.mjs';
import { parseSetCookie } from '../../skills/web-security-audit/scripts/lib/parse/headers.mjs';
import { analyzePage } from '../../skills/web-security-audit/scripts/lib/collect/content.mjs';

export const NOW = '2026-12-08T10:00:00.000Z';
const T = NOW;

export const GOOD_HEADERS = {
  'content-type': ['text/html; charset=utf-8'],
  'strict-transport-security': ['max-age=31536000; includeSubDomains'],
  'content-security-policy': ["default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"],
  'x-content-type-options': ['nosniff'],
  'referrer-policy': ['strict-origin-when-cross-origin'],
  'permissions-policy': ['geolocation=(), camera=()'],
  'cross-origin-opener-policy': ['same-origin'],
};

export const GOOD_HTML = '<!doctype html><html><head><title>Good</title><script src="/app.js"></script></head><body><form action="/q"><input name="q"></form></body></html>';

export function cookie(header, hopUrl = 'https://www.example.co.jp/') {
  return { ...parseSetCookie(header), setBy: hopUrl, overHttps: hopUrl.startsWith('https:') };
}

export function page(html = GOOD_HTML, { headers = GOOD_HEADERS, cookies = [], url = 'https://www.example.co.jp/', siteDomains = ['example.co.jp'] } = {}) {
  return analyzePage(html, url, { headers, cookies, siteDomains });
}

export function goodEvidence() {
  const cookies = [cookie('__Host-session=x; Path=/; Secure; HttpOnly; SameSite=Lax')];
  return {
    target: parseTarget('www.example.co.jp'),
    startedAt: T,
    finishedAt: T,
    scope: { sharedPlatform: null },
    dns: {
      observedAt: T,
      resolverServers: ['192.0.2.53'],
      host: { status: 'ok', addresses: ['203.0.113.10'], cnames: [], detail: null },
      apex: { name: 'example.co.jp', method: 'soa', soa: { serial: 2026120801 }, ad: true, cdOnly: false, observedAt: T },
      ns: { status: 'found', records: ['ns1.example.co.jp', 'ns2.example.co.jp'], observedAt: T },
      nsChecks: [
        { ns: 'ns1.example.co.jp', address: '203.0.113.1', status: 'ok', serial: 2026120801, authoritative: true, detail: null },
        { ns: 'ns2.example.co.jp', address: '203.0.113.2', status: 'ok', serial: 2026120801, authoritative: true, detail: null },
      ],
      dnssec: {
        observedAt: T, dsStatus: 'found', dnskeyStatus: 'found',
        ds: [{ keyTag: 2371, algorithm: 13, digestType: 2, digest: 'c988ec423e3880eb…' }],
        dnskeys: [{ flags: 257, algorithm: 13, keyTag: 2371, sep: true }],
        resolverValidates: true, dsMatchesDnskey: true, expiredSignatures: false,
      },
      caa: { status: 'found', at: 'example.co.jp', records: [{ flags: 0, tag: 'issue', value: 'letsencrypt.org' }], observedAt: T },
      validationFailure: false,
    },
    tls: {
      observedAt: T, reachable: true, port: 443, ip: '203.0.113.10', protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', alpn: 'h2',
      authorized: true, authorizationError: null, hostnameMatch: true, hostnameError: null,
      chain: [
        {
          subject: 'CN=www.example.co.jp', subjectCN: 'www.example.co.jp', issuer: "CN=R11, O=Let's Encrypt, C=US", issuerOrg: "Let's Encrypt",
          validFrom: '2026-11-01T00:00:00.000Z', validTo: '2027-01-30T00:00:00.000Z', subjectAltNames: ['DNS:www.example.co.jp', 'DNS:example.co.jp'],
          keyType: 'EC', keyBits: 256, curve: 'P-256', selfIssued: false, isCA: false,
        },
        { subject: "CN=R11, O=Let's Encrypt, C=US", issuer: 'CN=ISRG Root X1, O=Internet Security Research Group, C=US', issuerOrg: 'Internet Security Research Group', validFrom: '2024-03-13T00:00:00.000Z', validTo: '2027-03-12T23:59:59.000Z', subjectAltNames: [], keyType: 'RSA', keyBits: 2048, isCA: true },
      ],
      versions: {
        'TLSv1.3': { status: 'supported', cipher: 'TLS_AES_256_GCM_SHA384', observedAt: T },
        'TLSv1.2': { status: 'supported', cipher: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', observedAt: T },
        'TLSv1.1': { status: 'not-supported', detail: 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', observedAt: T },
        TLSv1: { status: 'not-supported', detail: 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', observedAt: T },
      },
    },
    http: {
      observedAt: T,
      https: {
        startUrl: 'https://www.example.co.jp/',
        hops: [{ url: 'https://www.example.co.jp/', status: 200, ip: '203.0.113.10', redirectTo: null, error: null, hsts: GOOD_HEADERS['strict-transport-security'][0], observedAt: T }],
        error: null, finalUrl: 'https://www.example.co.jp/', status: 200, headers: structuredClone(GOOD_HEADERS), cookies,
        contentType: 'text/html; charset=utf-8', bodyBytes: 4096, truncated: false, challenge: false, offHost: false, observedAt: T,
      },
      plain: {
        startUrl: 'http://www.example.co.jp/',
        hops: [
          { url: 'http://www.example.co.jp/', status: 301, ip: '203.0.113.10', redirectTo: 'https://www.example.co.jp/', error: null, hsts: null, observedAt: T },
          { url: 'https://www.example.co.jp/', status: 200, ip: '203.0.113.10', redirectTo: null, error: null, hsts: null, observedAt: T },
        ],
        error: null, finalUrl: 'https://www.example.co.jp/', status: 200, endsOnHttps: true, firstRedirect: 'https://www.example.co.jp/', firstRedirectSameHostHttps: true, observedAt: T,
      },
      cors: { tested: true, probeOrigin: 'https://cors-probe.invalid', baselineAllowOrigin: null, allowOrigin: null, allowCredentials: false, status: 200, error: null, observedAt: T },
      securityTxt: { url: 'https://www.example.co.jp/.well-known/security.txt', status: 'found', httpStatus: 200, contactCount: 1, expires: '2027-06-30T00:00:00.000Z', hasExpiresField: true, signed: false, observedAt: T },
      page: page(GOOD_HTML, { cookies }),
    },
    email: {
      domain: 'example.co.jp', observedAt: T,
      mx: { status: 'found', records: [{ preference: 1, exchange: 'aspmx.l.google.com' }], nullMx: false, provider: { id: 'google', name: 'Google Workspace', spfInclude: 'include:_spf.google.com' }, unresolvable: [], observedAt: T },
      spf: { domain: 'example.co.jp', status: 'found', record: 'v=spf1 include:_spf.google.com ~all', records: ['v=spf1 include:_spf.google.com ~all'], parsed: { all: '~', redirect: null, usesPtr: false, termCount: 2 }, lookups: 4, voidLookups: 0, lookupLimitExceeded: false, includes: [], errors: [], effectiveAll: '~', observedAt: T },
      dmarc: { status: 'found', at: '_dmarc.example.co.jp', inherited: false, record: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@example.co.jp', records: ['v=DMARC1; p=quarantine; rua=mailto:dmarc@example.co.jp'], parsed: { valid: true, errors: [], policy: 'quarantine', subdomainPolicy: null, pct: null, testing: null, rua: ['mailto:dmarc@example.co.jp'], ruf: [] }, externalReports: [], observedAt: T },
      dkim: { status: 'found', subtree: 'nodata', selectorsTried: ['google'], keys: [{ selector: 'google', keyType: 'rsa', keyBits: 2048, revoked: false, testing: false, valid: true, viaCname: null }], userSupplied: false, observedAt: T },
      mtaSts: { status: 'found', record: 'v=STSv1; id=20260101', id: '20260101', policy: { mode: 'enforce', maxAge: 604800, mx: ['aspmx.l.google.com'] }, policyError: null, mxMismatch: [], observedAt: T },
      tlsRpt: { status: 'found', record: 'v=TLSRPTv1; rua=mailto:tls@example.co.jp', observedAt: T },
    },
    domain: { domain: 'example.co.jp', source: 'rdap', status: 'found', expiresAt: '2028-03-31T00:00:00.000Z', registeredAt: '2010-04-01T00:00:00.000Z', registrar: 'Example Registrar', statuses: ['client transfer prohibited'], delegationSigned: true, detail: null, observedAt: T },
  };
}

/** Evaluate helper: map findings by id. */
export function byId(findings) {
  return Object.fromEntries(findings.map((f) => [f.id, f]));
}
