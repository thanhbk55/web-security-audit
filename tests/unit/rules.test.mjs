import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, priorityOf, CHECKS } from '../../skills/web-security-audit/scripts/lib/rules/index.mjs';
import { summarize } from '../../skills/web-security-audit/scripts/lib/report/summary.mjs';
import { goodEvidence, byId, cookie, page, NOW } from '../helpers/evidence.mjs';

/** Evaluate the good baseline after applying a change. */
function run(change = () => {}, now = NOW) {
  const ev = goodEvidence();
  change(ev);
  return byId(evaluate(ev, { now }));
}
const expectFinding = (f, status, variant, severity) => {
  assert.equal(f.status, status, `${f.id} status`);
  if (variant) assert.equal(f.variant, variant, `${f.id} variant`);
  if (severity) assert.equal(f.severity, severity, `${f.id} severity`);
};

test('a well-configured site produces no action items', () => {
  const findings = evaluate(goodEvidence(), { now: NOW });
  assert.equal(findings.length, CHECKS.length);
  const actionable = findings.filter((f) => f.priority);
  assert.deepEqual(actionable.map((f) => `${f.id}:${f.variant}`), []);
  assert.equal(findings.filter((f) => f.status === 'unverified').map((f) => f.id).join(), 'web.outdated-components');
  assert.equal(summarize(findings, goodEvidence()).overall, 'no_issues_found');
  for (const f of findings) {
    assert.ok(f.observedAt, `${f.id} has a timestamp`);
    assert.ok(f.variant, `${f.id} has a reason`);
  }
});

test('priority mapping', () => {
  assert.equal(priorityOf('issue', 'critical'), 'P1');
  assert.equal(priorityOf('risk', 'high'), 'P1');
  assert.equal(priorityOf('issue', 'medium'), 'P2');
  assert.equal(priorityOf('issue', 'low'), 'P3');
  assert.equal(priorityOf('recommendation', 'medium'), 'P2');
  assert.equal(priorityOf('recommendation', 'low'), 'P3');
  assert.equal(priorityOf('recommendation', 'high'), 'P2', 'a recommendation is never P1');
  assert.equal(priorityOf('unverified', 'none'), null);
  assert.equal(priorityOf('pass', 'none'), null);
});

test('certificate validity thresholds scale with certificate lifetime', () => {
  const at = (now) => run(() => {}, now)['tls.cert-validity'];
  expectFinding(at('2026-12-08T00:00:00Z'), 'pass', 'ok');
  expectFinding(at('2027-01-20T00:00:00Z'), 'risk', 'expiring', 'medium'); // 10 days left of a 90-day certificate
  expectFinding(at('2027-01-27T00:00:00Z'), 'risk', 'expiring', 'high');
  expectFinding(at('2027-02-05T00:00:00Z'), 'issue', 'expired', 'critical');
  expectFinding(at('2026-10-01T00:00:00Z'), 'issue', 'not_yet_valid', 'critical');

  // A 6-day certificate with 3 days left is healthy.
  const shortLived = run((ev) => {
    ev.tls.chain[0].validFrom = '2026-12-05T00:00:00.000Z';
    ev.tls.chain[0].validTo = '2026-12-11T12:00:00.000Z';
  })['tls.cert-validity'];
  expectFinding(shortLived, 'pass', 'ok');

  // A one-year certificate is flagged 30 days ahead, since it is probably renewed by hand.
  const yearly = run((ev) => {
    ev.tls.chain[0].validFrom = '2026-01-01T00:00:00.000Z';
    ev.tls.chain[0].validTo = '2027-01-01T00:00:00.000Z';
  })['tls.cert-validity'];
  expectFinding(yearly, 'risk', 'expiring', 'medium');
});

test('certificate trust errors are classified', () => {
  const withError = (code, extra = () => {}) => run((ev) => {
    ev.tls.authorized = false;
    ev.tls.authorizationError = code;
    extra(ev);
  })['tls.cert-trust'];
  expectFinding(withError('DEPTH_ZERO_SELF_SIGNED_CERT'), 'issue', 'self_signed', 'critical');
  expectFinding(withError('UNABLE_TO_VERIFY_LEAF_SIGNATURE'), 'issue', 'incomplete_chain', 'high');
  expectFinding(withError('SELF_SIGNED_CERT_IN_CHAIN'), 'issue', 'untrusted_root', 'critical');
  expectFinding(withError('SOMETHING_NEW'), 'issue', 'other', 'high');
  // Expired leaf: the date error hides the chain result, so trust is "could not verify"; the validity check carries the issue.
  const expiredLeaf = run((ev) => {
    ev.tls.authorized = false;
    ev.tls.authorizationError = 'CERT_HAS_EXPIRED';
  }, '2027-03-01T00:00:00Z');
  expectFinding(expiredLeaf['tls.cert-trust'], 'unverified', 'masked_by_dates');
  expectFinding(expiredLeaf['tls.cert-validity'], 'issue', 'expired');
  // ... unless the certificate is plainly self-signed, which is visible regardless of dates.
  const expiredSelfSigned = run((ev) => {
    ev.tls.authorized = false;
    ev.tls.authorizationError = 'CERT_HAS_EXPIRED';
    ev.tls.chain = [{ ...ev.tls.chain[0], selfIssued: true }];
  }, '2027-03-01T00:00:00Z');
  expectFinding(expiredSelfSigned['tls.cert-trust'], 'issue', 'self_signed', 'critical');
  // A certificate whose dates cannot be parsed never crashes a rule.
  const noDates = run((ev) => Object.assign(ev.tls.chain[0], { validFrom: null, validTo: null }));
  expectFinding(noDates['tls.cert-validity'], 'unverified', 'no_certificate');
  expectFinding(noDates['tls.cert-trust'], 'pass', 'ok');
  expectFinding(withError('CERT_HAS_EXPIRED'), 'issue', 'chain_expired');

  expectFinding(run((ev) => { ev.tls.hostnameMatch = false; })['tls.cert-hostname'], 'issue', 'mismatch', 'critical');
  expectFinding(run((ev) => { Object.assign(ev.tls.chain[0], { keyType: 'RSA', keyBits: 1024 }); })['tls.cert-key'], 'issue', 'weak', 'high');
});

test('TLS versions: enabled legacy is an issue, unknown is unverified', () => {
  const legacy = run((ev) => { ev.tls.versions.TLSv1.status = 'supported'; })['tls.legacy-versions'];
  expectFinding(legacy, 'issue', 'enabled', 'low');
  assert.equal(legacy.params.versions, 'TLS 1.0');
  expectFinding(run((ev) => { ev.tls.versions.TLSv1.status = 'unknown'; })['tls.legacy-versions'], 'unverified', 'client_cannot_probe');
  expectFinding(run((ev) => { ev.tls.versions['TLSv1.3'].status = 'not-supported'; })['tls.modern-versions'], 'recommendation', 'no_tls13');
  expectFinding(run((ev) => {
    ev.tls.versions['TLSv1.3'].status = 'not-supported';
    ev.tls.versions['TLSv1.2'].status = 'not-supported';
  })['tls.modern-versions'], 'issue', 'legacy_only', 'high');
});

test('no HTTPS at all', () => {
  const f = run((ev) => {
    ev.tls = { reachable: false, error: { code: 'ECONNREFUSED', message: 'refused' }, observedAt: NOW };
    ev.http.https = { ...ev.http.https, error: { code: 'ECONNREFUSED', message: 'refused' }, status: null, hops: [] };
    ev.http.plain = { ...ev.http.plain, endsOnHttps: false, finalUrl: 'http://www.example.co.jp/', status: 200 };
    ev.http.page = { analyzed: false, reason: 'refused' };
  });
  expectFinding(f['tls.https-available'], 'issue', 'http_only', 'critical');
  expectFinding(f['tls.cert-trust'], 'unverified', 'no_https');
  expectFinding(f['headers.csp'], 'unverified', 'no_response');
  expectFinding(f['web.exposed-secrets'], 'unverified', 'no_response');
});

test('HTTP to HTTPS redirect', () => {
  const noRedirect = (interactive) => run((ev) => {
    ev.http.plain = { ...ev.http.plain, endsOnHttps: false, finalUrl: 'http://www.example.co.jp/', status: 200, hops: [ev.http.plain.hops[0]] };
    if (!interactive) {
      ev.http.https.cookies = [];
      ev.http.page = page('<html><body>static</body></html>');
    }
  })['https.redirect'];
  expectFinding(noRedirect(true), 'issue', 'no_redirect', 'high');
  expectFinding(noRedirect(false), 'issue', 'no_redirect', 'medium');
  const failedChain = (hops, extra = {}) => run((ev) => {
    ev.http.plain = { ...ev.http.plain, error: { code: 'timeout' }, status: null, finalUrl: null, endsOnHttps: false, firstRedirect: hops[0]?.redirectTo ?? null, firstRedirectSameHostHttps: null, hops, ...extra };
  })['https.redirect'];
  const hop = (url, status, redirectTo = null, error = null) => ({ url, status, redirectTo, error });
  // Port 80 does not answer at all: visitors can only use HTTPS.
  expectFinding(failedChain([hop('http://www.example.co.jp/', null, null, { code: 'ECONNREFUSED' })]), 'pass', 'http_closed');
  // Port 80 answered and redirected elsewhere over HTTP, then the chain broke: not "closed", and not a pass.
  expectFinding(failedChain([hop('http://www.example.co.jp/', 301, 'http://other.example/'), hop('http://other.example/', null, null, { code: 'timeout' })]), 'unverified', 'redirect_error');
  // Port 80 redirected straight to HTTPS before the chain broke: the redirect itself was observed.
  expectFinding(failedChain([hop('http://www.example.co.jp/', 301, 'https://www.example.co.jp/'), hop('https://www.example.co.jp/', null, null, { code: 'ECONNRESET' })], { firstRedirectSameHostHttps: true }), 'pass', 'ok');
  // An odd first-hop failure is no evidence either way.
  expectFinding(failedChain([hop('http://www.example.co.jp/', null, null, { code: 'malformed-response' })]), 'unverified', 'no_response');
  expectFinding(run((ev) => { ev.http.plain.firstRedirectSameHostHttps = false; })['https.redirect'], 'pass', 'ok_indirect');
});

test('HSTS variants', () => {
  const hsts = (value) => run((ev) => {
    if (value === null) delete ev.http.https.headers['strict-transport-security'];
    else ev.http.https.headers['strict-transport-security'] = [value];
  })['https.hsts'];
  expectFinding(hsts(null), 'recommendation', 'missing', 'medium'); // the baseline site sets a session cookie
  expectFinding(hsts('max-age=0'), 'recommendation', 'disabled');
  expectFinding(hsts('max-age=86400'), 'recommendation', 'short');
  expectFinding(hsts('includeSubDomains'), 'issue', 'invalid', 'low');
  expectFinding(hsts('max-age=31536000'), 'pass', 'ok_no_subdomains');
  const staticSite = run((ev) => {
    delete ev.http.https.headers['strict-transport-security'];
    ev.http.https.cookies = [];
    ev.http.page = page('<html><body>static</body></html>');
  })['https.hsts'];
  expectFinding(staticSite, 'recommendation', 'missing', 'low');
  const gap = run((ev) => {
    ev.http.https.hops = [{ url: 'https://example.co.jp/', status: 301, redirectTo: 'https://www.example.co.jp/', hsts: null }, ev.http.https.hops[0]];
  })['https.hsts'];
  expectFinding(gap, 'recommendation', 'redirect_gap', 'low');
});

test('missing headers are recommendations, never confirmed issues', () => {
  const f = run((ev) => { ev.http.https.headers = { 'content-type': ['text/html'] }; });
  for (const id of ['https.hsts', 'headers.csp', 'headers.x-content-type-options', 'headers.clickjacking']) {
    assert.equal(f[id].status, 'recommendation', id);
    assert.equal(f[id].variant, 'missing', id);
  }
  expectFinding(f['headers.referrer-policy'], 'info', 'browser_default');
  expectFinding(f['headers.permissions-policy'], 'info', 'optional');
  expectFinding(f['headers.cross-origin-policies'], 'info', 'optional');
});

test('CSP, framing and deprecated header details', () => {
  const header = (name, value) => (ev) => { ev.http.https.headers[name] = [value]; };
  expectFinding(run(header('content-security-policy', "default-src 'self' 'unsafe-inline' *"))['headers.csp'], 'recommendation', 'weak');
  expectFinding(run((ev) => {
    delete ev.http.https.headers['content-security-policy'];
    ev.http.https.headers['content-security-policy-report-only'] = ["default-src 'self'"];
  })['headers.csp'], 'recommendation', 'report_only');
  // frame-ancestors gone, X-Frame-Options takes over.
  const xfo = run((ev) => {
    ev.http.https.headers['content-security-policy'] = ["default-src 'self'; object-src 'none'; base-uri 'self'"];
    ev.http.https.headers['x-frame-options'] = ['SAMEORIGIN'];
  })['headers.clickjacking'];
  expectFinding(xfo, 'pass', 'ok');
  assert.equal(xfo.params.mechanism, 'X-Frame-Options');
  expectFinding(run((ev) => {
    ev.http.https.headers['content-security-policy'] = ["default-src 'self'"];
    ev.http.https.headers['x-frame-options'] = ['ALLOW-FROM https://partner.example'];
  })['headers.clickjacking'], 'issue', 'obsolete', 'low');
  expectFinding(run(header('x-content-type-options', 'yes'))['headers.x-content-type-options'], 'issue', 'invalid');
  expectFinding(run(header('referrer-policy', 'unsafe-url'))['headers.referrer-policy'], 'recommendation', 'leaky');
  expectFinding(run(header('referrer-policy', 'no-referrer, strict-origin-when-cross-origin'))['headers.referrer-policy'], 'pass', 'ok');
  expectFinding(run(header('x-xss-protection', '1; mode=block'))['headers.deprecated'], 'recommendation', 'present');
  expectFinding(run(header('x-xss-protection', '0'))['headers.deprecated'], 'pass', 'ok');
});

test('CORS: only credentialed reflection is a confirmed issue', () => {
  const cors = (allowOrigin, allowCredentials) => run((ev) => Object.assign(ev.http.cors, { allowOrigin, allowCredentials }))['headers.cors'];
  expectFinding(cors('https://cors-probe.invalid', true), 'issue', 'reflect_credentials', 'high');
  expectFinding(cors('https://cors-probe.invalid', false), 'info', 'public');
  expectFinding(cors('*', false), 'info', 'public');
  expectFinding(cors('*', true), 'issue', 'wildcard_credentials', 'low');
  expectFinding(cors('https://app.example.co.jp', true), 'pass', 'ok_restricted');
  expectFinding(run((ev) => { ev.http.cors = { tested: false, error: { code: 'timeout' } }; })['headers.cors'], 'unverified', 'not_tested');
});

test('cookie checks weigh session cookies and context', () => {
  const withCookies = (list, change = () => {}) => run((ev) => {
    ev.http.https.cookies = list.map((c) => cookie(c));
    change(ev);
  });
  const insecure = withCookies(['PHPSESSID=x; Path=/']);
  expectFinding(insecure['cookies.secure'], 'issue', 'session', 'low'); // HSTS is active on the baseline site
  expectFinding(insecure['cookies.httponly'], 'recommendation', 'session', 'medium');
  expectFinding(insecure['cookies.samesite'], 'recommendation', 'session', 'low');
  const noHsts = withCookies(['PHPSESSID=x; Path=/'], (ev) => { delete ev.http.https.headers['strict-transport-security']; });
  expectFinding(noHsts['cookies.secure'], 'issue', 'session', 'medium');

  const analytics = withCookies(['_ga=1; Path=/']);
  expectFinding(analytics['cookies.secure'], 'recommendation', 'other', 'low');
  expectFinding(analytics['cookies.httponly'], 'pass', 'ok_no_session');
  // A CSRF token cookie is meant to be read by scripts.
  expectFinding(withCookies(['XSRF-TOKEN=x; Secure; SameSite=Lax'])['cookies.httponly'], 'pass');
  expectFinding(withCookies(['__Host-sid=x; Secure; HttpOnly; SameSite=Lax; Domain=example.co.jp'])['cookies.secure'], 'issue', 'rejected');
  expectFinding(withCookies([])['cookies.secure'], 'not_applicable', 'no_cookies');
  // Cookie values never reach findings.
  assert.equal(JSON.stringify(withCookies(['PHPSESSID=TOPSECRET; Path=/'])).includes('TOPSECRET'), false);
});

test('SPF findings', () => {
  const spf = (change) => run((ev) => change(ev.email.spf, ev))['email.spf'];
  expectFinding(spf((s) => Object.assign(s, { status: 'missing', record: null })), 'risk', 'missing', 'medium');
  expectFinding(spf((s, ev) => {
    Object.assign(s, { status: 'missing', record: null });
    ev.email.mx = { status: 'nodata', records: [], nullMx: false, unresolvable: [] };
  }), 'recommendation', 'missing_no_mail', 'low');
  expectFinding(spf((s) => Object.assign(s, { status: 'multiple', records: ['v=spf1 -all', 'v=spf1 ~all'] })), 'issue', 'multiple', 'high');
  expectFinding(spf((s) => { s.effectiveAll = '+'; }), 'issue', 'allow_all', 'high');
  expectFinding(spf((s) => Object.assign(s, { lookups: 12, lookupLimitExceeded: true })), 'issue', 'too_many_lookups', 'medium');
  expectFinding(spf((s) => { s.effectiveAll = '?'; }), 'recommendation', 'neutral');
  expectFinding(spf((s) => { s.effectiveAll = '-'; }), 'pass', 'ok_hardfail');
  expectFinding(spf((s) => { s.status = 'error'; }), 'unverified', 'dns_error');
});

test('DMARC findings', () => {
  const dmarc = (change) => run((ev) => change(ev.email.dmarc, ev))['email.dmarc'];
  expectFinding(dmarc((d) => Object.assign(d, { status: 'missing', record: null, parsed: null })), 'risk', 'missing', 'medium');
  expectFinding(dmarc((d) => { d.parsed.policy = 'none'; }), 'recommendation', 'monitoring', 'medium');
  expectFinding(dmarc((d) => Object.assign(d.parsed, { policy: 'none', rua: [] })), 'recommendation', 'monitoring_no_reports');
  expectFinding(dmarc((d) => { d.parsed.pct = 20; }), 'recommendation', 'partial');
  expectFinding(dmarc((d) => { d.parsed.subdomainPolicy = 'none'; }), 'recommendation', 'weak_subdomains');
  expectFinding(dmarc((d) => { d.externalReports = [{ host: 'reports.vendor.example', authorized: false }]; }), 'issue', 'reports_not_authorized', 'low');
  expectFinding(dmarc((d) => Object.assign(d.parsed, { valid: false, errors: ['invalid policy p=block'] })), 'issue', 'invalid');
  expectFinding(dmarc((d) => { d.inherited = true; }), 'pass', 'ok_inherited');
  // A parked domain with p=reject does not need a reporting address.
  expectFinding(dmarc((d, ev) => {
    d.parsed.rua = [];
    d.parsed.policy = 'reject';
    ev.email.mx = { status: 'found', records: [{ preference: 0, exchange: '' }], nullMx: true, unresolvable: [] };
  }), 'pass', 'ok');
});

test('a DKIM key that cannot be found is "unverified", never an issue', () => {
  const dkim = (change) => run((ev) => change(ev.email.dkim, ev))['email.dkim'];
  const unknown = dkim((d) => Object.assign(d, { status: 'not-found', keys: [], selectorsTried: ['google', 'default'] }));
  expectFinding(unknown, 'unverified', 'selector_unknown');
  assert.equal(unknown.priority, null);
  expectFinding(dkim((d) => Object.assign(d, { status: 'none-published', keys: [], subtree: 'nxdomain' })), 'recommendation', 'none_published', 'low');
  expectFinding(dkim((d) => { d.keys[0].keyBits = 768; }), 'issue', 'weak_key', 'medium');
  expectFinding(dkim((d) => { d.keys[0].keyBits = 1024; }), 'recommendation', 'short_key', 'low');
  expectFinding(dkim((d) => Object.assign(d, { status: 'wildcard', wildcardRevoked: true, keys: [] })), 'info', 'wildcard_revoked');
});

test('MTA-STS and TLS-RPT depend on whether the domain receives mail', () => {
  const noMail = run((ev) => {
    ev.email.mx = { status: 'nodata', records: [], nullMx: false, unresolvable: [] };
    ev.email.mtaSts = { status: 'missing' };
    ev.email.tlsRpt = { status: 'missing' };
  });
  expectFinding(noMail['email.mta-sts'], 'not_applicable', 'no_mail');
  expectFinding(noMail['email.tls-rpt'], 'not_applicable', 'no_mail');
  const missing = run((ev) => {
    ev.email.mtaSts = { status: 'missing', record: null };
    ev.email.tlsRpt = { status: 'missing', record: null };
  });
  expectFinding(missing['email.mta-sts'], 'recommendation', 'missing', 'low');
  expectFinding(missing['email.tls-rpt'], 'info', 'optional');
  expectFinding(run((ev) => { ev.email.mtaSts = { status: 'invalid', record: 'v=STSv1; id=1', policyError: 'policy file returned HTTP 404' }; })['email.mta-sts'], 'issue', 'invalid', 'medium');
  expectFinding(run((ev) => { ev.email.mx.unresolvable = ['mail.gone.example']; })['email.mx'], 'issue', 'unresolvable', 'medium');
});

test('DNSSEC: unsigned is a recommendation, broken is a confirmed issue', () => {
  const dnssec = (change) => run((ev) => change(ev.dns.dnssec, ev))['dns.dnssec'];
  expectFinding(dnssec((d) => Object.assign(d, { dsStatus: 'nodata', dnskeyStatus: 'nodata', ds: [], dnskeys: [] })), 'recommendation', 'unsigned', 'low');
  expectFinding(dnssec((d) => { d.dsMatchesDnskey = false; }), 'issue', 'ds_mismatch', 'high');
  expectFinding(dnssec((d) => Object.assign(d, { dnskeyStatus: 'nodata', dnskeys: [] })), 'issue', 'no_dnskey', 'high');
  expectFinding(dnssec((d, ev) => { ev.dns.validationFailure = true; }), 'issue', 'validation_fails', 'high');
  expectFinding(dnssec((d) => { d.ds[0].algorithm = 5; }), 'recommendation', 'weak_algorithm');
  expectFinding(dnssec((d) => { d.resolverValidates = false; }), 'pass', 'ok_signed');
  expectFinding(dnssec((d) => { d.dsStatus = 'error'; }), 'unverified', 'dns_error');
});

test('name servers, CAA and dangling CNAME', () => {
  expectFinding(run((ev) => { ev.dns.caa = { status: 'missing', records: [] }; })['dns.caa'], 'recommendation', 'missing', 'low');
  expectFinding(run((ev) => { ev.dns.caa = { status: 'error', detail: 'timeout' }; })['dns.caa'], 'unverified', 'dns_error');
  expectFinding(run((ev) => {
    ev.dns.ns.records = ['ns1.example.co.jp'];
    ev.dns.nsChecks = [ev.dns.nsChecks[0]];
  })['dns.nameservers'], 'recommendation', 'single');
  expectFinding(run((ev) => { ev.dns.nsChecks[1].serial = 5; })['dns.nameservers'], 'risk', 'serial_mismatch', 'low');
  expectFinding(run((ev) => { Object.assign(ev.dns.nsChecks[1], { status: 'unreachable', serial: null }); })['dns.nameservers'], 'risk', 'unresponsive');
  const dangling = run((ev) => {
    ev.dns.host = { status: 'nxdomain', addresses: [], cnames: [{ from: 'www.example.co.jp', to: 'old-app.hosting.example' }], detail: 'NXDOMAIN' };
    delete ev.tls;
    delete ev.http;
  });
  expectFinding(dangling['dns.dangling-cname'], 'issue', 'dangling', 'high');
  expectFinding(dangling['tls.https-available'], 'unverified', 'unresolvable');
});

test('domain registration', () => {
  const domain = (change, now) => run((ev) => change(ev.domain), now);
  expectFinding(domain(() => {}, '2028-03-20T00:00:00Z')['domain.expiry'], 'risk', 'expiring', 'medium');
  expectFinding(domain(() => {}, '2028-03-28T00:00:00Z')['domain.expiry'], 'risk', 'expiring', 'high');
  expectFinding(domain(() => {}, '2028-04-05T00:00:00Z')['domain.expiry'], 'issue', 'expired', 'critical');
  expectFinding(domain((d) => { d.statuses = ['redemption period']; })['domain.expiry'], 'issue', 'pending_deletion', 'critical');
  expectFinding(domain((d) => { d.statuses = ['client hold']; })['domain.expiry'], 'issue', 'on_hold', 'high');
  expectFinding(domain((d) => Object.assign(d, { source: null, expiresAt: null, statuses: [], detail: 'no RDAP' }))['domain.expiry'], 'unverified', 'no_data');
  expectFinding(domain((d) => { d.statuses = ['active']; })['domain.lock'], 'recommendation', 'unlocked', 'low');
  expectFinding(domain((d) => Object.assign(d, { source: 'whois', statuses: [] }))['domain.lock'], 'unverified', 'no_data');
});

test('zone-level checks do not apply to shared platforms or IP targets', () => {
  const shared = run((ev) => { ev.scope.sharedPlatform = 'github.io'; });
  for (const id of ['email.spf', 'email.dmarc', 'dns.dnssec', 'dns.caa', 'domain.expiry']) expectFinding(shared[id], 'not_applicable', 'shared_platform');
  assert.equal(Object.values(shared).filter((f) => f.priority).length, 0);
});

test('web content findings', () => {
  const withPage = (html, headers = {}) => run((ev) => {
    Object.assign(ev.http.https.headers, headers);
    ev.http.page = page(html, { headers: ev.http.https.headers, cookies: ev.http.https.cookies });
  });
  const old = withPage('<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>', { server: ['Apache/2.4.6 (CentOS) PHP/7.4.33'] });
  expectFinding(old['web.outdated-components'], 'risk', 'found', 'medium');
  assert.match(old['web.outdated-components'].params.list, /PHP 7\.4\.33/);
  assert.match(old['web.outdated-components'].params.list, /jQuery 1\.12\.4/);
  assert.ok(old['web.outdated-components'].references.some((r) => r.key === 'php-supported'));
  expectFinding(old['web.version-disclosure'], 'recommendation', 'disclosed', 'low');
  expectFinding(old['web.sri'], 'recommendation', 'missing');
  expectFinding(old['web.third-party-scripts'], 'info', 'listed');
  expectFinding(old['headers.permissions-policy'], 'pass');

  expectFinding(withPage('<script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>')['web.third-party-scripts'], 'risk', 'compromised_host', 'high');
  expectFinding(withPage(`<script>const k = "sk_live_${'a'.repeat(24)}";</script>`)['web.exposed-secrets'], 'issue', 'found', 'critical');
  expectFinding(withPage('<script>const k = "AKIAIOSFODNN7EXAMPLE";</script>')['web.exposed-secrets'], 'risk', 'found', 'medium');
  expectFinding(withPage('<b>Fatal error</b>:  Uncaught Exception in <b>/var/www/a.php</b>')['web.debug-output'], 'risk', 'found', 'medium');
  expectFinding(withPage('<img src="http://www.example.co.jp/a.png">')['https.mixed-content'], 'recommendation', 'passive', 'low');
  expectFinding(withPage('<script src="http://www.example.co.jp/a.js"></script>')['https.mixed-content'], 'issue', 'active', 'medium');
  expectFinding(withPage('<form action="http://www.example.co.jp/login"></form>')['https.mixed-content'], 'issue', 'insecure_form', 'medium');
  const current = withPage('<script src="/a.js"></script>', { server: ['nginx/1.27.3'] });
  expectFinding(current['web.outdated-components'], 'pass', 'ok');
  expectFinding(current['web.version-disclosure'], 'recommendation', 'disclosed');
});

test('a rule that throws is reported as unverified instead of aborting the audit', () => {
  const findings = evaluate({ target: { host: 'x.test', isIp: false }, scope: {}, tls: { reachable: true }, http: null }, { now: NOW });
  assert.equal(findings.length, CHECKS.length);
  assert.ok(findings.every((f) => f.status));
});

test('summary: an unreachable site is "incomplete", not clean', () => {
  const ev = goodEvidence();
  ev.dns.host = { status: 'error', addresses: [], cnames: [], detail: 'timeout' };
  delete ev.tls;
  delete ev.http;
  const summary = summarize(evaluate(ev, { now: NOW }), ev);
  assert.equal(summary.overall, 'incomplete');
  assert.ok(summary.limitations.includes('site_unreachable'));
});

test('without a confirmed zone apex, zone-level checks are unverified rather than aimed at a guess', () => {
  const f = run((ev) => {
    ev.dns = { ...ev.dns, apex: { name: 'co.jp', method: 'fallback', soa: null, ad: false }, ns: { status: 'unknown', records: [] }, nsChecks: [], dnssec: null, caa: null };
    delete ev.email;
    delete ev.domain;
  });
  for (const id of ['dns.dnssec', 'dns.caa', 'dns.nameservers', 'email.spf', 'email.dmarc', 'domain.expiry', 'domain.lock']) {
    assert.equal(f[id].status, 'unverified', id);
  }
});

test('JPRS lock names count as a transfer lock', () => {
  const f = run((ev) => Object.assign(ev.domain, { source: 'whois', statuses: ['connected', 'agentchangelocked'] }));
  expectFinding(f['domain.lock'], 'pass', 'ok');
});

test('strings from the site are sanitised before they reach finding parameters', () => {
  const f = run((ev) => {
    ev.email.dmarc.externalReports = [{ host: 'evil\u001b[31m.example\u0007' + 'x'.repeat(500), authorized: false }];
  })['email.dmarc'];
  assert.equal(f.variant, 'reports_not_authorized');
  assert.equal(/[\u0000-\u001f]/.test(f.params.hosts), false);
  assert.ok(f.params.hosts.length <= 300);
});
