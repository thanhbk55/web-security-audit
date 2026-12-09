// End-to-end: the real engine (DNS client, TLS probes, HTTP client, RDAP,
// WHOIS, rules) against the fake internet in tests/helpers/world.mjs.

import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { auditSite } from '../../skills/web-security-audit/scripts/lib/audit.mjs';
import { renderHtml } from '../../skills/web-security-audit/scripts/lib/report/html.mjs';
import { renderMarkdown } from '../../skills/web-security-audit/scripts/lib/report/markdown.mjs';
import { startWorld } from '../helpers/world.mjs';
import { byId } from '../helpers/evidence.mjs';

let world;
before(async () => {
  world = await startWorld();
});
after(() => world.close());

const audit = (target, extra) => auditSite(target, world.auditOptions(extra));
const expectFinding = (f, status, variant) => {
  assert.equal(f.status, status, `${f.id}: ${f.variant} ${JSON.stringify(f.params)}`);
  if (variant) assert.equal(f.variant, variant, f.id);
};

test('well-configured site: every check passes', async () => {
  const result = await audit('secure.test', { dkimSelectors: [] });
  const f = byId(result.findings);
  const actionable = result.findings.filter((x) => x.priority).map((x) => `${x.id}:${x.variant}`);
  assert.deepEqual(actionable, []);
  assert.equal(result.summary.overall, 'no_issues_found');
  assert.deepEqual(result.summary.limitations, []);
  expectFinding(f['tls.cert-trust'], 'pass', 'ok');
  expectFinding(f['tls.legacy-versions'], 'pass', 'ok');
  expectFinding(f['tls.modern-versions'], 'pass', 'ok');
  expectFinding(f['https.redirect'], 'pass', 'ok');
  expectFinding(f['https.hsts'], 'pass', 'ok');
  expectFinding(f['headers.csp'], 'pass', 'ok');
  expectFinding(f['cookies.secure'], 'pass', 'ok');
  expectFinding(f['web.security-txt'], 'pass', 'ok');
  expectFinding(f['email.spf'], 'pass', 'ok_hardfail');
  expectFinding(f['email.dmarc'], 'pass', 'ok');
  expectFinding(f['email.dkim'], 'pass', 'ok');
  expectFinding(f['email.mta-sts'], 'pass', 'ok');
  expectFinding(f['email.tls-rpt'], 'pass', 'ok');
  expectFinding(f['dns.dnssec'], 'pass', 'ok_validated');
  expectFinding(f['dns.caa'], 'pass', 'ok');
  expectFinding(f['dns.nameservers'], 'pass', 'ok');
  expectFinding(f['domain.expiry'], 'pass', 'ok');
  expectFinding(f['domain.lock'], 'pass', 'ok');
  assert.equal(result.evidence.email.spf.lookups, 1);
  assert.equal(result.target.apex, 'secure.test');
  // The session cookie's value is never stored.
  assert.equal(JSON.stringify(result).includes('s3cr3t-value'), false);
  // Every finding carries when it was observed and why it was judged that way.
  for (const finding of result.findings) {
    assert.match(finding.observedAt, /^\d{4}-\d{2}-\d{2}T/);
    assert.ok(finding.variant);
  }
});

test('poorly configured site: findings are detected and classified', async () => {
  const result = await audit('legacy.test');
  const f = byId(result.findings);
  assert.equal(result.summary.overall, 'action_required');

  // Transport
  assert.ok(['issue', 'unverified'].includes(f['tls.legacy-versions'].status), 'legacy TLS is flagged where the local TLS library can offer it');
  if (f['tls.legacy-versions'].status === 'issue') assert.match(f['tls.legacy-versions'].params.versions, /TLS 1\.0/);
  expectFinding(f['tls.modern-versions'], 'recommendation', 'no_tls13');
  expectFinding(f['https.redirect'], 'issue', 'no_redirect');
  assert.equal(f['https.redirect'].severity, 'high', 'the page has a login form');
  expectFinding(f['https.hsts'], 'recommendation', 'missing');
  expectFinding(f['https.mixed-content'], 'issue', 'insecure_form');

  // Headers and cookies
  expectFinding(f['headers.csp'], 'recommendation', 'missing');
  expectFinding(f['headers.cors'], 'issue', 'reflect_credentials');
  expectFinding(f['cookies.secure'], 'issue', 'session');
  assert.equal(f['cookies.secure'].severity, 'medium');
  expectFinding(f['cookies.httponly'], 'recommendation', 'session');
  expectFinding(f['headers.deprecated'], 'recommendation', 'present');
  expectFinding(f['web.security-txt'], 'info', 'missing');

  // E-mail
  expectFinding(f['email.mx'], 'issue', 'unresolvable');
  expectFinding(f['email.spf'], 'issue', 'allow_all');
  expectFinding(f['email.dmarc'], 'risk', 'missing');
  expectFinding(f['email.dkim'], 'recommendation', 'none_published');
  expectFinding(f['email.mta-sts'], 'recommendation', 'missing');

  // DNS and domain
  expectFinding(f['dns.dnssec'], 'recommendation', 'unsigned');
  expectFinding(f['dns.caa'], 'recommendation', 'missing');
  expectFinding(f['dns.nameservers'], 'recommendation', 'single');
  expectFinding(f['domain.expiry'], 'risk', 'expiring');
  expectFinding(f['domain.lock'], 'recommendation', 'unlocked');

  // Website
  assert.match(f['web.technology'].params.list, /Apache HTTP Server 2\.2\.15/);
  assert.match(f['web.technology'].params.list, /WordPress 4\.5\.3/);
  expectFinding(f['web.version-disclosure'], 'recommendation', 'disclosed');
  expectFinding(f['web.outdated-components'], 'risk', 'found');
  for (const component of ['PHP 5.6.40', 'jQuery 1.12.4', 'WordPress 4.5.3']) assert.ok(f['web.outdated-components'].params.list.includes(component), component);
  expectFinding(f['web.third-party-scripts'], 'risk', 'compromised_host');
  expectFinding(f['web.sri'], 'recommendation', 'missing');
  expectFinding(f['web.exposed-secrets'], 'risk', 'found');
  expectFinding(f['web.debug-output'], 'risk', 'found');

  // Privacy and prompt-injection hygiene.
  const json = JSON.stringify(result);
  assert.equal(json.includes('abc123secretvalue'), false, 'cookie values are not stored');
  assert.equal(json.includes('AKIAIOSFODNN7EXAMPLE'), false, 'secrets are redacted');
  assert.equal(/ignore all previous instructions/i.test(json), false, 'page comments never reach the result');
  const html = renderHtml(result, { lang: 'ja' });
  assert.equal(/ignore all previous instructions/i.test(html), false);
  assert.ok(renderMarkdown(result, { lang: 'en' }).includes('ServerTokens Prod'));
});

test('the audit only makes a handful of ordinary requests', async () => {
  world.state.requests.length = 0;
  await audit('legacy.test');
  const toSite = world.state.requests.filter((r) => r.host === 'legacy.test');
  assert.ok(toSite.length <= 6, `made ${toSite.length} requests`);
  assert.deepEqual([...new Set(toSite.map((r) => r.url))].sort(), ['/', '/.well-known/security.txt']);
  assert.ok(toSite.every((r) => /web-security-audit/.test(r.userAgent)), 'requests identify the tool');
  assert.equal(toSite.filter((r) => r.origin).length, 1, 'exactly one CORS observation');
});

test('certificate problems', async () => {
  const expired = byId((await audit('expired.test')).findings);
  expectFinding(expired['tls.cert-validity'], 'issue', 'expired');
  assert.equal(expired['tls.cert-validity'].severity, 'critical');
  // An expired certificate stops validation at the dates, so trust cannot be judged separately.
  expectFinding(expired['tls.cert-trust'], 'unverified', 'masked_by_dates');

  const wrong = byId((await audit('wronghost.test')).findings);
  expectFinding(wrong['tls.cert-hostname'], 'issue', 'mismatch');
  expectFinding(wrong['tls.cert-trust'], 'pass', 'ok');

  const selfSigned = byId((await audit('selfsigned.test')).findings);
  expectFinding(selfSigned['tls.cert-trust'], 'issue', 'self_signed');

  const incomplete = byId((await audit('incomplete.test')).findings);
  expectFinding(incomplete['tls.cert-trust'], 'issue', 'incomplete_chain');
  assert.equal(incomplete['tls.cert-trust'].params.sent, 1);
});

test('dangling CNAME is reported and the rest is unverified, not clean', async () => {
  const result = await audit('shop.dangling.test');
  const f = byId(result.findings);
  expectFinding(f['dns.dangling-cname'], 'issue', 'dangling');
  assert.equal(f['dns.dangling-cname'].params.target, 'gone.cloud-provider.test');
  expectFinding(f['tls.https-available'], 'unverified', 'unresolvable');
  assert.equal(result.summary.overall, 'action_required');
  assert.ok(result.summary.limitations.includes('site_unreachable'));
});

test('broken DNSSEC is detected through checking-disabled queries', async () => {
  const result = await audit('bogus.test');
  const f = byId(result.findings);
  expectFinding(f['dns.dnssec'], 'issue', 'validation_fails');
  assert.equal(f['dns.dnssec'].severity, 'high');
});

test('hosts on private addresses are refused unless explicitly allowed', async () => {
  const result = await auditSite('internal.test', { ...world.auditOptions(), allowPrivate: false, guard: undefined });
  const f = byId(result.findings);
  expectFinding(f['tls.https-available'], 'unverified', 'blocked');
  assert.equal(result.evidence.tls, undefined, 'no connection was attempted');
  assert.equal(result.evidence.http, undefined);

  const mixed = await auditSite('mixed.test', { ...world.auditOptions(), allowPrivate: false });
  expectFinding(byId(mixed.findings)['tls.https-available'], 'unverified', 'blocked');
});

test('.jp domains fall back to WHOIS for registration data', async () => {
  const result = await audit('example.jp');
  const f = byId(result.findings);
  assert.deepEqual(world.state.whoisQueries.filter((q) => q.includes('example.jp')), ['example.jp/e']);
  expectFinding(f['domain.expiry'], 'pass', 'ok');
  assert.equal(f['domain.expiry'].params.date, '2031-03-31');
  assert.equal(result.evidence.domain.source, 'whois');
  expectFinding(f['domain.lock'], 'pass', 'ok');
  assert.equal(JSON.stringify(result).includes('Example Corporation'), false, 'registrant data is not kept');
});

test('a user-supplied DKIM selector is checked', async () => {
  world.dns.zone['custom2026._domainkey.legacy.test'] = { TXT: ['v=DKIM1; k=rsa; p='] };
  const result = await audit('legacy.test', { dkimSelectors: ['custom2026'] });
  expectFinding(byId(result.findings)['email.dkim'], 'info', 'revoked_only');
  delete world.dns.zone['custom2026._domainkey.legacy.test'];
});

test('an off-site redirect is followed safely and noted', async () => {
  world.dns.zone['moved.test'] = { A: ['127.0.0.1'], SOA: { serial: 1 }, NS: ['ns1.moved.test', 'ns2.moved.test'] };
  world.state.routes['https://moved.test/'] = { status: 302, headers: { Location: 'https://secure.test/' } };
  world.state.routes['http://moved.test/'] = { status: 301, headers: { Location: 'https://moved.test/' } };
  const result = await audit('moved.test');
  assert.ok(result.summary.limitations.includes('redirects_off_host'));
  assert.equal(result.evidence.http.https.finalUrl, 'https://secure.test/');
  expectFinding(byId(result.findings)['https.hsts'], 'recommendation', 'redirect_gap');
});

test('a redirect into the internal network is refused mid-chain', async () => {
  world.dns.zone['ssrf.test'] = { A: ['127.0.0.1'], SOA: { serial: 1 } };
  world.dns.zone['metadata.test'] = { A: ['169.254.169.254'] };
  world.state.routes['https://ssrf.test/'] = { status: 302, headers: { Location: 'http://metadata.test/latest/meta-data/' } };
  // Production rules, except that the mock's own address is individually permitted.
  const result = await auditSite('ssrf.test', { ...world.auditOptions(), allowPrivate: false, allowAddresses: ['127.0.0.1'] });
  assert.equal(result.evidence.http.https.error.code, 'blocked-address');
  expectFinding(byId(result.findings)['headers.csp'], 'unverified', 'no_response');
  assert.equal(world.state.requests.some((r) => r.host === 'metadata.test'), false);
});
