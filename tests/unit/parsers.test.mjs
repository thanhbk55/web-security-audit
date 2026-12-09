import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { parseHsts, parseCsp, analyzeCsp, parseSetCookie, parseSecurityTxt, parseBanner } from '../../skills/web-security-audit/scripts/lib/parse/headers.mjs';
import { parseSpf, evaluateSpf, parseDmarc, parseDkim, parseMtaStsPolicy, mxMatchesPolicy } from '../../skills/web-security-audit/scripts/lib/parse/mail.mjs';
import { scanHtml, decodeEntities } from '../../skills/web-security-audit/scripts/lib/parse/html.mjs';
import { analyzePage, findSecrets } from '../../skills/web-security-audit/scripts/lib/collect/content.mjs';
import { parseWhois } from '../../skills/web-security-audit/scripts/lib/net/whois.mjs';
import { parseRdap } from '../../skills/web-security-audit/scripts/lib/collect/domain.mjs';
import { assessComponent } from '../../skills/web-security-audit/scripts/lib/data/eol.mjs';
import { clip, redact, compareVersions } from '../../skills/web-security-audit/scripts/lib/util.mjs';

test('HSTS parsing', () => {
  const ok = parseHsts('max-age=31536000; includeSubDomains; preload');
  assert.deepEqual([ok.valid, ok.maxAge, ok.includeSubDomains, ok.preload], [true, 31536000, true, true]);
  assert.equal(parseHsts('MAX-AGE="600"').maxAge, 600);
  assert.equal(parseHsts('includeSubDomains').valid, false);
  assert.equal(parseHsts('max-age=abc').valid, false);
  assert.equal(parseHsts('max-age=1; max-age=2').valid, false);
});

test('CSP analysis', () => {
  const weak = analyzeCsp(parseCsp("default-src *; script-src 'self' 'unsafe-inline' https:"));
  assert.ok(weak.weaknesses.includes('unsafe-inline'));
  assert.ok(weak.weaknesses.includes('wildcard-source'));

  const strict = analyzeCsp(parseCsp("script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:; object-src 'none'; base-uri 'none'"));
  assert.deepEqual(strict.weaknesses, [], 'nonce + strict-dynamic neutralises the fallbacks');

  assert.ok(analyzeCsp(parseCsp('frame-ancestors none')).weaknesses.includes('no-script-restriction'));
  assert.equal(analyzeCsp(parseCsp('upgrade-insecure-requests')).upgradeInsecure, true);
  assert.deepEqual(parseCsp("default-src 'self'; DEFAULT-SRC *")['default-src'], ["'self'"], 'first directive wins');
});

test('Set-Cookie parsing never keeps the value', () => {
  const c = parseSetCookie('PHPSESSID=super-secret-value; Path=/; HttpOnly');
  assert.equal(c.name, 'PHPSESSID');
  assert.equal(JSON.stringify(c).includes('super-secret-value'), false);
  assert.deepEqual([c.secure, c.httpOnly, c.sameSite, c.sessionLike], [false, true, null, true]);

  assert.equal(parseSetCookie('_ga=GA1.2.3; Secure').sessionLike, false);
  assert.equal(parseSetCookie('XSRF-TOKEN=abc; Secure').scriptReadable, true);
  assert.deepEqual(parseSetCookie('__Host-id=1; Secure; Path=/').problems, []);
  assert.ok(parseSetCookie('__Host-id=1; Secure; Path=/; Domain=example.com').problems.includes('prefix-host-scope'));
  assert.ok(parseSetCookie('__Secure-id=1; Path=/').problems.includes('prefix-requires-secure'));
  assert.ok(parseSetCookie('__Http-id=1; Secure; Path=/').problems.includes('prefix-requires-httponly'));
  assert.ok(parseSetCookie('sid=1; SameSite=None').problems.includes('samesite-none-insecure'));
  assert.equal(parseSetCookie('old=; Max-Age=0').deleted, true);
});

test('security.txt and banner parsing', () => {
  const st = parseSecurityTxt('# comment\nContact: mailto:sec@example.com\nExpires: 2030-01-01T00:00:00Z\nPreferred-Languages: en, ja\n');
  assert.equal(st.contact.length, 1);
  assert.equal(st.expires, '2030-01-01T00:00:00.000Z');
  assert.equal(parseSecurityTxt('<html>404</html>').contact.length, 0);
  assert.deepEqual(parseBanner('Apache/2.4.57 (Debian) OpenSSL/3.0.11'), [{ name: 'Apache', version: '2.4.57' }, { name: 'OpenSSL', version: '3.0.11' }]);
  assert.deepEqual(parseBanner('cloudflare'), []);
});

test('SPF parsing', () => {
  const spf = parseSpf('v=spf1 ip4:192.0.2.0/24 a mx:mail.example.com include:_spf.google.com exists:%{i}.x.example ~all');
  assert.equal(spf.all, '~');
  assert.deepEqual(spf.errors, []);
  assert.equal(spf.terms.length, 6);
  assert.equal(parseSpf('v=spf1 redirect=_spf.example.com').redirect, '_spf.example.com');
  assert.equal(parseSpf('v=spf1 ptr -all').usesPtr, true);
  assert.ok(parseSpf('v=spf1 include -all').errors.length > 0);
  assert.ok(parseSpf('v=spf1 bogus:thing -all').errors.length > 0);
  assert.ok(parseSpf('spf1 -all').errors.length > 0);
});

const txt = (records) => async (name) => {
  const found = records[name];
  if (found === undefined) return { status: 'nxdomain', records: [], observedAt: 't' };
  return { status: found.length ? 'found' : 'nodata', records: found.map((text) => ({ text })), observedAt: 't' };
};

test('SPF evaluation counts DNS lookups like a receiver', async () => {
  const records = { 'a.test': ['v=spf1 include:one.test include:two.test a mx -all'], 'one.test': ['v=spf1 include:three.test ~all'], 'two.test': ['v=spf1 ip4:192.0.2.1 ~all'], 'three.test': ['v=spf1 a ~all'] };
  const res = await evaluateSpf('a.test', txt(records));
  assert.equal(res.status, 'found');
  assert.equal(res.lookups, 6); // include×3 + a + mx + nested a
  assert.equal(res.lookupLimitExceeded, false);
  assert.equal(res.effectiveAll, '-');

  const many = { 'b.test': [`v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:i${i}.test`).join(' ')} -all`] };
  for (let i = 0; i < 11; i++) many[`i${i}.test`] = ['v=spf1 ip4:192.0.2.1 -all'];
  assert.equal((await evaluateSpf('b.test', txt(many))).lookupLimitExceeded, true);

  assert.equal((await evaluateSpf('none.test', txt({ 'none.test': ['google-site-verification=x'] }))).status, 'missing');
  assert.equal((await evaluateSpf('two.test', txt({ 'two.test': ['v=spf1 -all', 'v=spf1 ~all'] }))).status, 'multiple');

  const redirect = await evaluateSpf('r.test', txt({ 'r.test': ['v=spf1 redirect=_spf.r.test'], '_spf.r.test': ['v=spf1 ip4:192.0.2.1 -all'] }));
  assert.equal(redirect.effectiveAll, '-');

  const loop = await evaluateSpf('l.test', txt({ 'l.test': ['v=spf1 include:m.test -all'], 'm.test': ['v=spf1 include:l.test -all'] }));
  assert.ok(loop.errors.some((e) => e.includes('loop')));

  const voids = await evaluateSpf('v.test', txt({ 'v.test': ['v=spf1 include:x1.test include:x2.test include:x3.test -all'] }));
  assert.equal(voids.voidLookups, 3);
});

test('DMARC parsing follows RFC 9989', () => {
  const p = parseDmarc('v=DMARC1; p=reject; sp=none; np=reject; rua=mailto:a@example.com,mailto:b@example.org!10m; adkim=s');
  assert.deepEqual([p.valid, p.policy, p.subdomainPolicy, p.nonexistentPolicy, p.adkim], [true, 'reject', 'none', 'reject', 's']);
  assert.deepEqual(p.rua, ['mailto:a@example.com', 'mailto:b@example.org']);
  const noPolicy = parseDmarc('v=DMARC1; rua=mailto:a@example.com');
  assert.deepEqual([noPolicy.valid, noPolicy.policy], [true, 'none'], 'missing p= is treated as p=none');
  assert.equal(parseDmarc('p=reject; v=DMARC1').valid, false, 'v must come first');
  assert.equal(parseDmarc('v=DMARC1; p=block').valid, false);
  assert.equal(parseDmarc('v=DMARC1; p=quarantine; pct=25').pct, 25);
  assert.equal(parseDmarc('v=DMARC1; p=reject; t=y').testing, true);
});

test('DKIM key size is read from the published key', () => {
  for (const bits of [1024, 2048]) {
    const { publicKey } = generateKeyPairSync('rsa', { modulusLength: bits });
    const record = `v=DKIM1; k=rsa; p=${publicKey.export({ type: 'spki', format: 'der' }).toString('base64')}`;
    assert.equal(parseDkim(record).keyBits, bits);
  }
  assert.equal(parseDkim('v=DKIM1; p=').revoked, true);
  assert.equal(parseDkim('v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=').keyBits, 256);
  assert.equal(parseDkim('v=DKIM1; p=not base64!').valid, false);
  assert.equal(parseDkim('v=DKIM1; t=y:s; p=').testing, true);
});

test('MTA-STS policy parsing and MX matching', () => {
  const policy = parseMtaStsPolicy('version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 86400\r\n');
  assert.deepEqual(policy.errors, []);
  assert.equal(mxMatchesPolicy('mail.example.com.', policy.mx), true);
  assert.equal(mxMatchesPolicy('a.example.net', policy.mx), true);
  assert.equal(mxMatchesPolicy('a.b.example.net', policy.mx), false, 'wildcard covers one label only');
  assert.equal(mxMatchesPolicy('evil.com', policy.mx), false);
  assert.ok(parseMtaStsPolicy('mode: enforce').errors.length >= 2);
});

test('HTML scanner extracts what the checks need and survives junk', () => {
  const doc = scanHtml(`<!-- <script src="http://commented.out/x.js"></script> -->
    <SCRIPT SRC='https://cdn.example/a.js' integrity="sha384-x" crossorigin></SCRIPT>
    <script>var a = "<b>not a tag</b>";</script>
    <link rel="stylesheet" href=/style.css><img src="http://img.example/p.png" alt=">">
    <meta name="Generator" content="WordPress 6.4.2"><meta http-equiv="Content-Security-Policy" content="default-src 'self'">
    <form action="/login" method=POST><input type=PASSWORD name=p></form><base href="https://base.example/">
    <a href="&#x6a;avascript:alert(1)">x</a><unclosed`);
  assert.equal(doc.scripts.length, 1);
  assert.equal(doc.scripts[0].integrity, 'sha384-x');
  assert.equal(doc.inlineScripts.length, 1);
  assert.equal(doc.hasPasswordField, true);
  assert.equal(doc.forms[0].method, 'post');
  assert.equal(doc.baseHref, 'https://base.example/');
  assert.equal(doc.metas.find((m) => m.name === 'generator').content, 'WordPress 6.4.2');
  assert.equal(decodeEntities('&amp;&lt;&#65;&#x42;&bogus;&#99999999;'), '&<AB&bogus;&#99999999;');
  assert.doesNotThrow(() => scanHtml('<'.repeat(5000)));
  assert.doesNotThrow(() => scanHtml('<script>'.repeat(2000)));
});

test('page analysis: mixed content, SRI, libraries, third parties', () => {
  const html = `<html><head>
    <script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/vue@2.6.14/dist/vue.min.js" integrity="sha384-abc" crossorigin="anonymous"></script>
    <script src="https://cdn.polyfill.io/v2/polyfill.min.js"></script>
    <script src="https://www.googletagmanager.com/gtm.js?id=GTM-X"></script>
    <script src="/local.js"></script><script src="https://static.example.co.jp/own.js"></script>
    <script src="http://www.example.co.jp/insecure.js"></script>
    <link rel="stylesheet" href="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.7/css/bootstrap.min.css">
    </head><body><img src="http://www.example.co.jp/a.png"><form action="http://www.example.co.jp/post"></form></body></html>`;
  const p = analyzePage(html, 'https://www.example.co.jp/', { siteDomains: ['example.co.jp'], headers: { server: ['Apache/2.4.6 (CentOS) PHP/7.4.33'] } });
  assert.deepEqual(p.thirdPartyScriptHosts, ['cdn.jsdelivr.net', 'cdn.polyfill.io', 'code.jquery.com', 'www.googletagmanager.com']);
  assert.deepEqual(p.compromisedHosts, ['cdn.polyfill.io']);
  assert.equal(p.sri.candidates, 3);
  assert.equal(p.sri.missing.length, 2);
  assert.equal(p.mixed.active.length, 1);
  assert.equal(p.mixed.passive.length, 1);
  assert.equal(p.mixed.forms.length, 1);
  assert.deepEqual(p.libraries.map((l) => `${l.name} ${l.version}`).sort(), ['Bootstrap 3.3.7', 'Vue.js 2.6.14', 'jQuery 1.12.4']);
  assert.ok(p.versionDisclosures.some((d) => d.product === 'PHP' && d.version === '7.4.33'));
  assert.ok(p.technologies.some((t) => t.name === 'Apache HTTP Server' && t.version === '2.4.6'));
});

test('secret detection redacts what it finds', () => {
  const hits = findSecrets('key="AKIAIOSFODNN7EXAMPLE"; const s = "sk_live_' + 'a'.repeat(24) + '"; -----BEGIN RSA PRIVATE KEY-----\n' + 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC'.repeat(2));
  assert.deepEqual(hits.map((h) => h.type).sort(), ['aws-access-key-id', 'private-key', 'stripe-secret-key']);
  for (const hit of hits) assert.ok(hit.preview.includes('redacted'));
  assert.equal(JSON.stringify(hits).includes('AKIAIOSFODNN7EXAMPLE'), false);
  assert.deepEqual(findSecrets('pk_live_abc AIzaSyPublicLookingKey0000000000000000000 nothing secret here'), []);
});

test('WHOIS and RDAP parsing keep registration facts only', () => {
  const jp = parseWhois('[Domain Name]  EXAMPLE.JP\n[Registrant]  Example Corp\n[Expires on]  2031/03/31\n[Lock Status]  DomainTransferLocked\n');
  assert.equal(jp.expiresAt, '2031-03-31T00:00:00.000Z');
  assert.ok(jp.statuses.includes('DomainTransferLocked'));
  assert.equal(JSON.stringify(jp).includes('Example Corp'), false);
  assert.equal(parseWhois('a. [ドメイン名] EXAMPLE.CO.JP\nk. [状態] Connected (2027/01/31)\n').expiresAt, '2027-01-31T00:00:00.000Z');
  assert.equal(parseWhois('Domain Name: EXAMPLE.COM\nRegistry Expiry Date: 2027-08-13T04:00:00Z\nRegistrar: Example Registrar LLC\nDomain Status: clientTransferProhibited https://icann.org/epp\n').expiresAt, '2027-08-13T04:00:00.000Z');
  assert.equal(parseWhois('No match!!\n').found, false);

  const rdap = parseRdap({
    status: ['client transfer prohibited'],
    events: [{ eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' }],
    entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]] }, { roles: ['registrant'], vcardArray: ['vcard', [['fn', {}, 'text', 'Private Person']]] }],
    secureDNS: { delegationSigned: true },
  });
  assert.equal(rdap.registrar, 'Example Registrar');
  assert.equal(rdap.delegationSigned, true);
  assert.equal(JSON.stringify(rdap).includes('Private Person'), false);
});

test('end-of-life assessment is date-aware and conservative', () => {
  const now = new Date('2026-12-08T00:00:00Z');
  assert.equal(assessComponent('PHP', '7.4.33', now).kind, 'eol');
  assert.equal(assessComponent('PHP', '8.1.30', now).kind, 'eol');
  assert.equal(assessComponent('PHP', '8.2.20', now), null, 'supported until the end of 2026');
  assert.equal(assessComponent('PHP', '8.2.20', new Date('2027-01-02T00:00:00Z')).kind, 'eol');
  assert.equal(assessComponent('PHP', '8.4.1', now), null);
  assert.equal(assessComponent('jQuery', '1.12.4', now).kind, 'vulnerable');
  assert.equal(assessComponent('jQuery', '3.7.1', now), null);
  assert.equal(assessComponent('Bootstrap', '3.3.7', now).kind, 'eol');
  assert.equal(assessComponent('Bootstrap', '5.3.3', now), null);
  assert.equal(assessComponent('Apache HTTP Server', '2.2.15', now).kind, 'eol');
  assert.equal(assessComponent('Apache HTTP Server', '2.4.6', now), null, 'old 2.4 builds are often vendor-patched');
  assert.equal(assessComponent('Microsoft IIS', '8.5', now).kind, 'eol');
  assert.equal(assessComponent('Microsoft IIS', '10.0', now), null);
  assert.equal(assessComponent('nginx', '1.14.0', now), null, 'no claim without vendor data');
  assert.equal(assessComponent('PHP', 'not-a-version', now), null);
});

test('utility helpers', () => {
  assert.equal(clip('a\u0000b‮c\n\nd', 100), 'a b c d');
  assert.equal(clip('x'.repeat(50), 10).length, 10);
  assert.equal(redact('AKIAIOSFODNN7EXAMPLE').startsWith('AKIAIO'), true);
  assert.equal(compareVersions('3.5.0', '3.10.1'), -1);
  assert.equal(compareVersions('1.13', '1.13.0'), 0);
});

test('hostile markup cannot stall the scanners (linear time on ~1.5 MB inputs)', () => {
  const size = 1_500_000;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const hostile = {
    'unclosed scripts': fill('<script>'),
    'unclosed comments': fill('<!--'),
    'unclosed tags': fill('<a '),
    'unterminated quotes': fill('<a "'),
    'unclosed titles': fill('<title>'),
    'blank after stack trace': `Stack trace:${' '.repeat(size)}`,
    'many stack trace prefixes': fill('Stack trace: \n'),
    'java frames': fill('at a.b('),
    'error page quotes': fill("Server Error in '"),
    'database urls': fill('mysql://a:b'),
    'secret prefixes': fill('sk_live_'),
    'entities': fill('&#x'),
  };
  for (const [name, html] of Object.entries(hostile)) {
    const started = process.hrtime.bigint();
    analyzePage(html, 'https://www.example.co.jp/', {});
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(ms < 1500, `${name}: took ${Math.round(ms)} ms`);
  }
  const started = process.hrtime.bigint();
  parseWhois(`Domain Name: X\n${'\n'.repeat(60_000)}${' '.repeat(4000)}`);
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 1500, 'WHOIS text with blank-line flood');
});

test('scanner details: title, unclosed constructs, oversized attributes', () => {
  assert.equal(scanHtml('<TITLE lang="ja">  サンプル &amp; Co.  </TITLE>').title, 'サンプル & Co.');
  assert.equal(scanHtml('<p>no title</p>').title, null);
  // Everything after an unclosed comment or script is inert, as in a browser.
  assert.equal(scanHtml('<script src="/a.js"></script><!-- <script src="/b.js"></script>').scripts.length, 1);
  const unclosed = scanHtml('<script>var x = 1; <form action="http://x/"><input type="password">');
  assert.equal(unclosed.forms.length, 0);
  assert.equal(unclosed.inlineScripts.length, 1);
  // A ">" inside a quoted attribute does not end the tag.
  assert.equal(scanHtml('<img alt="a > b" src="/x.png">').embeds[0].src, '/x.png');
  // Huge attribute blobs (inline images) are skipped, the scan continues.
  const big = scanHtml(`<img src="data:image/png;base64,${'A'.repeat(40_000)}"><script src="/after.js"></script>`);
  assert.equal(big.scripts[0].src, '/after.js');
});
