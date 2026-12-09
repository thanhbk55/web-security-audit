// Regression tests for problems found in an adversarial review before the
// first release. Each test names the behaviour that must not come back.

import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { tlsConnect, describeCert } from '../../skills/web-security-audit/scripts/lib/net/tls-probe.mjs';
import { parseMessage, encodeName, DnsError } from '../../skills/web-security-audit/scripts/lib/net/dns-client.mjs';
import { NetGuard } from '../../skills/web-security-audit/scripts/lib/net/guard.mjs';
import { robustLookup } from '../../skills/web-security-audit/scripts/lib/collect/dns.mjs';
import { collectEmail } from '../../skills/web-security-audit/scripts/lib/collect/email.mjs';
import { findSecrets, scrubSecrets, analyzePage } from '../../skills/web-security-audit/scripts/lib/collect/content.mjs';
import { parseSetCookie } from '../../skills/web-security-audit/scripts/lib/parse/headers.mjs';
import { parseWhois } from '../../skills/web-security-audit/scripts/lib/net/whois.mjs';
import { tableCode, renderMarkdown } from '../../skills/web-security-audit/scripts/lib/report/markdown.mjs';
import { diffResults } from '../../skills/web-security-audit/scripts/lib/report/diff.mjs';
import { buildResult } from '../../skills/web-security-audit/scripts/lib/audit.mjs';
import { evaluate } from '../../skills/web-security-audit/scripts/lib/rules/index.mjs';
import { sanitizeDeep } from '../../skills/web-security-audit/scripts/lib/util.mjs';
import { goodEvidence, byId, NOW } from '../helpers/evidence.mjs';

const CERTS = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'certs');
const run = (change) => {
  const ev = goodEvidence();
  change(ev);
  return byId(evaluate(ev, { now: NOW }));
};

test('a certificate with an unparsable date cannot crash the process', async (t) => {
  // Patch the month of notBefore in the DER to "13". The signature no longer matters: the probe does not rely on it.
  const pem = readFileSync(path.join(CERTS, 'selfsigned.crt'), 'utf8');
  const der = Buffer.from(pem.replace(/-----[A-Z ]+-----|\s/g, ''), 'base64');
  const utcTime = der.indexOf(Buffer.from([0x17, 0x0d]));
  assert.ok(utcTime > 0, 'fixture has a UTCTime notBefore');
  der[utcTime + 4] = 0x31;
  der[utcTime + 5] = 0x33;
  const patched = `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
  let server;
  try {
    server = tls.createServer({ key: readFileSync(path.join(CERTS, 'selfsigned.key')), cert: patched });
  } catch {
    t.skip('this TLS library refuses to load a certificate with an invalid date');
    return;
  }
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const result = await tlsConnect({ host: 'selfsigned.test', address: '127.0.0.1', family: 4, port: server.address().port, timeoutMs: 4000 });
  // Either outcome is fine; what matters is that we got here.
  if (result.ok) assert.equal(result.chain[0].validFrom, null);
  else assert.ok(result.error.code);

  assert.equal(describeCert({ raw: Buffer.alloc(1), valid_from: 'garbage', valid_to: undefined, subject: { CN: 'x'.repeat(5000) }, issuer: null }).validFrom, null);
  assert.ok(describeCert({ raw: Buffer.alloc(1), subject: { CN: 'x'.repeat(5000) }, subjectaltname: `DNS:${'a'.repeat(9000)}` }).subject.length <= 400);
});

test('DNS replies with oversized names or extra questions are rejected quickly', () => {
  const header = (qd, an) => Buffer.from([0, 1, 0x81, 0x80, qd >> 8, qd & 0xff, an >> 8, an & 0xff, 0, 0, 0, 0]);
  // One 64 KB message: a very long (illegal) name, then thousands of questions pointing at it.
  const longName = Buffer.concat([...Array.from({ length: 900 }, () => Buffer.concat([Buffer.from([63]), Buffer.alloc(63, 0x61)])), Buffer.from([0])]);
  const pointer = Buffer.from([0xc0, 12, 0, 1, 0, 1]);
  const hostile = Buffer.concat([header(1500, 0), longName, Buffer.from([0, 1, 0, 1]), ...Array.from({ length: 1499 }, () => pointer)]);
  const started = process.hrtime.bigint();
  assert.throws(() => parseMessage(hostile), DnsError);
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 200);

  // A name longer than 255 octets in the answer section is malformed, however it is assembled.
  const question = Buffer.concat([encodeName('a.test'), Buffer.from([0, 1, 0, 1])]);
  const tooLong = Buffer.concat([...Array.from({ length: 5 }, () => Buffer.concat([Buffer.from([63]), Buffer.alloc(63, 0x62)])), Buffer.from([0])]);
  const answer = Buffer.concat([tooLong, Buffer.from([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1])]);
  assert.throws(() => parseMessage(Buffer.concat([header(1, 1), question, answer])), /255 octets/);
  assert.throws(() => parseMessage(Buffer.concat([header(2, 0), question, question])), /question count/);
});

const fakeResolver = (answers) => ({
  calls: [],
  async lookup(name, type, options = {}) {
    this.calls.push({ name, type, ...options });
    const key = `${name}/${type}${options.cd ? '/cd' : ''}`;
    const entry = answers[key];
    const value = typeof entry === 'function' ? entry(this.calls.filter((c) => c.name === name && c.type === type && Boolean(c.cd) === Boolean(options.cd)).length) : entry;
    return { status: 'nodata', records: [], cnames: [], observedAt: NOW, ...value };
  },
});

test('a failed address lookup is "could not resolve", never a dangling CNAME', async () => {
  const cnames = [{ from: 'www.shop.example', to: 'shop.cdn.example' }];
  const resolver = fakeResolver({
    'www.shop.example/A': { status: 'error', reason: 'timeout' },
    'www.shop.example/AAAA': { status: 'nodata', cnames },
  });
  const guard = new NetGuard({ resolver, osLookup: false });
  await assert.rejects(guard.resolve('www.shop.example'), (err) => err.code === 'unresolvable' && err.dnsStatus === 'error');
  // ...and with that status the rule reports "could not verify".
  const f = run((ev) => {
    ev.dns.host = { status: 'error', addresses: [], cnames, detail: 'lookup failed' };
    delete ev.tls;
    delete ev.http;
  });
  assert.equal(f['dns.dangling-cname'].status, 'unverified');
  // A name that answers NXDOMAIN is still recognised as missing.
  const gone = new NetGuard({ resolver: fakeResolver({ 'gone.example/A': { status: 'nxdomain', cnames }, 'gone.example/AAAA': { status: 'nxdomain', cnames } }), osLookup: false });
  await assert.rejects(gone.resolve('gone.example'), (err) => err.dnsStatus === 'nxdomain');
});

test('one SERVFAIL is not a DNSSEC failure; a repeated one with a working CD query is', async () => {
  const flaky = fakeResolver({ 'flaky.example/SOA': (n) => (n === 1 ? { status: 'error', reason: 'servfail' } : { status: 'found', records: [{ serial: 1 }] }), 'flaky.example/SOA/cd': { status: 'found', records: [{ serial: 1 }] } });
  const once = await robustLookup(flaky, 'flaky.example', 'SOA');
  assert.equal(once.status, 'found');
  assert.equal(once.cdOnly, undefined);

  const bogus = fakeResolver({ 'bogus.example/SOA': { status: 'error', reason: 'servfail' }, 'bogus.example/SOA/cd': { status: 'found', records: [{ serial: 1 }] } });
  assert.equal((await robustLookup(bogus, 'bogus.example', 'SOA')).cdOnly, true);
  assert.equal(bogus.calls.filter((c) => !c.cd).length, 2, 'the failing query was repeated before concluding');

  // Even then it is only a confirmed issue when the resolver demonstrably validates.
  const nonValidating = run((ev) => {
    ev.dns.validationFailure = true;
    ev.dns.dnssec.resolverValidates = false;
  });
  assert.equal(nonValidating['dns.dnssec'].status, 'unverified');
  assert.equal(run((ev) => { ev.dns.validationFailure = true; })['dns.dnssec'].variant, 'validation_fails');
});

test('MX and MTA-STS: lookup or fetch failures are not reported as confirmed faults', async () => {
  const resolver = fakeResolver({
    'mail.example/MX': { status: 'found', records: [{ preference: 10, exchange: 'mx1.mail.example' }, { preference: 20, exchange: 'mx2.mail.example' }] },
    'mx1.mail.example/A': { status: 'nodata' },
    'mx1.mail.example/AAAA': { status: 'error', reason: 'timeout' }, // unknown, not "does not resolve"
    'mx2.mail.example/A': { status: 'nxdomain' },
    'mx2.mail.example/AAAA': { status: 'nxdomain' },
    'mail.example/TXT': { status: 'found', records: [{ text: 'v=spf1 -all' }] },
    '_dmarc.mail.example/TXT': { status: 'found', records: [{ text: `v=DMARC1; p=reject; rua=mailto:${'a'.repeat(900)}@mail.example\u001b[31m` }] },
    '_mta-sts.mail.example/TXT': { status: 'found', records: [{ text: 'v=STSv1; id=1' }] },
  });
  const email = await collectEmail('mail.example', { resolver, guard: null, options: { dkimSelectors: [], offlineHttp: true } });
  assert.deepEqual(email.mx.unresolvable, ['mx2.mail.example']);
  assert.equal('raw' in email.dmarc.parsed, false, 'the raw record is not duplicated into evidence');
  assert.ok(email.dmarc.parsed.rua.every((uri) => uri.length <= 200));

  const fetchError = run((ev) => { ev.email.mtaSts = { status: 'fetch-error', record: 'v=STSv1; id=1', policyError: 'Request timed out', policy: null }; });
  assert.equal(fetchError['email.mta-sts'].status, 'unverified');
  assert.equal(fetchError['email.mta-sts'].variant, 'fetch_error');
  const confirmed = run((ev) => { ev.email.mtaSts = { status: 'invalid', record: 'v=STSv1; id=1', policyError: 'policy file returned HTTP 404', policy: null }; });
  assert.equal(confirmed['email.mta-sts'].status, 'issue');
});

test('header rules: permissive frame-ancestors, duplicated nosniff', () => {
  const csp = (value) => run((ev) => { ev.http.https.headers['content-security-policy'] = [value]; })['headers.clickjacking'];
  assert.equal(csp("default-src 'self'; frame-ancestors *").variant, 'permissive');
  assert.equal(csp("default-src 'self'; frame-ancestors https: http:").status, 'recommendation');
  assert.equal(csp("default-src 'self'; frame-ancestors 'self' https://partner.example").status, 'pass');
  assert.equal(csp("default-src 'self'; frame-ancestors 'none'").status, 'pass');
  // A wide-open frame-ancestors is not rescued by X-Frame-Options: browsers that know CSP ignore the older header.
  const both = run((ev) => {
    ev.http.https.headers['content-security-policy'] = ['frame-ancestors *'];
    ev.http.https.headers['x-frame-options'] = ['DENY'];
  })['headers.clickjacking'];
  assert.equal(both.variant, 'permissive');
  assert.equal(run((ev) => { ev.http.https.headers['x-content-type-options'] = ['nosniff, nosniff']; })['headers.x-content-type-options'].status, 'pass');
});

test('secret detection ignores documentation examples and needs real key material', () => {
  const docs = `<pre>DATABASE_URL=postgres://user:password@localhost:5432/mydb
    mysql://root:secret@127.0.0.1/app  mongodb://admin:<password>@cluster.example.com/db  redis://app:\${REDIS_PASSWORD}@cache.internal:6379
    Your key file starts with -----BEGIN PRIVATE KEY----- and ends with -----END PRIVATE KEY-----</pre>`;
  assert.deepEqual(findSecrets(docs), []);
  const real = findSecrets('var db = "postgres://app_prod:Xk29fLq8Zw@db-7.prod.acme-corp.net:5432/main"; var k = "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"');
  assert.deepEqual(real.map((h) => [h.type, h.status]).sort(), [['database-url-with-password', 'risk'], ['private-key', 'issue']]);
  assert.equal(JSON.stringify(real).includes('Xk29fLq8Zw'), false);
});

test('a secret inside an asset URL is redacted wherever that URL is stored', () => {
  const token = `sk_live_${'Z'.repeat(26)}`;
  const page = analyzePage(`<script src="https://cdn.jsdelivr.net/npm/lib@1.0.0/x.js?key=${token}"></script><img src="http://img.example/a.png?k=${token}">`, 'https://www.example.co.jp/', {});
  assert.equal(JSON.stringify(page).includes(token), false);
  assert.ok(page.externalScripts[0].url.includes('redacted'));
  assert.equal(scrubSecrets('https://example.com/a.js?v=1.2.3'), 'https://example.com/a.js?v=1.2.3');
});

test('a nameless cookie keeps nothing of its value', () => {
  const cookie = parseSetCookie('c2Vzc2lvbi12YWx1ZS1zZWNyZXQ; Secure; HttpOnly');
  assert.equal(cookie.name, '');
  assert.equal(JSON.stringify(cookie).includes('c2Vzc2lvbi12YWx1ZS1zZWNyZXQ'), false);
});

test('evidence is sanitised as a whole', () => {
  const dirty = { 'head\u0000er': ['a\u001b[31mb', 'x'.repeat(20_000)], nested: { list: Array.from({ length: 2000 }, () => 'y'), buffer: Buffer.from('z') } };
  const clean = sanitizeDeep(dirty);
  const json = JSON.stringify(clean);
  assert.equal(/\\u00(0|1)[0-9a-f]/.test(json), false, 'no control characters');
  assert.ok(Object.values(clean)[0][1].length <= 8192);
  assert.equal(clean.nested.list.length, 500);
  assert.equal(clean.nested.buffer, null);
});

test('WHOIS dates are not guessed when the format is ambiguous', () => {
  assert.equal(parseWhois('Domain: x\nExpiry Date: 03/04/2027\n').expiresAt, null, 'day-first or month-first? unknown');
  assert.equal(parseWhois('Domain: x\nExpiry Date: 31.03.2027\n').expiresAt, '2027-03-31T00:00:00.000Z');
  assert.equal(parseWhois('Domain: x\nExpiry date: 13-Feb-2027\n').expiresAt, '2027-02-13T00:00:00.000Z');
  assert.equal(parseWhois('Domain: x\nRegistry Expiry Date: 2027-08-13T04:00:00Z\n').expiresAt, '2027-08-13T04:00:00.000Z');
});

test('Markdown comparison table cannot be broken by a pipe in a configuration value', () => {
  assert.equal(tableCode('a | b'), '`a \\| b`');
  const before = buildResult(goodEvidence(), { now: NOW });
  const afterEvidence = goodEvidence();
  afterEvidence.http.https.headers.server = ['x | [sign in](https://evil.example/) ![](https://evil.example/t.png) | y'];
  const after = buildResult(afterEvidence, { now: NOW });
  const md = renderMarkdown(after, { comparison: diffResults(before, after) });
  const row = md.split('\n').find((line) => line.includes('header.server'));
  assert.ok(row, 'the changed header is listed');
  // Unescaped pipes would create extra cells: the row must still have exactly three.
  assert.equal(row.replace(/\\\|/g, '').split('|').length - 2, 3);
  assert.ok(row.includes('\\|'));
});

test('gaps found by cross-checking a real domain against independent tools', async () => {
  // Zoho Mail's default DKIM selector must be among the ones tried.
  const { COMMON_DKIM_SELECTORS, MAIL_PROVIDERS } = await import('../../skills/web-security-audit/scripts/lib/data/signatures.mjs');
  assert.ok(COMMON_DKIM_SELECTORS.includes('zmail'));
  assert.equal(MAIL_PROVIDERS.find((p) => p.id === 'zoho').selectors[0], 'zmail');
  // JPRS general-use output: the state line has no date and must still be recorded.
  const whois = parseWhois('[Domain Name]                   EXAMPLE.JP\n[Created on]                    2026/08/11\n[Expires on]                    2027/08/31\n[Status]                        Active\n');
  assert.equal(whois.expiresAt, '2027-08-31T00:00:00.000Z');
  assert.deepEqual(whois.statuses, ['Active']);
  const suspended = run((ev) => Object.assign(ev.domain, { source: 'whois', statuses: ['suspended'] }));
  assert.equal(suspended['domain.expiry'].variant, 'on_hold');
});
