import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { buildResult } from '../../skills/web-security-audit/scripts/lib/audit.mjs';
import { renderHtml, renderBatchHtml, esc, notesToHtml } from '../../skills/web-security-audit/scripts/lib/report/html.mjs';
import { renderMarkdown, codeSpan, mdText } from '../../skills/web-security-audit/scripts/lib/report/markdown.mjs';
import { renderBatchCsv, renderFindingsCsv, renderBatchMarkdown, csvCell } from '../../skills/web-security-audit/scripts/lib/report/csv.mjs';
import { diffResults } from '../../skills/web-security-audit/scripts/lib/report/diff.mjs';
import { parseSiteList, parseCsv, summarizeBatch } from '../../skills/web-security-audit/scripts/lib/batch.mjs';
import { saveRun, loadPrevious, hostDirName } from '../../skills/web-security-audit/scripts/lib/history.mjs';
import { goodEvidence, page, cookie, NOW } from '../helpers/evidence.mjs';

const HOSTILE = '"><script>alert(1)</script><img src=x onerror=alert(2)>`${7*7}`|';

function weakEvidence() {
  const ev = goodEvidence();
  ev.http.https.headers = { 'content-type': ['text/html'], server: [`Apache/2.2.15 ${HOSTILE}`], 'x-powered-by': ['PHP/5.6.40'] };
  ev.http.https.cookies = [cookie('PHPSESSID=x; Path=/')];
  ev.http.page = page(`<title>${HOSTILE}</title><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script><form><input type="password"></form>`, { headers: ev.http.https.headers, cookies: ev.http.https.cookies });
  ev.email.dmarc = { status: 'missing', records: [], parsed: null, externalReports: [], observedAt: NOW };
  ev.email.spf.record = `v=spf1 include:${HOSTILE} ~all`;
  ev.dns.caa = { status: 'missing', records: [], observedAt: NOW };
  ev.tls.versions.TLSv1.status = 'supported';
  return ev;
}
const weak = () => buildResult(weakEvidence(), { now: NOW, label: `Client ${HOSTILE}` });
const good = () => buildResult(goodEvidence(), { now: NOW });

test('HTML report escapes everything that comes from the audited site', () => {
  const html = renderHtml(weak(), { lang: 'en', brand: { name: HOSTILE, client: HOSTILE }, notes: `**bold** ${HOSTILE}\n- item <b>x</b>` });
  assert.equal(html.includes('<script>alert(1)</script>'), false);
  assert.equal(/<img src=x/i.test(html), false);
  assert.equal(/onerror=alert/i.test(html.replace(/&[a-z#0-9]+;/g, '')) && /<[^>]+onerror=/i.test(html), false);
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  // No active content and no network loads at all.
  assert.equal(/<script/i.test(html), false);
  assert.equal(/<(link|iframe|object|embed)\b/i.test(html), false);
  assert.equal(/\ssrc="https?:/i.test(html), false);
  assert.match(html, /<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'">/);
  assert.match(html, /<html lang="en">/);
  // Every link is one of our catalogued https references.
  for (const m of html.matchAll(/href="([^"]*)"/g)) assert.match(m[1], /^https:\/\//);
});

test('HTML report content: summary, priorities, evidence, snippets, scope', () => {
  const result = weak();
  const html = renderHtml(result, { lang: 'en' });
  assert.ok(html.includes('Executive summary'));
  assert.ok(html.includes('Scope and limitations'));
  assert.ok(html.includes('does not guarantee the security'));
  assert.ok(html.includes('DMARC'));
  assert.ok(html.includes('ServerTokens Prod'), 'Apache-specific remediation is shown for an Apache site');
  assert.ok(html.includes('_dmarc.example.co.jp.'), 'DNS record example uses the audited domain');
  assert.ok(html.includes('rfc9989'));
  for (const f of result.findings.filter((x) => x.priority)) assert.ok(html.includes(`id="${f.id.replace(/[^a-z0-9]+/gi, '-')}"`), `${f.id} has a detail card`);
  // No claim of safety anywhere, even for a clean result.
  const clean = renderHtml(good(), { lang: 'en' });
  assert.equal(/\b(is|are) (fully |completely )?(secure|safe)\b/i.test(clean.replace(/does not (prove|mean)[^.]*\./gi, '')), false);
  assert.ok(clean.includes('No issues found in the checked scope'));
});

test('Japanese report is fully localised', () => {
  const html = renderHtml(weak(), { lang: 'ja', brand: { name: 'サンプル株式会社' } });
  assert.match(html, /<html lang="ja">/);
  for (const phrase of ['総評', '推奨される対応', '診断の範囲と限界', '確認済みの問題', 'なりすましメール対策', 'サンプル株式会社']) assert.ok(html.includes(phrase), phrase);
  // No English UI strings leak into the Japanese report.
  for (const leak of ['Executive summary', 'Recommended action', 'Why it matters', 'Confirmed issue', 'Could not verify']) assert.equal(html.includes(leak), false, leak);
  const md = renderMarkdown(weak(), { lang: 'ja' });
  assert.ok(md.includes('## 総評'));
});

test('branding: logo must be a data URI image, colour must be a hex value', () => {
  const logo = `data:image/png;base64,${Buffer.from('fake').toString('base64')}`;
  const html = renderHtml(good(), { brand: { name: 'ACME', logoDataUri: logo, color: '#0b5fff' } });
  assert.ok(html.includes(`<img src="${logo}" alt="">`));
  assert.ok(html.includes(':root{--accent:#0b5fff}'));
  const bad = renderHtml(good(), { brand: { name: 'ACME', logoDataUri: 'https://evil.example/x.png', color: 'red;background:url(https://evil.example)' } });
  assert.equal(bad.includes('evil.example'), false);
});

test('Markdown output cannot be broken out of by evidence values', () => {
  assert.equal(codeSpan('a`b'), '``a`b``');
  assert.equal(codeSpan('`x`'), '`` `x` ``');
  assert.equal(codeSpan('line1\nline2'), '`line1 line2`');
  assert.equal(mdText('a|b*c_[d]<e>'), 'a\\|b\\*c\\_\\[d\\]\\<e\\>');
  const md = renderMarkdown(weak(), { lang: 'en' });
  assert.equal(md.includes('<script>alert(1)</script>') && !md.includes('`'), false);
  for (const line of md.split('\n').filter((l) => l.includes('alert(1)'))) {
    assert.ok(/`[^`]*alert\(1\)|\\<script\\>/.test(line), `hostile text is fenced or escaped: ${line.slice(0, 80)}`);
  }
  assert.ok(md.startsWith('# Website Security Configuration Report'));
});

test('notes renderer supports a small Markdown subset and escapes HTML', () => {
  const html = notesToHtml('## Heading\nFirst **bold** and `code`.\n\n- one <i>x</i>\n- two\n\nLast.');
  assert.equal(html, '<h4>Heading</h4>\n<p>First <strong>bold</strong> and <code>code</code>.</p>\n<ul><li>one &lt;i&gt;x&lt;/i&gt;</li><li>two</li></ul>\n<p>Last.</p>');
  assert.equal(esc(`<a href="x">'&`), '&lt;a href=&quot;x&quot;&gt;&#39;&amp;');
});

test('CSV cells are quoted and formula injection is neutralised', () => {
  assert.equal(csvCell('=HYPERLINK("http://evil")'), `"'=HYPERLINK(""http://evil"")"`);
  assert.equal(csvCell('+1'), "'+1");
  assert.equal(csvCell('-1'), "'-1");
  assert.equal(csvCell('@SUM(A1)'), "'@SUM(A1)");
  assert.equal(csvCell('plain'), 'plain');
  assert.equal(csvCell('a,b\n"c"'), '"a,b\n""c"""');
});

test('diff detects new, resolved and changed findings and configuration changes', () => {
  const before = weak();
  const afterEv = weakEvidence();
  afterEv.email.dmarc = goodEvidence().email.dmarc; // fixed
  afterEv.tls.versions.TLSv1.status = 'not-supported'; // fixed
  afterEv.dns.nsChecks[1].serial = 1; // new problem
  afterEv.http.https.cookies = [cookie('PHPSESSID=x; Path=/; Secure')]; // partially fixed → different finding state
  const after = buildResult(afterEv, { now: NOW });
  const diff = diffResults(before, after);
  assert.deepEqual(diff.resolved.map((e) => e.id).sort(), ['cookies.secure', 'email.dmarc', 'tls.legacy-versions']);
  assert.deepEqual(diff.new.map((e) => e.id), ['dns.nameservers']);
  assert.ok(diff.facts.some((f) => f.key === 'email.dmarc' && f.before === null && f.after.startsWith('v=DMARC1')));
  assert.equal(diff.hasChanges, true);

  const same = diffResults(before, weak());
  assert.equal(same.hasChanges, false);
  assert.ok(same.unchangedActionable > 3);

  // An item that can no longer be verified is "changed", not "resolved".
  const unverifiedEv = weakEvidence();
  unverifiedEv.email.dmarc = { status: 'error', detail: 'timeout', records: [], observedAt: NOW };
  const unverified = diffResults(before, buildResult(unverifiedEv, { now: NOW }));
  assert.equal(unverified.resolved.some((e) => e.id === 'email.dmarc'), false);
  assert.equal(unverified.changed.find((e) => e.id === 'email.dmarc').direction, 'unverified');

  const html = renderHtml(after, { lang: 'en', comparison: diff });
  assert.ok(html.includes('Changes since the previous check'));
  assert.ok(html.includes('Resolved (3)'));
  const md = renderMarkdown(after, { lang: 'ja', comparison: diff });
  assert.ok(md.includes('前回診断からの変化'));
});

test('history: runs are stored per host and the previous one can be loaded', async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'wsa-history-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  assert.equal(await loadPrevious(dir, 'www.example.co.jp'), null);
  const first = weak();
  const a = await saveRun(dir, first.target.host, { 'result.json': JSON.stringify(first), '../../escape.txt': 'x' }, { date: new Date('2026-11-01T00:00:00Z') });
  const b = await saveRun(dir, first.target.host, { 'result.json': JSON.stringify(good()) }, { date: new Date('2026-12-01T00:00:00Z') });
  const sameSecond = await saveRun(dir, first.target.host, { 'result.json': JSON.stringify(good()) }, { date: new Date('2026-12-01T00:00:00Z') });
  assert.notEqual(b.dir, sameSecond.dir, 'two runs in the same second do not overwrite each other');
  assert.ok(a.paths['../../escape.txt'].startsWith(a.dir), 'file names cannot escape the run directory');
  assert.deepEqual((await readdir(dir)).sort(), ['www.example.co.jp']);
  const latest = await loadPrevious(dir, 'www.example.co.jp');
  assert.equal(latest.result.summary.overall, 'no_issues_found');
  const older = await loadPrevious(dir, 'www.example.co.jp', { before: b.runName });
  assert.equal(older.result.summary.overall, first.summary.overall);
  for (const hostile of ['../../etc/passwd', '..', '.hidden', 'a/b\\c', 'C:\\Windows']) {
    const name = hostDirName(hostile);
    assert.equal(/[\\/]|\.\.|^\./.test(name), false, `${hostile} → ${name}`);
  }
  assert.equal(hostDirName('2001:db8::1'), '2001_db8__1');
});

test('site lists: CSV, JSON and plain text', () => {
  const csv = '﻿URL,名称,dkim_selector\r\nhttps://www.example.co.jp/,"サンプル, 株式会社",google\r\nexample.org,,\r\n\r\nexample.org,dup,\r\n';
  assert.deepEqual(parseSiteList(csv, 'csv'), [
    { target: 'https://www.example.co.jp/', label: 'サンプル, 株式会社', dkimSelectors: ['google'] },
    { target: 'example.org', label: undefined, dkimSelectors: [] },
  ]);
  assert.deepEqual(parseSiteList('example.com,Example Inc\nexample.net\n', 'csv').map((s) => [s.target, s.label]), [['example.com', 'Example Inc'], ['example.net', undefined]]);
  assert.deepEqual(parseSiteList('domain;name\nexample.com;A', 'csv')[0], { target: 'example.com', label: 'A', dkimSelectors: [] });
  assert.deepEqual(parseSiteList('["a.example", {"url": "b.example", "name": "B", "dkimSelectors": ["s1", "bad selector!"]}, 42]', 'json'), [
    { target: 'a.example', label: undefined, dkimSelectors: [] },
    { target: 'b.example', label: 'B', dkimSelectors: ['s1'] },
  ]);
  assert.equal(parseSiteList('{"sites": ["a.example"]}', 'json').length, 1);
  assert.deepEqual(parseSiteList('# my sites\nexample.com\n\nexample.net # staging\n', 'txt').map((s) => s.target), ['example.com', 'example.net']);
  assert.throws(() => parseSiteList('{"nope": 1}', 'json'));
  assert.deepEqual(parseCsv('a,"b ""q"" c",d\n'), [['a', 'b "q" c', 'd']]);
});

test('batch summary aggregates across sites', () => {
  const second = buildResult({ ...goodEvidence(), target: { ...goodEvidence().target, host: 'shop.example.org', displayHost: 'shop.example.org' } }, { now: NOW });
  const batch = summarizeBatch([good(), weak(), second], [{ input: 'not a domain', error: 'Not a valid domain' }], { now: new Date(NOW) });
  assert.equal(batch.totals.sites, 3);
  assert.equal(batch.sites[0].host, 'www.example.co.jp');
  assert.ok(batch.sites[0].priorities.P2 > 0, 'most urgent site first');
  assert.equal(batch.common[0].sites.length, 1);
  assert.equal(batch.sites[0].certDaysLeft, 52);
  const csv = renderBatchCsv(batch, { lang: 'ja' });
  assert.ok(csv.startsWith('﻿'));
  assert.equal(csv.trim().split('\r\n').length, 4);
  const findings = renderFindingsCsv([weak()], { lang: 'en' });
  assert.ok(findings.includes('email.dmarc'));
  assert.ok(renderBatchMarkdown(batch, { lang: 'en' }).includes('Most common action items across sites'));
  const html = renderBatchHtml(batch, { lang: 'ja', brand: { name: 'サンプル株式会社' } });
  assert.ok(html.includes('診断できなかったサイト'));
  assert.equal(/<script/i.test(html), false);
});

test('CAA example does not pin the current issuer when a CDN or platform manages the certificate', async () => {
  const { remediationSnippets } = await import('../../skills/web-security-audit/scripts/lib/data/snippets.mjs');
  const ev = goodEvidence();
  ev.dns.caa = { status: 'missing', records: [], observedAt: NOW };
  const finding = buildResult(ev, { now: NOW }).findings.find((f) => f.id === 'dns.caa');
  assert.match(remediationSnippets(finding, ev)[0].code, /0 issue "letsencrypt\.org"/, 'own server: the current issuer is a sensible suggestion');
  ev.http.page.technologies = [{ name: 'Cloudflare', category: 'cdn', stack: 'cloudflare', version: null, source: 'server header' }];
  const managed = remediationSnippets(finding, ev)[0].code;
  assert.equal(managed.includes('letsencrypt.org'), false);
  assert.match(managed, /CAA records that Cloudflare\s*\n?; documents/);
});

test('Japanese reports translate evidence labels and stock values, and leave site data alone', () => {
  const html = renderHtml(weak(), { lang: 'ja' });
  assert.ok(html.includes('の応答</dt>'));
  assert.ok(html.includes('ヘッダーなし'));
  assert.equal(/<dt>Response from /.test(html), false);
  assert.ok(html.includes('Secure なし; HttpOnly なし; SameSite なし'));
  // English output is untouched.
  assert.ok(renderHtml(weak(), { lang: 'en' }).includes('<dt>Response from https://www.example.co.jp/</dt>'));
});
