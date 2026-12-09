// Report templates and languages.
//
// A template may leave detail out; it may not change what a finding is, drop
// the scope and limitations, or let site-supplied text become markup. These
// tests hold every registered template and every registered language to that.

import test from 'node:test';
import assert from 'node:assert/strict';
import { buildResult } from '../../skills/web-security-audit/scripts/lib/audit.mjs';
import { renderHtml } from '../../skills/web-security-audit/scripts/lib/report/html.mjs';
import { renderMarkdown } from '../../skills/web-security-audit/scripts/lib/report/markdown.mjs';
import { diffResults } from '../../skills/web-security-audit/scripts/lib/report/diff.mjs';
import { LOCALES, colon, daysText, describe, formatDate, getLocale, labelSep, localizeEvidence } from '../../skills/web-security-audit/scripts/lib/report/i18n.mjs';
import { TEMPLATES, TEMPLATE_NAMES, reportFileName, templateName } from '../../skills/web-security-audit/scripts/lib/report/templates.mjs';
import { checkLocale } from '../../tools/check-locale.mjs';
import { goodEvidence, page, cookie, NOW } from '../helpers/evidence.mjs';

const HOSTILE = '"><script>alert(1)</script><img src=x onerror=alert(2)>`${7*7}`|';
const LANGS = Object.keys(LOCALES);

function weakEvidence() {
  const ev = goodEvidence();
  ev.http.https.headers = { 'content-type': ['text/html'], server: [`Apache/2.2.15 ${HOSTILE}`], 'x-powered-by': ['PHP/5.6.40'] };
  ev.http.https.cookies = [cookie('PHPSESSID=x; Path=/')];
  ev.http.page = page(`<title>${HOSTILE}</title><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script><form><input type="password"></form>`, { headers: ev.http.https.headers, cookies: ev.http.https.cookies });
  ev.email.dmarc = { status: 'missing', records: [], parsed: null, externalReports: [], observedAt: NOW };
  ev.dns.caa = { status: 'missing', records: [], observedAt: NOW };
  ev.tls.versions.TLSv1.status = 'supported';
  return ev;
}
const weak = (label) => buildResult(weakEvidence(), { now: NOW, label });
const good = () => buildResult(goodEvidence(), { now: NOW });
const actionable = (result) => result.findings.filter((f) => f.priority);
const text = (html) => html.replace(/<style>[\s\S]*?<\/style>/, '').replace(/<[^>]+>/g, ' ');

test('template registry: names, file names and fallback', () => {
  assert.deepEqual(TEMPLATE_NAMES, ['full', 'executive', 'checklist', 'periodic']);
  assert.equal(reportFileName('full', 'ja', 'html'), 'report.ja.html', 'the full report keeps its original file name');
  assert.equal(reportFileName('checklist', 'en', 'md'), 'checklist.en.md');
  assert.equal(templateName('nonsense'), 'full');
  assert.equal(templateName('constructor'), 'full', 'inherited property names are not templates');
  for (const lang of LANGS) {
    for (const t of Object.values(TEMPLATES)) {
      assert.ok(LOCALES[lang].ui[t.title], `${lang}: title for ${t.file}`);
      assert.equal(/[:：]/.test(LOCALES[lang].ui[t.title]), false, `${lang}: the ${t.file} title is followed by ": host", so it has no colon of its own`);
    }
  }
});

test('every template keeps the scope, the limitations and the disclaimer, and never says the site is secure', () => {
  const ev = weakEvidence();
  ev.http.https.challenge = 'cloudflare';
  const result = buildResult(ev, { now: NOW });
  const { ui, limitations } = LOCALES.en;
  for (const template of TEMPLATE_NAMES) {
    for (const out of [renderHtml(result, { template }), renderMarkdown(result, { template }), renderHtml(good(), { template }), renderMarkdown(good(), { template })]) {
      assert.ok(out.includes(ui.scope), `${template}: scope heading`);
      assert.ok(out.includes('It is not a penetration test'), `${template}: scope limits`);
      assert.ok(out.includes('does not guarantee the security'), `${template}: disclaimer`);
      assert.ok(out.includes('its absence is not a vulnerability in itself'), `${template}: classification legend`);
      assert.equal(/\b(is|are) (fully |completely )?(secure|safe)\b/i.test(out.replace(/does not (prove|mean)[^.]*\./gi, '')), false, `${template}: no claim of safety`);
    }
    assert.ok(renderHtml(result, { template }).includes(esc(limitations.bot_challenge)), `${template}: HTML shows the limitation of this run`);
    if (template !== 'checklist') assert.ok(renderMarkdown(result, { template }).includes('bot-protection challenge'), `${template}: Markdown shows the limitation of this run`);
  }
});
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

test('every template escapes site-supplied text and stays free of active content', () => {
  for (const template of TEMPLATE_NAMES) {
    const html = renderHtml(weak(`Client ${HOSTILE}`), { template, brand: { name: HOSTILE, client: HOSTILE }, notes: `note ${HOSTILE}` });
    assert.equal(/<script/i.test(html), false, template);
    assert.equal(/<img src=x/i.test(html), false, template);
    assert.equal(/<(link|iframe|object|embed|form|input)\b/i.test(html), false, template);
    assert.match(html, /<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'">/);
    for (const m of html.matchAll(/href="([^"]*)"/g)) assert.match(m[1], /^https:\/\//, template);
    const md = renderMarkdown(weak(`Client ${HOSTILE}`), { template });
    for (const line of md.split('\n').filter((l) => l.includes('alert(1)'))) {
      assert.ok(/`[^`]*alert\(1\)|\\<script\\>/.test(line), `${template}: hostile text is fenced or escaped: ${line.slice(0, 80)}`);
    }
  }
});

test('no template changes how a finding is classified', () => {
  const result = weak();
  const en = LOCALES.en;
  for (const template of TEMPLATE_NAMES) {
    const html = text(renderHtml(result, { template }));
    for (const f of actionable(result)) {
      const title = en.checks[f.id].title;
      assert.ok(html.includes(title.replace(/&/g, '&amp;')), `${template}: lists ${f.id}`);
    }
  }
  // Where a template shows a finding's classification, it is the same one the full report shows.
  for (const f of actionable(result).filter((x) => x.priority !== 'P3')) {
    const label = en.status[f.status];
    const card = new RegExp(`${en.checks[f.id].title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[\\s\\S]{0,400}`);
    assert.ok(renderMarkdown(result, { template: 'executive' }).match(card)?.[0].includes(label), `executive keeps "${label}" for ${f.id}`);
    assert.ok(renderMarkdown(result, { template: 'checklist' }).match(card)?.[0].includes(label), `checklist keeps "${label}" for ${f.id}`);
  }
});

test('executive template: decisions and reasons, without evidence tables or configuration snippets', () => {
  const result = weak();
  const html = renderHtml(result, { template: 'executive' });
  const md = renderMarkdown(result, { template: 'executive' });
  assert.ok(html.includes('Executive Summary') && md.startsWith('# Website Security Configuration Report (Executive Summary): '));
  assert.ok(html.includes('Items that need attention'));
  assert.ok(html.includes('Why it matters') && html.includes('Recommended action'));
  assert.ok(html.includes('are in the full report'));
  for (const out of [html, md]) {
    assert.equal(out.includes('What was observed'), false, 'no evidence block');
    assert.equal(out.includes('ServerTokens Prod'), false, 'no configuration snippet');
    assert.equal(out.includes('Checks that passed'), false, 'no list of passed checks');
  }
  assert.ok(html.length < renderHtml(result, { template: 'full' }).length * 0.75, 'noticeably shorter than the full report');
  // P3 items are listed briefly rather than dropped.
  const later = actionable(result).filter((f) => f.priority === 'P3');
  assert.ok(later.length > 0);
  assert.ok(html.includes('Further improvements, when convenient'));
  // A clean result says so, without an empty heading pretending there is work.
  const clean = renderHtml(good(), { template: 'executive' });
  assert.ok(clean.includes('No action items were identified in the checked scope.'));
  assert.equal(clean.includes('Further improvements'), false);
});

test('checklist template: one task per action item, most urgent first, ready for an issue tracker', () => {
  const result = weak();
  const md = renderMarkdown(result, { template: 'checklist' });
  const tasks = md.split('\n').filter((line) => line.startsWith('- [ ] **'));
  assert.equal(tasks.length, actionable(result).length, 'exactly one task per action item');
  const order = [...md.matchAll(/^## (P[123]) · /gm)].map((m) => m[1]);
  assert.deepEqual(order, [...order].sort(), 'groups run from P1 to P3');
  assert.ok(md.includes('ServerTokens Prod'), 'stack-specific example is included');
  assert.ok(md.includes('**What was observed**'), 'evidence is included so the fix can be verified');
  // Everything belonging to a task is indented under it, so the list does not break apart when pasted.
  const firstTask = md.indexOf('- [ ] **');
  const nextHeading = md.indexOf('\n## ', firstTask);
  for (const line of md.slice(firstTask, nextHeading).split('\n')) {
    assert.ok(line === '' || line.startsWith('- [ ] ') || line.startsWith('  '), `task content is indented: "${line.slice(0, 50)}"`);
  }
  const html = renderHtml(result, { template: 'checklist' });
  for (const f of actionable(result)) assert.ok(html.includes(`id="${f.id.replace(/[^a-z0-9]+/gi, '-')}"`), `${f.id} has a task card`);
  assert.equal((html.match(/class="signoff"/g) ?? []).length, actionable(result).length);
  assert.ok(html.includes('>Owner<') && html.includes('>Due<') && html.includes('>Done<'));
  assert.ok(renderHtml(good(), { template: 'checklist' }).includes('No action items were identified in the checked scope.'));
});

test('periodic template: changes since the previous check, expiry dates and open items', () => {
  const before = weak();
  const afterEv = weakEvidence();
  afterEv.email.dmarc = goodEvidence().email.dmarc; // fixed
  afterEv.dns.nsChecks[1].serial = 1; // new problem
  const after = buildResult(afterEv, { now: NOW });
  const comparison = diffResults(before, after);

  const first = renderHtml(after, { template: 'periodic' });
  assert.ok(first.includes('This is the first recorded check of this website'), 'no previous result: says so instead of showing an empty comparison');

  const html = renderHtml(after, { template: 'periodic', comparison });
  const md = renderMarkdown(after, { template: 'periodic', comparison });
  assert.ok(html.includes('Website Security Configuration Periodic Report') && html.includes('Current status'));
  assert.match(text(html), /Since the check of \d{4}-\d{2}-\d{2}: 1 resolved, 1 new, 0 changed\./);
  assert.match(md, /Open items unchanged since the previous check: \d+\./);
  assert.ok(html.includes('pill--new'), 'items that appeared in this period are marked');
  assert.match(md, /Nameserver consistency \*\*\(New\)\*\*|\*\*\(New\)\*\*/);
  // Dates to keep in view: counted from the day of the check.
  assert.ok(html.includes('Dates to keep in view'));
  assert.match(md, /\| Certificate expires \| \d{4}-\d{2}-\d{2} \| 52 days \|/);
  assert.match(md, /\| Domain expires \| \d{4}-\d{2}-\d{2} \| \d+ days \|/);

  const expiredEv = goodEvidence();
  expiredEv.tls.chain[0].validTo = new Date(new Date(NOW).getTime() - 3 * 86_400_000).toISOString();
  expiredEv.domain.expiresAt = null;
  const expired = renderMarkdown(buildResult(expiredEv, { now: NOW }), { template: 'periodic' });
  assert.match(expired, /\| Certificate expires \| \d{4}-\d{2}-\d{2} \| expired 3 days ago \|/);
  assert.match(expired, /\| Domain expires \| – \| unknown \|/);
});

test('every language renders every template completely', async () => {
  const before = weak();
  const afterEv = weakEvidence();
  afterEv.email.dmarc = goodEvidence().email.dmarc;
  const after = buildResult(afterEv, { now: NOW });
  const comparison = diffResults(before, after);
  for (const lang of LANGS) {
    const locale = getLocale(lang);
    assert.deepEqual((await checkLocale(lang)).errors, [], `${lang}: tools/check-locale.mjs`);
    for (const template of TEMPLATE_NAMES) {
      const html = renderHtml(after, { lang, template, comparison });
      const md = renderMarkdown(after, { lang, template, comparison });
      assert.ok(html.includes(`<html lang="${locale.meta.htmlLang}">`), `${lang}/${template}: lang attribute`);
      assert.ok(html.includes(esc(locale.ui[TEMPLATES[template].title])), `${lang}/${template}: title`);
      assert.ok(html.includes(esc(locale.ui.disclaimer)) && md.includes(locale.ui.disclaimer), `${lang}/${template}: disclaimer`);
      // No placeholder is left unfilled, and nothing rendered as "undefined".
      const prose = text(html.replace(/<pre>[\s\S]*?<\/pre>/g, '').replace(/<code>[\s\S]*?<\/code>/g, ''));
      assert.equal(/\{[a-z][A-Za-z]*\}/.test(prose), false, `${lang}/${template}: unfilled placeholder: ${prose.match(/.{0,40}\{[a-z][A-Za-z]*\}.{0,20}/)?.[0]}`);
      assert.equal(/\bundefined\b|\[object Object\]/.test(prose), false, `${lang}/${template}: undefined in output`);
      if (lang !== 'en') {
        for (const leak of ['Executive summary', 'Recommended action', 'Why it matters', 'Confirmed issue', 'Could not verify', 'Scope and limitations', 'Open items', 'Dates to keep in view']) {
          assert.equal(prose.includes(leak), false, `${lang}/${template}: English UI text "${leak}"`);
        }
      }
    }
  }
});

test('dates follow the convention of each language', () => {
  const iso = '2026-12-08T10:30:00Z';
  assert.equal(formatDate(iso, getLocale('en')), '2026-12-08');
  assert.equal(formatDate(iso, getLocale('ja')), '2026年12月8日');
  assert.equal(formatDate(iso, getLocale('zh')), '2026年12月8日');
  assert.equal(formatDate(iso, getLocale('ko')), '2026년 12월 8일');
  assert.equal(formatDate(iso, getLocale('vi')), '08/12/2026');
  assert.equal(formatDate(iso, getLocale('vi'), { withTime: true }), '08/12/2026 10:30 UTC');
  assert.equal(formatDate(iso, getLocale('es')), '08/12/2026');
  assert.equal(formatDate(iso, getLocale('fr')), '08/12/2026');
  assert.equal(formatDate(iso, getLocale('de')), '08.12.2026');
  assert.equal(getLocale('es-MX').meta.code, 'es');
  assert.equal(getLocale('zh-CN').meta.code, 'zh');
  assert.equal(getLocale('xx').meta.code, 'en');
});

test('dates inside finding texts are written in the language of the report, and stay ISO in the stored result', () => {
  const result = good();
  const cert = result.findings.find((f) => f.id === 'tls.cert-validity');
  assert.match(cert.params.date, /^\d{4}-\d{2}-\d{2}$/, 'the stored parameter is language-neutral');
  const [y, m, d] = cert.params.date.split('-');
  assert.ok(describe(cert, getLocale('en')).summary.includes(cert.params.date));
  assert.ok(describe(cert, getLocale('de')).summary.includes(`${d}.${m}.${y}`));
  assert.ok(describe(cert, getLocale('fr')).summary.includes(`${d}/${m}/${y}`));
  assert.ok(describe(cert, getLocale('es')).summary.includes(`${d}/${m}/${y}`));
  assert.ok(describe(cert, getLocale('ja')).summary.includes(`${y}年${Number(m)}月${Number(d)}日`));
  assert.equal(describe(cert, getLocale('de')).summary.includes(cert.params.date), false);
  // Only a parameter that is exactly a date is rewritten; other text from the site is left as it is.
  const odd = { ...cert, params: { ...cert.params, date: 'valid until 2027-01-01, maybe' } };
  assert.ok(describe(odd, getLocale('de')).summary.includes('valid until 2027-01-01, maybe'));
  assert.equal(cert.params.date, result.findings.find((f) => f.id === 'tls.cert-validity').params.date, 'describe() does not modify the finding');
});

test('day counts read correctly for one day, several days and past dates', () => {
  const en = getLocale('en');
  assert.deepEqual([30, 1, 0, -1, -3].map((n) => daysText(n, en)), ['30 days', '1 day', '0 days', 'expired 1 day ago', 'expired 3 days ago']);
  assert.deepEqual([30, 1, -1, -3].map((n) => daysText(n, getLocale('de'))), ['30 Tage', '1 Tag', 'vor 1 Tag abgelaufen', 'vor 3 Tagen abgelaufen']);
  assert.deepEqual([30, 1].map((n) => daysText(n, getLocale('fr'))), ['30 jours', '1 jour']);
  assert.deepEqual([30, 1].map((n) => daysText(n, getLocale('es'))), ['30 días', '1 día']);
  for (const lang of LANGS) for (const n of [5, 1, -1, -5]) assert.ok(daysText(n, getLocale(lang)).includes(String(Math.abs(n))), `${lang}: ${n}`);
});

test('the colon after a label follows the language', () => {
  assert.equal(labelSep(getLocale('en')), ': ');
  assert.equal(labelSep(getLocale('de')), ': ');
  assert.equal(labelSep(getLocale('fr')), '\u00a0: ', 'French: no-break space before the colon');
  assert.equal(labelSep(getLocale('ja')), '：');
  assert.equal(labelSep(getLocale('zh')), '：');
  assert.equal(colon(getLocale('fr')), '\u00a0:');
  const result = weak();
  assert.ok(renderMarkdown(result, { lang: 'fr' }).includes('\u00a0:** `https://'), 'French Markdown label');
  assert.ok(renderMarkdown(result, { lang: 'ja' }).includes('：** `https://'), 'Japanese Markdown label keeps a space after the bold marker so it closes');
  assert.ok(renderMarkdown(result, { lang: 'en' }).includes(':** `https://'));
  // Site-supplied values are never touched by this: only the mark the tool itself inserts changes.
  assert.ok(renderHtml(result, { lang: 'fr' }).includes('<code>https://www.example.co.jp/</code>'));
});

test('evidence labels are translated in every non-English language, and site data is left alone', () => {
  for (const lang of LANGS.filter((l) => l !== 'en')) {
    const locale = getLocale(lang);
    const label = localizeEvidence({ label: 'Issuer', value: "Let's Encrypt" }, locale);
    assert.notEqual(label.label, 'Issuer', `${lang}: label translated`);
    assert.equal(label.value, "Let's Encrypt", `${lang}: value from the site untouched`);
    assert.notEqual(localizeEvidence({ label: 'TXT example.com', value: 'no record' }, locale).value, 'no record', `${lang}: stock value translated`);
    assert.equal(localizeEvidence({ label: 'TXT example.com', value: 'v=spf1 -all' }, locale).label, 'TXT example.com', `${lang}: record names untouched`);
    const cookieLine = localizeEvidence({ label: 'PHPSESSID', value: 'no Secure; HttpOnly; SameSite=Lax' }, locale).value;
    assert.ok(cookieLine.includes('Secure') && cookieLine.includes('HttpOnly') && cookieLine.includes('SameSite=Lax'), `${lang}: attribute names kept: ${cookieLine}`);
    assert.equal(/\$\d/.test(JSON.stringify([localizeEvidence({ label: 'Response from https://a.example/', value: 'serial 5 (not authoritative)' }, locale)])), false, `${lang}: pattern replacement resolved`);
  }
});
