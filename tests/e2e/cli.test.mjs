// CLI behaviour: argument handling, output files, history and comparison,
// batch mode, exit codes. Network access goes to the mock world.

import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, rm, readFile, writeFile, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { main } from '../../skills/web-security-audit/scripts/lib/cli.mjs';
import { startWorld } from '../helpers/world.mjs';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../skills/web-security-audit/scripts/wsa.mjs');
const run = promisify(execFile);

let world;
let dir;
before(async () => {
  world = await startWorld();
  dir = await mkdtemp(path.join(tmpdir(), 'wsa-cli-'));
});
after(async () => {
  await world.close();
  await rm(dir, { recursive: true, force: true });
});

/** Run the CLI in-process with network access redirected into the mock world. */
async function cli(args) {
  let stdout = '';
  let stderr = '';
  const io = { stdout: { write: (s) => { stdout += s; } }, stderr: { write: (s) => { stderr += s; } } };
  const code = await main(args, io, { auditOptions: world.auditOptions() });
  return { code, stdout, stderr };
}

test('the executable starts, prints help, version and the check list', async () => {
  const help = await run(process.execPath, [BIN, '--help']);
  assert.match(help.stdout, /wsa audit <domain-or-url>/);
  const version = await run(process.execPath, [BIN, '--version']);
  assert.match(version.stdout.trim(), /^\d+\.\d+\.\d+$/);
  const checks = JSON.parse((await run(process.execPath, [BIN, 'checks', '--json', '--lang', 'ja'])).stdout);
  assert.ok(checks.length >= 40);
  assert.ok(checks.every((c) => c.id && c.title && c.categoryTitle));
  assert.equal(checks.find((c) => c.id === 'email.dmarc').title, 'DMARC（なりすましメールの取り扱い）');
});

test('usage errors exit with code 1 and a helpful message', async () => {
  assert.equal((await cli(['audit'])).code, 1);
  assert.match((await cli(['audit', 'secure.test', '--lang', 'xx', '--out', dir])).stderr, /Unsupported language/);
  assert.match((await cli(['audit', 'secure.test', '--format', 'pdf', '--out', dir])).stderr, /Unknown format/);
  assert.match((await cli(['audit', 'secure.test', '--brand-color', 'red', '--out', dir])).stderr, /hex colour/);
  assert.match((await cli(['frobnicate'])).stderr, /Unknown command/);
  assert.equal((await cli(['audit', 'secure.test', '--nonsense'])).code, 1);
  const invalid = await cli(['audit', 'http://user:pw@secure.test/', '--out', dir]);
  assert.equal(invalid.code, 1);
  assert.match(invalid.stdout, /credentials are not accepted/);
});

test('single audit writes result, reports and a readable summary', async () => {
  const out = path.join(dir, 'single');
  const res = await cli(['audit', 'legacy.test', '--out', out, '--lang', 'en', '--brand-name', 'Example Web Studio', '--client', 'Legacy Corp']);
  assert.equal(res.code, 0);
  assert.match(res.stderr, /only audit sites you own or are authorised to check/);
  assert.match(res.stdout, /Overall: Action required/);
  assert.match(res.stdout, /P1 {2}\[Confirmed issue \/ High\]/);
  const runs = await readdir(path.join(out, 'legacy.test'));
  assert.equal(runs.length, 1);
  const files = (await readdir(path.join(out, 'legacy.test', runs[0]))).sort();
  assert.deepEqual(files, ['report.en.html', 'report.en.md', 'result.json']);
  const result = JSON.parse(await readFile(path.join(out, 'legacy.test', runs[0], 'result.json'), 'utf8'));
  assert.equal(result.schemaVersion, '1.0');
  assert.match(result.notice, /untrusted data/);
  const html = await readFile(path.join(out, 'legacy.test', runs[0], 'report.en.html'), 'utf8');
  assert.ok(html.includes('Example Web Studio') && html.includes('Legacy Corp'));
});

test('a second audit is compared with the stored one', async () => {
  const out = path.join(dir, 'history');
  await cli(['audit', 'legacy.test', '--out', out, '--quiet']);
  // The site owner fixes two things between the runs.
  world.dns.zone['legacy.test'].TXT = ['v=spf1 ip4:192.0.2.10 -all'];
  world.dns.zone['_dmarc.legacy.test'] = { TXT: ['v=DMARC1; p=none; rua=mailto:d@legacy.test'] };
  const second = await cli(['audit', 'legacy.test', '--out', out, '--quiet', '--json', '--lang', 'ja']);
  world.dns.zone['legacy.test'].TXT = ['v=spf1 +all'];
  delete world.dns.zone['_dmarc.legacy.test'];

  const summary = JSON.parse(second.stdout);
  assert.deepEqual(summary.comparison.resolved, ['email.spf']);
  assert.deepEqual(summary.comparison.changed, ['email.dmarc']);
  assert.deepEqual(summary.comparison.new, []);
  const md = await readFile(summary.files['report.ja.md'], 'utf8');
  assert.ok(md.includes('前回診断からの変化'));
  assert.ok(md.includes('`email.spf`'), 'configuration change is listed');

  // The diff command gives the same answer from the two stored files.
  const runs = (await readdir(path.join(out, 'legacy.test'))).sort();
  const diff = await cli(['diff', path.join(out, 'legacy.test', runs[0], 'result.json'), path.join(out, 'legacy.test', runs[1], 'result.json'), '--json']);
  assert.deepEqual(JSON.parse(diff.stdout).resolved.map((e) => e.id), ['email.spf']);
  const text = await cli(['diff', path.join(out, 'legacy.test', runs[0], 'result.json'), path.join(out, 'legacy.test', runs[1], 'result.json')]);
  assert.match(text.stdout, /Resolved \(1\)/);
});

test('batch audit from CSV writes per-site results and summaries', async () => {
  const out = path.join(dir, 'batch');
  const list = path.join(dir, 'sites.csv');
  await writeFile(list, 'url,name,dkim_selector\nsecure.test,Secure Inc,google\nhttps://legacy.test/,"Legacy, K.K.",\nnot a domain,Broken,\nexpired.test,,\n');
  const res = await cli(['audit', '--input', list, '--out', out, '--format', 'json,md,html,csv', '--lang', 'ja', '--concurrency', '2', '--json']);
  assert.equal(res.code, 0);
  const summary = JSON.parse(res.stdout);
  assert.equal(summary.sites.length, 3);
  assert.equal(summary.failures.length, 1);
  assert.equal(summary.failures[0].input, 'not a domain');
  assert.deepEqual(Object.keys(summary.batchFiles).sort(), ['findings.csv', 'summary.csv', 'summary.ja.html', 'summary.ja.md', 'summary.json']);
  const csv = await readFile(summary.batchFiles['summary.csv'], 'utf8');
  const rows = csv.trim().split('\r\n');
  assert.equal(rows.length, 4);
  assert.ok(rows[1].startsWith('expired.test') || rows[1].startsWith('legacy.test'), 'sites needing action come first');
  assert.ok(csv.includes('"Legacy, K.K."'));
  const batch = JSON.parse(await readFile(summary.batchFiles['summary.json'], 'utf8'));
  assert.equal(batch.totals.sites, 3);
  assert.ok(batch.common.length > 0);
  const html = await readFile(summary.batchFiles['summary.ja.html'], 'utf8');
  assert.ok(html.includes('複数サイトに共通する主な対応事項'));
});

test('--fail-on sets the exit code for CI use; --no-save prints JSON only', async () => {
  const out = path.join(dir, 'ci');
  assert.equal((await cli(['audit', 'secure.test', '--out', out, '--quiet', '--fail-on', 'issue'])).code, 0);
  assert.equal((await cli(['audit', 'legacy.test', '--out', out, '--quiet', '--fail-on', 'issue'])).code, 2);
  assert.equal((await cli(['audit', 'legacy.test', '--out', out, '--quiet', '--fail-on', 'P1'])).code, 2);
  assert.equal((await cli(['audit', 'secure.test', '--out', out, '--quiet', '--fail-on', 'P3'])).code, 0);
  assert.equal((await cli(['audit', 'secure.test', '--out', out, '--quiet', '--fail-on', 'bogus'])).code, 1);

  const before = await readdir(path.join(out, 'secure.test'));
  const noSave = await cli(['audit', 'secure.test', '--out', out, '--no-save', '--quiet']);
  assert.equal(JSON.parse(noSave.stdout).target.host, 'secure.test');
  assert.deepEqual(await readdir(path.join(out, 'secure.test')), before, 'nothing was written');
});

test('report command re-renders a stored result in another language', async () => {
  const out = path.join(dir, 'rerender');
  const first = JSON.parse((await cli(['audit', 'legacy.test', '--out', out, '--quiet', '--json', '--format', 'json'])).stdout);
  const notes = path.join(dir, 'notes.md');
  await writeFile(notes, 'ログインフォームがあるため、**HTTPS への統一**を最優先としてください。\n');
  const res = await cli(['report', first.files['result.json'], '--lang', 'ja', '--format', 'html,md', '--notes', notes, '--brand-name', 'サンプルWeb制作']);
  assert.equal(res.code, 0);
  const [htmlPath] = res.stdout.trim().split('\n').filter((p) => p.endsWith('.html'));
  const html = await readFile(htmlPath, 'utf8');
  assert.ok(html.includes('担当者コメント'));
  assert.ok(html.includes('<strong>HTTPS への統一</strong>'));
  assert.ok(html.includes('サンプルWeb制作'));
});

test('--template writes one report per template and format, and report re-renders any of them', async () => {
  const out = path.join(dir, 'templates');
  const res = await cli(['audit', 'legacy.test', '--out', out, '--quiet', '--json', '--template', 'full,executive,checklist,periodic,executive']);
  assert.equal(res.code, 0);
  const summary = JSON.parse(res.stdout);
  assert.deepEqual(Object.keys(summary.files).sort(), [
    'checklist.en.html', 'checklist.en.md', 'executive.en.html', 'executive.en.md',
    'periodic.en.html', 'periodic.en.md', 'report.en.html', 'report.en.md', 'result.json',
  ]);
  assert.ok((await readFile(summary.files['checklist.en.md'], 'utf8')).includes('- [ ] **'));
  assert.ok((await readFile(summary.files['periodic.en.md'], 'utf8')).includes('first recorded check'), 'nothing stored yet to compare with');
  assert.ok((await readFile(summary.files['executive.en.html'], 'utf8')).includes('Executive Summary'));

  // A second run has something to compare with, and the periodic report is built around it.
  const second = JSON.parse((await cli(['audit', 'legacy.test', '--out', out, '--quiet', '--json', '--template', 'periodic', '--format', 'md'])).stdout);
  assert.deepEqual(Object.keys(second.files).sort(), ['periodic.en.md', 'result.json']);
  assert.match(await readFile(second.files['periodic.en.md'], 'utf8'), /Since the check of \d{4}-\d{2}-\d{2}: 0 resolved, 0 new, 0 changed\./);

  // From the stored result, without the network: another template in another language.
  const rerendered = await cli(['report', summary.files['result.json'], '--template', 'executive,checklist', '--lang', 'ja', '--format', 'md']);
  assert.equal(rerendered.code, 0);
  assert.deepEqual(rerendered.stdout.trim().split('\n').map((p) => path.basename(p)), ['executive.ja.md', 'checklist.ja.md']);

  assert.match((await cli(['audit', 'secure.test', '--template', 'fancy', '--out', dir])).stderr, /Unknown template: fancy/);
  assert.match((await cli(['report', summary.files['result.json'], '--template', ','])).stderr, /Unknown template/);
});

test('every report language is accepted by the CLI; Traditional Chinese is refused rather than silently served in Simplified', async () => {
  const out = path.join(dir, 'langs');
  const first = JSON.parse((await cli(['audit', 'legacy.test', '--out', out, '--quiet', '--json', '--format', 'json'])).stdout);
  for (const [lang, phrase] of [['vi', 'lang="vi"'], ['ko', 'lang="ko"'], ['zh', 'lang="zh-Hans"'], ['zh-CN', 'lang="zh-Hans"'], ['es', 'lang="es"'], ['es-MX', 'lang="es"'], ['fr', 'lang="fr"'], ['de', 'lang="de"']]) {
    const res = await cli(['report', first.files['result.json'], '--lang', lang, '--format', 'html', '--out', path.join(out, lang)]);
    assert.equal(res.code, 0, `${lang}: ${res.stderr}`);
    assert.ok((await readFile(res.stdout.trim(), 'utf8')).includes(phrase), lang);
  }
  for (const lang of ['zh-TW', 'zh_Hant', 'zh-HK']) assert.match((await cli(['report', first.files['result.json'], '--lang', lang])).stderr, /Traditional Chinese is not available/);
});
