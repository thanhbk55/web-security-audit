// Command-line interface. `main()` returns the process exit code so tests can call it directly.

import { parseArgs } from 'node:util';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import tls from 'node:tls';
import { auditSite } from './audit.mjs';
import { readSiteList, summarizeBatch } from './batch.mjs';
import { saveRun, loadPrevious, loadResult } from './history.mjs';
import { diffResults } from './report/diff.mjs';
import { renderMarkdown } from './report/markdown.mjs';
import { renderHtml, renderBatchHtml } from './report/html.mjs';
import { renderBatchCsv, renderFindingsCsv, renderBatchMarkdown } from './report/csv.mjs';
import { describe, fill, getLocale, formatDate, labelSep, SUPPORTED_LANGUAGES } from './report/i18n.mjs';
import { byImportance } from './report/summary.mjs';
import { TEMPLATE_NAMES, reportFileName } from './report/templates.mjs';
import { listChecks } from './rules/index.mjs';
import { TargetError } from './target.mjs';
import { mapLimit, stamp, VERSION } from './util.mjs';

const HELP = `web-security-audit ${VERSION}
External security-configuration audit for websites you own or are authorised to check.
Reads public DNS records, completes TLS handshakes and makes a few ordinary web requests.
It does not exploit, brute-force, crawl or modify anything.

Usage
  wsa audit <domain-or-url>... [options]     audit one or more sites
  wsa audit --input sites.csv [options]      audit a list (CSV, JSON or one per line)
  wsa report <result.json> [options]         re-render a stored result (other language, template, branding)
  wsa diff <old.json> <new.json> [options]   compare two stored results
  wsa checks [--lang ja] [--json]            list every check and its references

Audit options
  -i, --input <file>         site list: CSV (url,label,dkim_selector), JSON, or plain text
  -o, --out <dir>            where results and history are stored (default: ./wsa-results)
  -f, --format <list>        json,md,html,csv  (default: json,md,html; csv applies to batches)
  -l, --lang <code>          report language: ${SUPPORTED_LANGUAGES.join(', ')} (default: en)
  -t, --template <list>      reports to write: ${TEMPLATE_NAMES.join(',')}  (default: full)
                               full       complete report with evidence for every finding
                               executive  short summary for a client or manager
                               checklist  task list for whoever makes the changes
                               periodic   recurring report: changes since the last check, open items
      --no-save              write nothing; print the full JSON result to stdout
      --no-compare           do not compare with the previous stored result
      --dkim-selector <s>    DKIM selector to check (repeatable)
      --resolver <ip>        DNS resolver to use instead of the system ones (repeatable)
      --concurrency <n>      sites audited in parallel (default: 3)
      --timeout <ms>         per-request timeout (default: 12000)
      --user-agent <text>    User-Agent header for web requests
      --allow-private        permit hosts on private/internal addresses (your own staging only)
      --ca-file <pem>        additional trusted CA certificate (internal PKI)
      --fail-on <level>      exit with code 2 if findings reach: issue | risk | P1 | P2 | P3
      --json                 print a machine-readable summary to stdout instead of text
  -q, --quiet                no progress output

Report options (audit and report commands)
      --brand-name <text>    your company name, shown on reports
      --brand-logo <file>    logo image (PNG, JPEG, SVG, WebP, GIF; max 1 MB)
      --brand-color <#hex>   accent colour, e.g. "#0b5fff"
      --client <text>        "prepared for" name
      --notes <file>         analyst comments (Markdown subset) to include in the summary
      --compare <file>       (report) previous result.json to compare with

Exit codes: 0 success · 1 error · 2 --fail-on threshold reached
`;

const OPTION_SPEC = {
  input: { type: 'string', short: 'i' },
  out: { type: 'string', short: 'o' },
  format: { type: 'string', short: 'f' },
  lang: { type: 'string', short: 'l' },
  template: { type: 'string', short: 't' },
  'no-save': { type: 'boolean' },
  'no-compare': { type: 'boolean' },
  compare: { type: 'string' },
  'dkim-selector': { type: 'string', multiple: true },
  resolver: { type: 'string', multiple: true },
  concurrency: { type: 'string' },
  timeout: { type: 'string' },
  'user-agent': { type: 'string' },
  'allow-private': { type: 'boolean' },
  'ca-file': { type: 'string' },
  'https-port': { type: 'string' },
  'http-port': { type: 'string' },
  'fail-on': { type: 'string' },
  json: { type: 'boolean' },
  quiet: { type: 'boolean', short: 'q' },
  'brand-name': { type: 'string' },
  'brand-logo': { type: 'string' },
  'brand-color': { type: 'string' },
  client: { type: 'string' },
  notes: { type: 'string' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
};

class UsageError extends Error {}

const LOGO_TYPES = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.svg': 'image/svg+xml' };

async function loadBrand(values) {
  const brand = { name: values['brand-name'] ?? '', client: values.client ?? '', color: values['brand-color'] ?? '', logoDataUri: '' };
  if (brand.color && !/^#[0-9a-fA-F]{6}$/.test(brand.color)) throw new UsageError('--brand-color must be a 6-digit hex colour such as "#0b5fff"');
  if (values['brand-logo']) {
    const type = LOGO_TYPES[path.extname(values['brand-logo']).toLowerCase()];
    if (!type) throw new UsageError('--brand-logo must be a PNG, JPEG, GIF, WebP or SVG file');
    const bytes = await readFile(values['brand-logo']);
    if (bytes.length > 1_000_000) throw new UsageError('--brand-logo is larger than 1 MB');
    brand.logoDataUri = `data:${type};base64,${bytes.toString('base64')}`;
  }
  return brand;
}

function parseFormats(value, allowed) {
  const formats = String(value ?? '').split(',').map((f) => f.trim().toLowerCase()).filter(Boolean);
  const bad = formats.filter((f) => !allowed.includes(f));
  if (bad.length) throw new UsageError(`Unknown format: ${bad.join(', ')} (use ${allowed.join(', ')})`);
  return formats;
}

function parseLang(value) {
  const tag = String(value ?? 'en').toLowerCase();
  const lang = tag.split(/[-_]/)[0];
  // "zh" is Simplified Chinese; handing a Traditional-script reader the wrong script silently would be worse than saying so.
  if (lang === 'zh' && /[-_](tw|hk|mo|hant)\b/.test(tag)) throw new UsageError(`Traditional Chinese is not available yet ("zh" is Simplified Chinese)`);
  if (!SUPPORTED_LANGUAGES.includes(lang)) throw new UsageError(`Unsupported language "${value}" (available: ${SUPPORTED_LANGUAGES.join(', ')})`);
  return lang;
}

function parseTemplates(value) {
  const templates = [...new Set(String(value ?? 'full').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean))];
  const bad = templates.filter((t) => !TEMPLATE_NAMES.includes(t));
  if (bad.length || templates.length === 0) throw new UsageError(`Unknown template: ${bad.join(', ') || '(none)'} (use ${TEMPLATE_NAMES.join(', ')})`);
  return templates;
}

/** Every report file for one result: one per requested template and format. */
function renderReports(result, formats, templates, options) {
  const files = {};
  for (const template of templates) {
    if (formats.includes('md')) files[reportFileName(template, options.lang, 'md')] = renderMarkdown(result, { ...options, template });
    if (formats.includes('html')) files[reportFileName(template, options.lang, 'html')] = renderHtml(result, { ...options, template });
  }
  return files;
}

const positiveInt = (value, name, fallback) => {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) throw new UsageError(`${name} must be a positive integer`);
  return n;
};

function reachesThreshold(results, level) {
  if (!level) return false;
  const findings = results.flatMap((r) => r.findings);
  switch (level.toLowerCase()) {
    case 'issue': return findings.some((f) => f.status === 'issue');
    case 'risk': return findings.some((f) => f.status === 'issue' || f.status === 'risk');
    case 'p1': return findings.some((f) => f.priority === 'P1');
    case 'p2': return findings.some((f) => f.priority === 'P1' || f.priority === 'P2');
    case 'p3': return findings.some((f) => f.priority);
    default: throw new UsageError('--fail-on must be one of: issue, risk, P1, P2, P3');
  }
}

function textSummary(result, locale, { files, comparison } = {}) {
  const { ui } = locale;
  const { counts } = result.summary;
  const sep = labelSep(locale);
  const lines = [];
  lines.push(`${result.target.displayHost}${result.target.label ? ` (${result.target.label})` : ''}`);
  lines.push(`  ${ui.auditedAt}${sep}${formatDate(result.finishedAt, locale, { withTime: true })} · ${fill(ui.checksRun, { n: result.summary.checksRun })}`);
  lines.push(`  ${ui.overall}${sep}${locale.overall[result.summary.overall]?.title ?? result.summary.overall}`);
  lines.push(`  ${['issue', 'risk', 'recommendation', 'pass', 'unverified'].map((key) => `${locale.status[key]}${sep}${counts[key]}`).join(' · ')}`);
  if (result.summary.limitations.length === 0) lines.push(`  ${ui.limitationsLabel}${sep}${ui.none}`);
  for (const key of result.summary.limitations) lines.push(`  ${ui.limitationsLabel}${sep}${locale.limitations[key] ?? key}`);
  const actions = result.findings.filter((f) => f.priority).sort(byImportance);
  if (actions.length) {
    lines.push('', `  ${ui.priorityActions}`);
    for (const f of actions.slice(0, 12)) {
      const t = describe(f, locale);
      lines.push(`    ${f.priority}  [${t.status} / ${t.severity}]  ${t.title}${sep}${t.summary}`);
    }
    if (actions.length > 12) lines.push(`    … +${actions.length - 12}`);
  } else lines.push('', `  ${ui.noActions}`);
  if (comparison) {
    lines.push('', `  ${ui.comparison} (${formatDate(comparison.previousAt, locale)}): ${ui.resolvedFindings} ${comparison.resolved.length} · ${ui.newFindings} ${comparison.new.length} · ${ui.changedFindings} ${comparison.changed.length}`);
  }
  if (files && Object.keys(files).length) {
    lines.push('');
    for (const [name, file] of Object.entries(files)) lines.push(`  ${name.padEnd(18)} ${file}`);
  }
  return lines.join('\n');
}

async function cmdAudit(positionals, values, io, overrides = {}) {
  const lang = parseLang(values.lang);
  const locale = getLocale(lang);
  const formats = parseFormats(values.format ?? 'json,md,html', ['json', 'md', 'html', 'csv']);
  const templates = parseTemplates(values.template);
  const save = !values['no-save'];
  const outDir = path.resolve(values.out ?? 'wsa-results');
  const sites = positionals.map((target) => ({ target, dkimSelectors: [] }));
  if (values.input) sites.push(...(await readSiteList(values.input)));
  if (sites.length === 0) throw new UsageError('Nothing to audit: give a domain or URL, or --input <file>');
  const brand = await loadBrand(values);
  const notes = values.notes ? await readFile(values.notes, 'utf8') : '';
  const isBatch = sites.length > 1 || Boolean(values.input);

  let ca;
  if (values['ca-file']) ca = [...tls.rootCertificates, await readFile(values['ca-file'], 'utf8')];
  const baseOptions = {
    resolvers: values.resolver?.length ? values.resolver : null,
    allowPrivate: Boolean(values['allow-private']),
    timeoutMs: positiveInt(values.timeout, '--timeout', undefined),
    userAgent: values['user-agent'],
    httpsPort: positiveInt(values['https-port'], '--https-port', undefined),
    httpPort: positiveInt(values['http-port'], '--http-port', undefined),
    ca,
    ...overrides.auditOptions,
  };
  const log = values.quiet ? () => {} : (line) => io.stderr.write(`${line}\n`);
  log('web-security-audit: only audit sites you own or are authorised to check.');

  // Each site is compared, rendered and written as soon as its audit finishes,
  // so a long batch that is interrupted keeps everything completed so far.
  const persist = async (result) => {
    let comparison = null;
    if (!values['no-compare']) {
      const previous = await loadPrevious(outDir, result.target.host);
      if (previous) comparison = diffResults(previous.result, result);
    }
    if (comparison) result.comparison = comparison;
    const reportOptions = { lang, comparison, brand, notes: isBatch ? '' : notes };
    const files = { 'result.json': `${JSON.stringify(result, null, 2)}\n`, ...renderReports(result, formats, templates, reportOptions) };
    const saved = await saveRun(outDir, result.target.host, files, { date: new Date(result.finishedAt) });
    result.files = Object.fromEntries(Object.entries(saved.paths).map(([name, file]) => [name, path.relative(process.cwd(), file)]));
  };

  const shared = {};
  const failures = [];
  let done = 0;
  const startedAt = new Date();
  const audited = await mapLimit(sites, positiveInt(values.concurrency, '--concurrency', 3), async (site) => {
    try {
      const result = await auditSite(site.target, { ...baseOptions, label: site.label, dkimSelectors: [...(values['dkim-selector'] ?? []), ...site.dkimSelectors] }, shared);
      if (save) await persist(result);
      log(`[${++done}/${sites.length}] ${result.target.displayHost}: ${locale.overall[result.summary.overall]?.title ?? result.summary.overall}`);
      return result;
    } catch (err) {
      // One bad entry (or an unexpected failure) must not sink the rest of a batch.
      const message = err instanceof TargetError ? err.message : `audit failed: ${err?.message ?? err}`;
      failures.push({ input: String(site.target).slice(0, 200), error: message });
      log(`[${++done}/${sites.length}] ${String(site.target).slice(0, 80)}: ${message}`);
      return null;
    }
  });
  const results = audited.filter(Boolean);

  if (!save) {
    io.stdout.write(`${JSON.stringify(isBatch ? { results, failures } : results[0] ?? { failures }, null, 2)}\n`);
    return results.length === 0 ? 1 : reachesThreshold(results, values['fail-on']) ? 2 : 0;
  }

  const outputs = results.map((result) => ({ result, comparison: result.comparison ?? null, files: result.files }));

  let batchFiles = null;
  let batch = null;
  if (isBatch) {
    batch = summarizeBatch(results, failures);
    const dir = path.join(outDir, '_batch', stamp(startedAt));
    await mkdir(dir, { recursive: true });
    const files = { 'summary.json': `${JSON.stringify(batch, null, 2)}\n` };
    if (formats.includes('csv')) {
      files['summary.csv'] = renderBatchCsv(batch, { lang });
      files['findings.csv'] = renderFindingsCsv(results, { lang });
    }
    if (formats.includes('md')) files[`summary.${lang}.md`] = renderBatchMarkdown(batch, { lang });
    if (formats.includes('html')) files[`summary.${lang}.html`] = renderBatchHtml(batch, { lang, brand, notes });
    batchFiles = {};
    for (const [name, content] of Object.entries(files)) {
      await writeFile(path.join(dir, name), content, 'utf8');
      batchFiles[name] = path.relative(process.cwd(), path.join(dir, name));
    }
  }

  if (values.json) {
    const brief = outputs.map(({ result, comparison, files }) => ({
      host: result.target.host,
      label: result.target.label,
      overall: result.summary.overall,
      counts: result.summary.counts,
      priorities: result.summary.priorities,
      limitations: result.summary.limitations,
      actions: result.findings.filter((f) => f.priority).sort(byImportance).map((f) => ({ id: f.id, priority: f.priority, status: f.status, severity: f.severity, summary: describe(f, locale).summary })),
      comparison: comparison ? { previousAt: comparison.previousAt, resolved: comparison.resolved.map((e) => e.id), new: comparison.new.map((e) => e.id), changed: comparison.changed.map((e) => e.id) } : null,
      files,
    }));
    io.stdout.write(`${JSON.stringify(isBatch ? { sites: brief, failures, batchFiles } : brief[0] ?? { failures }, null, 2)}\n`);
  } else {
    const blocks = outputs.map(({ result, comparison, files }) => textSummary(result, locale, { files, comparison }));
    if (failures.length) blocks.push(`${locale.ui.failedSites}\n${failures.map((f) => `  ${f.input}: ${f.error}`).join('\n')}`);
    if (batchFiles) blocks.push(`${locale.ui.batchTitle}\n${Object.entries(batchFiles).map(([name, file]) => `  ${name.padEnd(18)} ${file}`).join('\n')}`);
    io.stdout.write(`${blocks.join('\n\n')}\n`);
  }
  if (results.length === 0) return 1;
  return reachesThreshold(results, values['fail-on']) ? 2 : 0;
}

async function cmdReport(positionals, values, io) {
  if (positionals.length !== 1) throw new UsageError('Usage: wsa report <result.json> [--format md,html] [--template executive] [--lang ja] [--compare previous.json]');
  const lang = parseLang(values.lang);
  const formats = parseFormats(values.format ?? 'html', ['md', 'html']);
  const templates = parseTemplates(values.template);
  const result = await loadResult(positionals[0]);
  const comparison = values.compare ? diffResults(await loadResult(values.compare), result) : result.comparison ?? null;
  const options = { lang, comparison, brand: await loadBrand(values), notes: values.notes ? await readFile(values.notes, 'utf8') : '' };
  const outDir = path.resolve(values.out ?? path.dirname(positionals[0]));
  await mkdir(outDir, { recursive: true });
  const written = [];
  for (const [name, content] of Object.entries(renderReports(result, formats, templates, options))) {
    const file = path.join(outDir, name);
    await writeFile(file, content, 'utf8');
    written.push(path.relative(process.cwd(), file));
  }
  io.stdout.write(`${written.join('\n')}\n`);
  return 0;
}

async function cmdDiff(positionals, values, io) {
  if (positionals.length !== 2) throw new UsageError('Usage: wsa diff <old.json> <new.json> [--lang ja] [--json]');
  const [previous, current] = await Promise.all(positionals.map(loadResult));
  const diff = diffResults(previous, current);
  if (values.json) {
    io.stdout.write(`${JSON.stringify(diff, null, 2)}\n`);
    return 0;
  }
  const locale = getLocale(parseLang(values.lang));
  const { ui } = locale;
  const text = (id, category, state) => describe({ id, category, ...state }, locale);
  const lines = [`${current.target.displayHost}: ${formatDate(diff.previousAt, locale)} → ${formatDate(diff.currentAt, locale)}`];
  if (!diff.hasChanges) lines.push(ui.noChanges);
  const section = (title, entries, render) => {
    if (!entries.length) return;
    lines.push('', `${title} (${entries.length})`);
    for (const e of entries) lines.push(`  ${render(e)}`);
  };
  section(ui.resolvedFindings, diff.resolved, (e) => `✓ ${text(e.id, e.category, e.to).title}: ${text(e.id, e.category, e.to).summary}`);
  section(ui.newFindings, diff.new, (e) => `! [${text(e.id, e.category, e.to).status}] ${text(e.id, e.category, e.to).title}: ${text(e.id, e.category, e.to).summary}`);
  section(ui.changedFindings, diff.changed, (e) => `~ ${text(e.id, e.category, e.to).title}: ${text(e.id, e.category, e.from).status} → ${text(e.id, e.category, e.to).status}: ${text(e.id, e.category, e.to).summary}`);
  section(ui.configChanges, diff.facts, (f) => `${f.key}: ${f.before ?? '–'} → ${f.after ?? '–'}`);
  io.stdout.write(`${lines.join('\n')}\n`);
  return 0;
}

function cmdChecks(values, io) {
  const locale = getLocale(parseLang(values.lang));
  const checks = listChecks().map((c) => ({
    id: c.id,
    category: c.category,
    categoryTitle: locale.categories[c.category].title,
    title: locale.checks[c.id]?.title ?? c.id,
    why: locale.checks[c.id]?.why ?? '',
    references: c.references.map(({ title, url }) => ({ title, url })),
  }));
  if (values.json) io.stdout.write(`${JSON.stringify(checks, null, 2)}\n`);
  else {
    let current = '';
    for (const c of checks) {
      if (c.category !== current) {
        current = c.category;
        io.stdout.write(`\n${c.categoryTitle}\n`);
      }
      io.stdout.write(`  ${c.id.padEnd(32)} ${c.title}\n`);
    }
  }
  return 0;
}

/**
 * @param {string[]} argv arguments after the program name
 * @param {{stdout: {write: Function}, stderr: {write: Function}}} [io]
 * @param {{auditOptions?: object}} [overrides] programmatic audit options (used by the test suite)
 */
export async function main(argv, io = { stdout: process.stdout, stderr: process.stderr }, overrides = {}) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTION_SPEC, allowPositionals: true });
  } catch (err) {
    io.stderr.write(`${err.message}\nRun "wsa --help" for usage.\n`);
    return 1;
  }
  const { values, positionals } = parsed;
  if (values.version) {
    io.stdout.write(`${VERSION}\n`);
    return 0;
  }
  const [command, ...rest] = positionals;
  if (values.help || !command) {
    io.stdout.write(HELP);
    return command || values.help ? 0 : 1;
  }
  try {
    switch (command) {
      case 'audit': return await cmdAudit(rest, values, io, overrides);
      case 'report': return await cmdReport(rest, values, io);
      case 'diff': return await cmdDiff(rest, values, io);
      case 'checks': return cmdChecks(values, io);
      default:
        // `wsa example.com` is shorthand for `wsa audit example.com`.
        if (command.includes('.')) return await cmdAudit(positionals, values, io, overrides);
        throw new UsageError(`Unknown command "${command}"`);
    }
  } catch (err) {
    if (err instanceof UsageError) {
      io.stderr.write(`${err.message}\nRun "wsa --help" for usage.\n`);
      return 1;
    }
    io.stderr.write(`Error: ${err?.message ?? err}\n`);
    return 1;
  }
}
