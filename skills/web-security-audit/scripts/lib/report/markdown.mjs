// Markdown reports for developers. One renderer, several templates (see templates.mjs).

import { buildReportModel } from './model.mjs';
import { colon, fill, formatDate, labelSep } from './i18n.mjs';

/** Inline code span that cannot be broken out of, whatever the value contains. */
export function codeSpan(value) {
  const text = String(value ?? '').replace(/[\r\n]+/g, ' ');
  if (text === '') return '` `';
  const longestRun = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longestRun + 1);
  const pad = text.startsWith('`') || text.endsWith('`') ? ' ' : '';
  return `${fence}${pad}${text}${pad}${fence}`;
}

/** Code span for use inside a table: GFM splits cells on "|" before it looks at code spans. */
export function tableCode(value) {
  return codeSpan(value).replace(/\|/g, '\\|');
}

/** Escape text placed in Markdown prose or a table cell. */
export function mdText(value) {
  return String(value ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/([\\`*_[\]<>|])/g, '\\$1');
}

function codeBlock(code) {
  const longestRun = Math.max(2, ...(String(code).match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longestRun + 1);
  return `${fence}\n${code}\n${fence}`;
}

const badge = (f) => [f.text.status, f.severity !== 'none' ? f.text.severity : '', f.priority ? `${f.priority} ${f.text.priority}` : ''].filter(Boolean).join(' · ');
const referenceLine = (f, ui, locale) => `${ui.references}${labelSep(locale)}${f.references.map((r) => `[${mdText(r.title)}](${r.url})`).join(' · ')}`;

function evidenceLines(f, ui, locale) {
  if (!f.evidence.length) return [];
  const sep = labelSep(locale);
  return [`**${ui.observed}**`, '', ...f.evidence.map((e) => `- ${mdText(e.label)}${sep}${codeSpan(e.value)}`), `- ${ui.checkedAt}${sep}${formatDate(f.observedAt, locale, { withTime: true })}`, ''];
}

function findingSection(f, ui, locale) {
  const lines = [`#### ${mdText(f.text.title)}`, '', `**${badge(f)}** (${codeSpan(f.id)})`, '', mdText(f.text.summary), ''];
  lines.push(...evidenceLines(f, ui, locale));
  if (f.text.why) lines.push(`**${ui.whyItMatters}** ${mdText(f.text.why)}`, '');
  if (f.text.fix) lines.push(`**${ui.howToFix}** ${mdText(f.text.fix)}`, '');
  for (const s of f.snippets) lines.push(`${fill(ui.example, { stack: s.label })}${colon(locale)}`, '', codeBlock(s.code), '');
  if (f.references.length) lines.push(referenceLine(f, ui, locale), '');
  return lines;
}

const simpleTable = (ui, rows) => [`| ${ui.check} | ${ui.result} |`, '| --- | --- |', ...rows.map((f) => `| ${mdText(f.text.title)} | ${mdText(f.text.summary)} |`), ''];

// ---------------------------------------------------------------- shared sections

function heading(m) {
  const { ui, result } = m;
  // The space after the closing ** is what lets it close when the label ends in a full-width colon.
  const meta = [`**${ui.target}${m.colon}** ${codeSpan(result.target.url)}`, `**${ui.auditedAt}${m.colon}** ${m.checkedAt}`];
  if (m.label) meta.unshift(`**${mdText(m.label)}**`);
  if (m.brand.client) meta.push(`**${ui.preparedFor}${m.colon}** ${mdText(m.brand.client)}`);
  if (m.brand.name) meta.push(`**${ui.preparedBy}${m.colon}** ${mdText(m.brand.name)}`);
  return [`# ${m.title}${m.sep}${mdText(m.host)}`, '', meta.join('  \n'), ''];
}

function summary(m, title) {
  const { ui, locale } = m;
  const out = [`## ${title}`, '', `**${m.overall.title}**`, '', m.overall.text, '', mdText(m.sentence), ''];
  out.push(
    `| ${locale.status.issue} | ${locale.status.risk} | ${locale.status.recommendation} | ${locale.status.pass} | ${locale.status.unverified} |`,
    '| ---: | ---: | ---: | ---: | ---: |',
    `| ${m.counts.issue} | ${m.counts.risk} | ${m.counts.recommendation} | ${m.counts.pass} | ${m.counts.unverified} |`,
    '',
  );
  for (const note of m.limitations) out.push(`> ${mdText(note)}`, '');
  if (m.notes) out.push(`### ${ui.auditorNotes}`, '', m.notes, '');
  return out;
}

function actionsTable(m, title) {
  const { ui } = m;
  const out = [`## ${title}`, ''];
  if (m.actions.length === 0) return [...out, ui.noActions, ''];
  const isNew = (f) => (m.template === 'periodic' && m.comparison?.newIds.has(f.id) ? ` **(${ui.newFindings})**` : '');
  out.push(`| ${ui.priority} | ${ui.check} | ${ui.category} | ${ui.status} | ${ui.severity} |`, '| --- | --- | --- | --- | --- |');
  for (const f of m.actions) {
    out.push(`| ${f.priority} ${f.text.priority} | ${mdText(f.text.title)}${isNew(f)}${m.sep}${mdText(f.text.summary)} | ${mdText(f.text.category)} | ${f.text.status} | ${f.text.severity} |`);
  }
  return [...out, ''];
}

function comparison(m, { facts = true, counts = false } = {}) {
  const c = m.comparison;
  if (!c) return [];
  const { ui } = m;
  const out = [`## ${ui.comparison}`, '', mdText(counts ? c.countsLine : c.intro), ''];
  if (!c.hasChanges) out.push(ui.noChanges, '');
  const list = (title, entries, describeEntry) => {
    if (!entries.length) return;
    out.push(`**${title} (${entries.length})**`, '');
    for (const e of entries) out.push(`- ${mdText(e.title)}${m.sep}${describeEntry(e)}`);
    out.push('');
  };
  list(ui.resolvedFindings, c.resolved, (e) => mdText(e.toText.summary));
  list(ui.newFindings, c.new, (e) => `${e.toText.status} / ${mdText(e.toText.summary)}`);
  list(ui.changedFindings, c.changed, (e) => `${e.fromText.status} (${e.fromText.severity}) → ${e.toText.status} (${e.toText.severity}) / ${mdText(e.toText.summary)}`);
  if (counts && c.unchangedLine) out.push(mdText(c.unchangedLine), '');
  if (facts && c.facts.length) {
    out.push(`**${ui.configChanges}**`, '', `| | ${ui.before} | ${ui.after} |`, '| --- | --- | --- |');
    for (const fact of c.facts) out.push(`| ${tableCode(fact.key)} | ${fact.before ? tableCode(fact.before) : '–'} | ${fact.after ? tableCode(fact.after) : '–'} |`);
    out.push('');
  }
  return out;
}

function categoryTable(m) {
  const { ui, locale } = m;
  const out = [`## ${ui.byCategory}`, ''];
  out.push(`| ${ui.category} | ${locale.status.issue} | ${locale.status.risk} | ${locale.status.recommendation} | ${locale.status.pass} | ${locale.status.unverified} |`, '| --- | ---: | ---: | ---: | ---: | ---: |');
  for (const c of m.categories) out.push(`| ${c.title} | ${c.counts.issue ?? 0} | ${c.counts.risk ?? 0} | ${c.counts.recommendation ?? 0} | ${c.counts.pass ?? 0} | ${c.counts.unverified ?? 0} |`);
  return [...out, ''];
}

/** Scope, limitations and the disclaimer close every template. */
function closing(m, { pointer = false } = {}) {
  const { ui, locale, result } = m;
  const out = [`## ${ui.scope}`, '', ui.scopeIntro, '', ...ui.scopeLimits.map((l) => `- ${l}`), ''];
  if (pointer) out.push(ui.seeFullReport, '');
  out.push(`### ${ui.statusLegend}`, '');
  for (const key of ['issue', 'risk', 'recommendation', 'unverified', 'info', 'pass', 'not_applicable']) out.push(`- **${locale.status[key]}**${m.sep}${locale.statusHelp[key]}`);
  out.push('', '---', '', `${ui.disclaimer}  `, `${ui.untrustedNote}  `, `${ui.generatedBy} ${result.tool.version}`, '');
  return out;
}

// ---------------------------------------------------------------- templates

function fullBody(m) {
  const { ui, locale } = m;
  const out = [...summary(m, ui.executiveSummary), ...actionsTable(m, ui.priorityActions), ...comparison(m), ...categoryTable(m)];
  if (m.actions.length) {
    out.push(`## ${ui.details}`, '');
    for (const c of m.categories) {
      if (!c.actionable.length) continue;
      out.push(`### ${c.title}`, '');
      for (const f of c.actionable) out.push(...findingSection(f, ui, locale));
    }
  }
  if (m.unverified.length) out.push(`## ${ui.notVerified}`, '', ...simpleTable(ui, m.unverified));
  if (m.info.length) out.push(`## ${ui.informational}`, '', ...simpleTable(ui, m.info));
  if (m.passed.length) out.push(`## ${ui.passedChecks}`, '', ...simpleTable(ui, m.passed));
  if (m.notApplicable.length) out.push(`## ${ui.notApplicable}`, '', ...simpleTable(ui, m.notApplicable));
  return [...out, ...closing(m)];
}

/** For a decision-maker: status, what needs attention and why. No evidence tables or configuration snippets. */
function executiveBody(m) {
  const { ui } = m;
  const out = [...summary(m, ui.executiveSummary), `## ${ui.keyActions}`, ''];
  if (m.urgent.length === 0) out.push(m.actions.length ? ui.noUrgentActions : ui.noActions, '');
  for (const f of m.urgent) {
    out.push(`### ${f.priority} · ${mdText(f.text.title)}`, '', `**${badge(f)}**`, '', mdText(f.text.summary), '');
    if (f.text.why) out.push(`**${ui.whyItMatters}** ${mdText(f.text.why)}`, '');
    if (f.text.fix) out.push(`**${ui.howToFix}** ${mdText(f.text.fix)}`, '');
  }
  if (m.later.length) out.push(`## ${ui.otherImprovements}`, '', ...simpleTable(ui, m.later));
  out.push(...comparison(m, { facts: false, counts: true }), ...categoryTable(m));
  return [...out, ...closing(m, { pointer: true })];
}

/** For whoever makes the changes: a task list that can be pasted into an issue tracker. */
function checklistBody(m) {
  const { ui, locale } = m;
  const indent = (lines) => lines.map((line) => (line === '' ? '' : `  ${line}`));
  const out = [ui.checklistIntro, '', m.byPriority.map((g) => `**${g.key}** ${g.title}${m.sep}${g.items.length}`).join(' · '), ''];
  if (m.actions.length === 0) out.push(ui.noActions, '');
  for (const group of m.byPriority) {
    if (!group.items.length) continue;
    out.push(`## ${group.key} · ${group.title} (${group.items.length})`, '', `_${group.help}_`, '');
    for (const f of group.items) {
      out.push(`- [ ] **${mdText(f.text.title)}** (${codeSpan(f.id)}) · ${f.text.status} · ${f.text.severity}`, '');
      const body = [mdText(f.text.summary), ''];
      if (f.text.fix) body.push(`**${ui.howToFix}** ${mdText(f.text.fix)}`, '');
      for (const s of f.snippets) body.push(`${fill(ui.example, { stack: s.label })}${m.colon}`, '', ...codeBlock(s.code).split('\n'), '');
      body.push(...evidenceLines(f, ui, locale));
      if (f.references.length) body.push(referenceLine(f, ui, locale), '');
      out.push(...indent(body));
    }
  }
  if (m.unverified.length) out.push(`## ${ui.notVerified}`, '', ...simpleTable(ui, m.unverified));
  return [...out, ...closing(m)];
}

/** For a recurring report: what changed since last time, dates to watch, what is still open. */
function periodicBody(m) {
  const { ui } = m;
  const out = [...summary(m, ui.currentStatus)];
  if (m.comparison) out.push(...comparison(m, { counts: true }));
  else out.push(`## ${ui.comparison}`, '', ui.firstCheck, '');
  out.push(`## ${ui.keyDates}`, '', `| ${ui.item} | ${ui.date} | ${ui.remaining} |`, '| --- | --- | --- |');
  for (const d of m.keyDates) out.push(`| ${d.label} | ${d.known ? d.date : '–'} | ${d.remaining} |`);
  out.push('', ...actionsTable(m, ui.openItems));
  return [...out, ...closing(m, { pointer: true })];
}

const BODIES = { full: fullBody, executive: executiveBody, checklist: checklistBody, periodic: periodicBody };

/** @param {{lang?: string, template?: string, comparison?: object, brand?: object, notes?: string}} [options] */
export function renderMarkdown(result, options = {}) {
  const m = buildReportModel(result, options);
  return [...heading(m), ...BODIES[m.template](m)].join('\n');
}
