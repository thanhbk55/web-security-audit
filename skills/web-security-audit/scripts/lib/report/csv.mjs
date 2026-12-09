// CSV exports for batch audits (spreadsheet-friendly, UTF-8 with BOM).

import { colon, describe, getLocale, labelSep } from './i18n.mjs';
import { byImportance } from './summary.mjs';

/** Quote a cell; neutralise spreadsheet formula injection from site-supplied text. */
export function csvCell(value) {
  let text = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

const toCsv = (rows) => `﻿${rows.map((row) => row.map(csvCell).join(',')).join('\r\n')}\r\n`;

/** One row per site. */
export function renderBatchCsv(batch, { lang = 'en' } = {}) {
  const locale = getLocale(lang);
  const { ui } = locale;
  const header = [
    ui.site, 'label', 'url', ui.auditedAt, ui.overall, locale.status.issue, locale.status.risk, locale.status.recommendation,
    locale.status.pass, locale.status.unverified, 'P1', 'P2', 'P3', ui.certExpiry, 'cert_days_left', ui.domainExpiry, 'domain_days_left',
    `${ui.priorityActions} 1`, `${ui.priorityActions} 2`, `${ui.priorityActions} 3`,
  ];
  const rows = batch.sites.map((s) => {
    const top = s.topFindings.slice(0, 3).map((f) => {
      const t = describe(f, locale);
      return `[${f.priority}] ${t.title}${labelSep(locale)}${t.summary}`;
    });
    return [
      s.displayHost, s.label, s.url, s.checkedAt, locale.overall[s.overall]?.title ?? s.overall, s.counts.issue, s.counts.risk, s.counts.recommendation,
      s.counts.pass, s.counts.unverified, s.priorities.P1, s.priorities.P2, s.priorities.P3, s.certExpiresAt?.slice(0, 10) ?? '', s.certDaysLeft ?? '',
      s.domainExpiresAt?.slice(0, 10) ?? '', s.domainDaysLeft ?? '', top[0] ?? '', top[1] ?? '', top[2] ?? '',
    ];
  });
  return toCsv([header, ...rows]);
}

/** One row per actionable finding across all sites. */
export function renderFindingsCsv(results, { lang = 'en' } = {}) {
  const locale = getLocale(lang);
  const { ui } = locale;
  const header = [ui.site, 'label', ui.category, 'check_id', ui.check, ui.status, ui.severity, ui.priority, ui.result, ui.howToFix, ui.checkedAt];
  const rows = [];
  for (const result of results) {
    for (const f of result.findings.filter((x) => x.priority).sort(byImportance)) {
      const t = describe(f, locale);
      rows.push([result.target.displayHost ?? result.target.host, result.target.label ?? '', t.category, f.id, t.title, t.status, t.severity, f.priority, t.summary, t.fix, f.observedAt]);
    }
  }
  return toCsv([header, ...rows]);
}

/** Markdown overview of a batch. */
export function renderBatchMarkdown(batch, { lang = 'en' } = {}) {
  const locale = getLocale(lang);
  const { ui } = locale;
  const cell = (v) => String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/([\\`*_[\]<>|])/g, '\\$1');
  const out = [`# ${ui.batchTitle}`, '', `**${ui.sitesAudited}${colon(locale)}** ${batch.totals.sites}  `, `**${ui.auditedAt}${colon(locale)}** ${batch.finishedAt}`, ''];
  out.push(`## ${ui.commonFindings}`, '');
  if (batch.common.length === 0) out.push(ui.noActions, '');
  else {
    out.push(`| ${ui.priority} | ${ui.check} | ${ui.affectedSites} | ${ui.sites} |`, '| --- | --- | ---: | --- |');
    for (const c of batch.common.slice(0, 20)) {
      const t = describe({ id: c.id, category: c.category, ...c.worst }, locale);
      out.push(`| ${c.worst.priority} | ${cell(t.title)} | ${c.sites.length} / ${batch.totals.sites} | ${cell(c.sites.slice(0, 10).join(', '))}${c.sites.length > 10 ? ' …' : ''} |`);
    }
    out.push('');
  }
  out.push(`## ${ui.perSite}`, '');
  out.push(`| ${ui.site} | ${ui.overall} | ${locale.status.issue} | ${locale.status.risk} | ${locale.status.recommendation} | ${ui.certExpiry} | ${ui.domainExpiry} |`, '| --- | --- | ---: | ---: | ---: | --- | --- |');
  for (const s of batch.sites) {
    out.push(`| ${cell(s.displayHost)}${s.label ? ` (${cell(s.label)})` : ''} | ${locale.overall[s.overall]?.title ?? s.overall} | ${s.counts.issue} | ${s.counts.risk} | ${s.counts.recommendation} | ${s.certExpiresAt?.slice(0, 10) ?? ui.unknown} | ${s.domainExpiresAt?.slice(0, 10) ?? ui.unknown} |`);
  }
  out.push('');
  if (batch.failures.length) {
    out.push(`## ${ui.failedSites}`, '');
    for (const f of batch.failures) out.push(`- ${cell(f.input)}: ${cell(f.error)}`);
    out.push('');
  }
  out.push('---', '', ui.disclaimer, '');
  return out.join('\n');
}
