// Language-specific view of a result, shared by the Markdown and HTML renderers.

import { colon, daysText, describe, fill, formatDate, getLocale, labelSep, localizeEvidence } from './i18n.mjs';
import { byImportance } from './summary.mjs';
import { TEMPLATES, templateName } from './templates.mjs';
import { remediationSnippets } from '../data/snippets.mjs';
import { CATEGORIES } from '../rules/index.mjs';
import { daysBetween } from '../util.mjs';

export function buildReportModel(result, { lang = 'en', comparison = null, brand = {}, notes = '', template = 'full' } = {}) {
  const locale = getLocale(lang);
  const { ui } = locale;
  const templateId = templateName(template);
  const evidence = result.evidence ?? {};
  const view = (f) => ({ ...f, evidence: f.evidence.map((e) => localizeEvidence(e, locale)), text: describe(f, locale), snippets: remediationSnippets(f, evidence) });
  const findings = result.findings.map(view);
  const { summary } = result;
  const counts = summary.counts;
  const overall = locale.overall[summary.overall] ?? locale.overall.incomplete;
  const actions = findings.filter((f) => f.priority).sort(byImportance);

  const describeBrief = (id, category, state) => (state ? describe({ id, category, ...state }, locale) : null);
  const diffView = (entry) => ({
    ...entry,
    title: locale.checks[entry.id]?.title ?? entry.id,
    fromText: describeBrief(entry.id, entry.category, entry.from),
    toText: describeBrief(entry.id, entry.category, entry.to),
  });

  // Days are counted from the moment of the check, not from when the report is
  // rendered: a report is a record of what was true at that moment.
  const checkedIso = result.finishedAt ?? result.startedAt;
  const keyDate = (label, iso) => {
    if (!iso || Number.isNaN(new Date(iso).getTime())) return { label, date: '', remaining: ui.unknown, known: false };
    const days = daysBetween(checkedIso, iso);
    return { label, date: formatDate(iso, locale), remaining: daysText(days, locale), known: true, days };
  };

  return {
    locale,
    ui,
    colon: colon(locale),
    sep: labelSep(locale),
    result,
    template: templateId,
    title: ui[TEMPLATES[templateId].title],
    brand: { name: brand.name ?? '', logoDataUri: brand.logoDataUri ?? '', color: brand.color ?? '', client: brand.client ?? '' },
    host: result.target.displayHost ?? result.target.host,
    label: result.target.label ?? '',
    checkedAt: formatDate(checkedIso, locale, { withTime: true }),
    overall: { key: summary.overall, title: overall.title, text: overall.text },
    sentence: fill(locale.summarySentence, { host: result.target.displayHost ?? result.target.host, checks: summary.checksRun, ...counts }),
    counts,
    priorities: summary.priorities,
    limitations: summary.limitations.map((key) => locale.limitations[key] ?? key),
    actions,
    // P1 and P2 are what a decision-maker has to know about; P3 can wait for routine maintenance.
    urgent: actions.filter((f) => f.priority !== 'P3'),
    later: actions.filter((f) => f.priority === 'P3'),
    byPriority: ['P1', 'P2', 'P3'].map((key) => ({ key, title: locale.priority[key], help: locale.priorityHelp[key], items: actions.filter((f) => f.priority === key) })),
    categories: CATEGORIES.map((id) => ({
      id,
      title: locale.categories[id].title,
      description: locale.categories[id].description,
      counts: summary.categories[id] ?? {},
      actionable: findings.filter((f) => f.category === id && f.priority).sort(byImportance),
    })),
    passed: findings.filter((f) => f.status === 'pass'),
    info: findings.filter((f) => f.status === 'info'),
    unverified: findings.filter((f) => f.status === 'unverified'),
    notApplicable: findings.filter((f) => f.status === 'not_applicable'),
    technologies: (evidence.http?.page?.technologies ?? []).map((t) => (t.version ? `${t.name} ${t.version}` : t.name)),
    keyDates: [keyDate(ui.certExpiry, evidence.tls?.chain?.[0]?.validTo), keyDate(ui.domainExpiry, evidence.domain?.expiresAt)],
    comparison: comparison
      ? {
          ...comparison,
          previousDate: formatDate(comparison.previousAt, locale),
          intro: fill(ui.comparedWith, { date: formatDate(comparison.previousAt, locale) }),
          countsLine: fill(ui.changesSummary, { date: formatDate(comparison.previousAt, locale), resolved: comparison.resolved.length, new: comparison.new.length, changed: comparison.changed.length }),
          unchangedLine: comparison.unchangedActionable > 0 ? fill(ui.unchangedItems, { n: comparison.unchangedActionable }) : '',
          newIds: new Set(comparison.new.map((e) => e.id)),
          new: comparison.new.map(diffView),
          resolved: comparison.resolved.map(diffView),
          changed: comparison.changed.map(diffView),
        }
      : null,
    notes: String(notes ?? '').trim(),
  };
}
