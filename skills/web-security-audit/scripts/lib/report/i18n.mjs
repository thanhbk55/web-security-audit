// Locale lookup and finding text rendering.
// To add a language: copy locales/en.mjs, translate it, check it with
// tools/check-locale.mjs and register it here (see CONTRIBUTING.md).

import de, { evidenceTerms as deEvidence } from '../locales/de.mjs';
import en from '../locales/en.mjs';
import es, { evidenceTerms as esEvidence } from '../locales/es.mjs';
import fr, { evidenceTerms as frEvidence } from '../locales/fr.mjs';
import ja, { evidenceTerms as jaEvidence } from '../locales/ja.mjs';
import ko, { evidenceTerms as koEvidence } from '../locales/ko.mjs';
import vi, { evidenceTerms as viEvidence } from '../locales/vi.mjs';
import zh, { evidenceTerms as zhEvidence } from '../locales/zh.mjs';

// "zh" is Simplified Chinese (html lang zh-Hans).
export const LOCALES = { en, ja, vi, ko, zh, es, fr, de };
export const SUPPORTED_LANGUAGES = Object.keys(LOCALES);
// Optional per-language terms for evidence labels; English is the source language.
const EVIDENCE_TERMS = { ja: jaEvidence, vi: viEvidence, ko: koEvidence, zh: zhEvidence, es: esEvidence, fr: frEvidence, de: deEvidence };

export function getLocale(lang) {
  const code = String(lang ?? 'en').toLowerCase().split(/[-_]/)[0];
  return LOCALES[code] ?? en;
}

/** Replace {name} placeholders; unknown placeholders are left visible rather than silently dropped. */
export function fill(template, params = {}) {
  return String(template ?? '').replace(/\{(\w+)\}/g, (whole, key) => (params[key] !== undefined && params[key] !== null ? String(params[key]) : whole));
}

const ACTIONABLE = new Set(['issue', 'risk', 'recommendation']);

/**
 * Findings store dates as ISO strings so that results stay language-neutral.
 * When a text is rendered, a parameter that is exactly a date is written the way the language writes dates.
 */
function localizeParams(params, locale) {
  let out = params;
  for (const [key, value] of Object.entries(params ?? {})) {
    if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?Z)?$/.test(value)) out = { ...out, [key]: formatDate(value, locale) };
  }
  return out;
}

/** Human-readable texts for one finding in the given locale. */
export function describe(finding, locale) {
  const check = locale.checks[finding.id] ?? {};
  const template = check.variants?.[finding.variant] ?? locale.common.variants[finding.variant] ?? finding.variant;
  const actionable = ACTIONABLE.has(finding.status);
  const params = localizeParams(finding.params, locale);
  return {
    title: check.title ?? finding.id,
    summary: fill(template, params),
    why: check.why ?? '',
    fix: actionable ? fill(check.fixes?.[finding.variant] ?? check.fix ?? '', params) : '',
    status: locale.status[finding.status] ?? finding.status,
    severity: locale.severity[finding.severity] ?? '',
    priority: finding.priority ? locale.priority[finding.priority] : '',
    category: locale.categories[finding.category]?.title ?? finding.category,
  };
}

// The mark between a label and its value. French sets a no-break space before the colon;
// Japanese and Chinese use the full-width colon, which brings its own spacing.
const COLONS = { fr: '\u00a0:', ja: '：', zh: '：' };
/** The colon this language writes after a label, without the space that follows it. */
export const colon = (locale) => COLONS[locale.meta.code] ?? ':';
/** Colon plus following space, for "Label: value" in running text. */
export const labelSep = (locale) => (colon(locale) === '：' ? '：' : `${colon(locale)} `);

// Date notation per language. English keeps ISO 8601, which no reader can misread.
const two = (n) => String(n).padStart(2, '0');
const DATE_FORMATS = {
  ja: (y, m, d) => `${y}年${m}月${d}日`,
  zh: (y, m, d) => `${y}年${m}月${d}日`,
  ko: (y, m, d) => `${y}년 ${m}월 ${d}일`,
  vi: (y, m, d) => `${two(d)}/${two(m)}/${y}`,
  es: (y, m, d) => `${two(d)}/${two(m)}/${y}`,
  fr: (y, m, d) => `${two(d)}/${two(m)}/${y}`,
  de: (y, m, d) => `${two(d)}.${two(m)}.${y}`,
};

export function formatDate(iso, locale, { withTime = false } = {}) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const date = d.toISOString().slice(0, 10);
  const time = withTime ? ` ${d.toISOString().slice(11, 16)} UTC` : '';
  const format = DATE_FORMATS[locale.meta.code];
  return `${format ? format(...date.split('-').map(Number)) : date}${time}`;
}

/** "30 days", "1 day", or "expired 3 days ago" when the number is negative. */
export function daysText(n, locale) {
  const { ui } = locale;
  if (n < 0) return fill(n === -1 ? ui.expiredAgoOne : ui.expiredAgo, { n: -n });
  return fill(n === 1 ? ui.day : ui.days, { n });
}

/**
 * Translate an evidence label and, where it is one of the tool's own stock
 * phrases, its value. Anything unrecognised (header names, record names,
 * values quoted from the site) is returned unchanged.
 */
export function localizeEvidence(item, locale) {
  const terms = EVIDENCE_TERMS[locale.meta.code];
  if (!terms) return item;
  const translate = (text, exact, patterns) => {
    if (Object.hasOwn(exact, text)) return exact[text];
    for (const [pattern, replacement] of patterns) if (pattern.test(text)) return text.replace(pattern, replacement);
    return text;
  };
  return { label: translate(item.label, terms.labels, terms.labelPatterns), value: translate(item.value, terms.values, terms.valuePatterns) };
}
