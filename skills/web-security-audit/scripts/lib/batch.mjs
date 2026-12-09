// Batch support: reading site lists (CSV / JSON / text) and aggregating results.

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { byImportance } from './report/summary.mjs';
import { daysBetween, VERSION } from './util.mjs';

export const MAX_BATCH_SITES = 500;

const TARGET_HEADERS = ['url', 'domain', 'target', 'host', 'site', 'website', 'hostname', 'ドメイン', 'サイト', 'サイトurl', 'ウェブサイト'];
const LABEL_HEADERS = ['label', 'name', 'client', 'customer', 'title', 'company', '名称', '名前', 'サイト名', '顧客', '顧客名', '会社名', 'クライアント'];
const DKIM_HEADERS = ['dkim_selector', 'dkim_selectors', 'dkim', 'selector', 'dkimセレクター'];

/** RFC 4180-style CSV parser (quotes, escaped quotes, CRLF). Also accepts ';' and tab as separators. */
export function parseCsv(text) {
  const firstLine = text.split(/\r?\n/, 1)[0] ?? '';
  const delimiter = [',', ';', '\t'].map((d) => [d, firstLine.split(d).length]).sort((a, b) => b[1] - a[1])[0][0];
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') {
        field += '"';
        i += 1;
      } else if (ch === '"') quoted = false;
      else field += ch;
    } else if (ch === '"' && field === '') quoted = true;
    else if (ch === delimiter) {
      row.push(field);
      field = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i += 1;
      row.push(field);
      if (row.some((cell) => cell.trim() !== '')) rows.push(row);
      row = [];
      field = '';
    } else field += ch;
  }
  row.push(field);
  if (row.some((cell) => cell.trim() !== '')) rows.push(row);
  return rows;
}

const validSelector = (s) => typeof s === 'string' && /^[A-Za-z0-9._-]{1,63}$/.test(s);
const splitSelectors = (value) => String(value ?? '').split(/[\s,;|]+/).map((s) => s.trim()).filter(validSelector);

function fromObject(obj) {
  if (typeof obj === 'string') return { target: obj.trim() };
  if (!obj || typeof obj !== 'object') return null;
  const pick = (keys) => keys.map((k) => obj[k]).find((v) => typeof v === 'string' && v.trim());
  const target = pick(['target', 'url', 'domain', 'host', 'site', 'website']);
  if (!target) return null;
  const selectors = obj.dkimSelectors ?? obj.dkim_selectors ?? obj.dkimSelector ?? obj.dkim_selector;
  return {
    target: target.trim(),
    label: pick(['label', 'name', 'client', 'title'])?.trim().slice(0, 120),
    dkimSelectors: Array.isArray(selectors) ? selectors.map((s) => (typeof s === 'string' ? s.trim() : s)).filter(validSelector) : splitSelectors(selectors),
  };
}

/** Parse the content of a site list. `format` is 'json', 'csv' or 'txt'. */
export function parseSiteList(content, format) {
  const text = content.replace(/^﻿/, '');
  let sites = [];
  if (format === 'json') {
    const data = JSON.parse(text);
    const list = Array.isArray(data) ? data : Array.isArray(data?.sites) ? data.sites : null;
    if (!list) throw new Error('JSON site list must be an array, or an object with a "sites" array');
    sites = list.map(fromObject);
  } else if (format === 'csv') {
    const rows = parseCsv(text);
    if (rows.length === 0) return [];
    const header = rows[0].map((cell) => cell.trim().toLowerCase());
    const targetCol = header.findIndex((h) => TARGET_HEADERS.includes(h));
    const hasHeader = targetCol >= 0;
    const labelCol = hasHeader ? header.findIndex((h) => LABEL_HEADERS.includes(h)) : -1;
    const dkimCol = hasHeader ? header.findIndex((h) => DKIM_HEADERS.includes(h)) : -1;
    sites = rows.slice(hasHeader ? 1 : 0).map((row) => {
      const target = (row[hasHeader ? targetCol : 0] ?? '').trim();
      if (!target || target.startsWith('#')) return null;
      return {
        target,
        label: labelCol >= 0 ? (row[labelCol] ?? '').trim().slice(0, 120) || undefined : hasHeader ? undefined : (row[1] ?? '').trim().slice(0, 120) || undefined,
        dkimSelectors: dkimCol >= 0 ? splitSelectors(row[dkimCol]) : [],
      };
    });
  } else {
    sites = text.split(/\r?\n/).map((line) => line.replace(/#.*$/, '').trim()).filter(Boolean).map((target) => ({ target }));
  }
  const seen = new Set();
  const unique = [];
  for (const site of sites) {
    if (!site?.target || seen.has(site.target.toLowerCase())) continue;
    seen.add(site.target.toLowerCase());
    unique.push({ target: site.target, label: site.label || undefined, dkimSelectors: site.dkimSelectors ?? [] });
  }
  if (unique.length > MAX_BATCH_SITES) throw new Error(`Site list has ${unique.length} entries; the limit is ${MAX_BATCH_SITES}`);
  return unique;
}

export async function readSiteList(file) {
  const ext = path.extname(file).toLowerCase();
  const format = ext === '.json' ? 'json' : ext === '.csv' || ext === '.tsv' ? 'csv' : 'txt';
  return parseSiteList(await readFile(file, 'utf8'), format);
}

const PRIORITY_RANK = { P1: 3, P2: 2, P3: 1 };

/** Aggregate per-site results into the batch overview used by CSV/Markdown/HTML summaries. */
export function summarizeBatch(results, failures = [], { now = new Date() } = {}) {
  const totals = { sites: results.length, counts: { issue: 0, risk: 0, recommendation: 0, pass: 0, unverified: 0 }, overall: {} };
  const common = new Map();
  const sites = results.map((result) => {
    const { summary, target, evidence } = result;
    for (const key of Object.keys(totals.counts)) totals.counts[key] += summary.counts[key] ?? 0;
    totals.overall[summary.overall] = (totals.overall[summary.overall] ?? 0) + 1;
    const actionable = result.findings.filter((f) => f.priority).sort(byImportance);
    for (const f of actionable) {
      const entry = common.get(f.id) ?? { id: f.id, category: f.category, sites: [], worst: null };
      entry.sites.push(target.displayHost ?? target.host);
      if (!entry.worst || byImportance(f, entry.worst) < 0) entry.worst = { status: f.status, severity: f.severity, priority: f.priority, variant: f.variant, params: f.params };
      common.set(f.id, entry);
    }
    const certExpiresAt = evidence?.tls?.chain?.[0]?.validTo ?? null;
    const domainExpiresAt = evidence?.domain?.expiresAt ?? null;
    return {
      host: target.host,
      displayHost: target.displayHost ?? target.host,
      label: target.label ?? '',
      url: target.url,
      checkedAt: result.finishedAt,
      overall: summary.overall,
      counts: summary.counts,
      priorities: summary.priorities,
      certExpiresAt,
      certDaysLeft: certExpiresAt ? daysBetween(now, certExpiresAt) : null,
      domainExpiresAt,
      domainDaysLeft: domainExpiresAt ? daysBetween(now, domainExpiresAt) : null,
      topFindings: actionable.slice(0, 5).map(({ id, category, status, severity, priority, variant, params }) => ({ id, category, status, severity, priority, variant, params })),
      files: result.files ?? null,
    };
  });
  const rank = (s) => ({ action_required: 4, incomplete: 3, attention_recommended: 2, minor_improvements: 1 })[s.overall] ?? 0;
  sites.sort((a, b) => rank(b) - rank(a) || b.priorities.P1 - a.priorities.P1 || b.priorities.P2 - a.priorities.P2 || a.host.localeCompare(b.host));
  return {
    tool: { name: 'web-security-audit', version: VERSION },
    finishedAt: new Date(now).toISOString(),
    totals,
    sites,
    common: [...common.values()].sort(
      (a, b) => (PRIORITY_RANK[b.worst.priority] ?? 0) - (PRIORITY_RANK[a.worst.priority] ?? 0) || b.sites.length - a.sites.length || a.id.localeCompare(b.id),
    ),
    failures,
  };
}
