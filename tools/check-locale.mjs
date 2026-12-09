// Checks a locale file against the English source before it is registered.
//
//   node tools/check-locale.mjs vi          check locales/vi.mjs
//   node tools/check-locale.mjs             check every file in locales/
//
// Errors (exit 1): missing or extra keys, placeholders that differ, empty
// texts, lists of a different length, evidence terms that do not line up.
// Warnings: texts left identical to English, which is sometimes intended
// (a product name, a header name) and sometimes a missed translation.

import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '../skills/web-security-audit/scripts/lib/locales');
const load = (code) => import(pathToFileURL(path.join(DIR, `${code}.mjs`)).href);

const isPlain = (v) => v && typeof v === 'object' && !Array.isArray(v);
const leaves = (obj, prefix = '') => Object.entries(obj).flatMap(([k, v]) => (isPlain(v) ? leaves(v, `${prefix}${k}\u0000`) : [`${prefix}${k}`]));
const get = (obj, key) => key.split('\u0000').reduce((node, k) => node?.[k], obj);
const show = (key) => key.replaceAll('\u0000', '.');
const placeholders = (text) => [...String(text).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(',');

export async function checkLocale(code) {
  const errors = [];
  const warnings = [];
  const en = (await load('en')).default;
  const reference = (await load('ja')).evidenceTerms;
  let mod;
  try {
    mod = await load(code);
  } catch (err) {
    return { errors: [`cannot load ${code}.mjs: ${err.message}`], warnings };
  }
  const locale = mod.default;
  if (!isPlain(locale)) return { errors: ['the default export must be the locale object'], warnings };

  const want = new Set(leaves(en));
  const have = new Set(leaves(locale));
  for (const key of want) if (!have.has(key)) errors.push(`missing: ${show(key)}`);
  for (const key of have) if (!want.has(key)) errors.push(`not in English: ${show(key)}`);

  for (const key of want) {
    if (!have.has(key)) continue;
    const a = get(en, key);
    const b = get(locale, key);
    if (Array.isArray(a)) {
      if (!Array.isArray(b) || b.length !== a.length) errors.push(`list length differs: ${show(key)} (English has ${a.length})`);
      else if (b.some((item) => String(item).trim() === '')) errors.push(`empty list entry: ${show(key)}`);
      continue;
    }
    if (typeof a !== 'string') continue;
    if (typeof b !== 'string') errors.push(`not a text: ${show(key)}`);
    else if (placeholders(a) !== placeholders(b)) errors.push(`placeholders differ: ${show(key)} (English uses {${placeholders(a)}})`);
    else if (a.trim() !== '' && b.trim() === '') errors.push(`empty: ${show(key)}`);
    else if (code !== 'en' && a === b && /[a-z]{4,} [a-z]{4,}/i.test(a) && !key.startsWith('meta')) warnings.push(`same as English: ${show(key)}`);
  }
  if (locale.meta?.code !== code) errors.push(`meta.code must be "${code}"`);

  // Evidence terms are optional, but when present they must cover the same source phrases.
  const terms = mod.evidenceTerms;
  if (code !== 'en' && !terms) warnings.push('no evidenceTerms export: evidence labels will stay in English');
  if (terms) {
    for (const group of ['labels', 'values']) {
      for (const key of Object.keys(reference[group])) if (!Object.hasOwn(terms[group] ?? {}, key)) errors.push(`evidenceTerms.${group} is missing "${key}"`);
      for (const key of Object.keys(terms[group] ?? {})) if (!Object.hasOwn(reference[group], key)) errors.push(`evidenceTerms.${group} has an unknown source phrase "${key}"`);
    }
    for (const group of ['labelPatterns', 'valuePatterns']) {
      const a = reference[group].map(([re]) => String(re));
      const b = (terms[group] ?? []).map(([re]) => String(re));
      if (a.join('\n') !== b.join('\n')) errors.push(`evidenceTerms.${group} must use the same patterns, in the same order, as ja.mjs`);
    }
  }
  return { errors, warnings };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const codes = process.argv.slice(2).length ? process.argv.slice(2) : readdirSync(DIR).filter((f) => f.endsWith('.mjs')).map((f) => f.slice(0, -4));
  let failed = false;
  for (const code of codes) {
    const { errors, warnings } = await checkLocale(code);
    for (const w of warnings) console.log(`${code}: warning: ${w}`);
    for (const e of errors) console.error(`${code}: error: ${e}`);
    console.log(`${code}: ${errors.length ? `${errors.length} error(s)` : 'OK'}${warnings.length ? `, ${warnings.length} warning(s)` : ''}`);
    failed ||= errors.length > 0;
  }
  process.exit(failed ? 1 : 0);
}
