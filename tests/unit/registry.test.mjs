// Consistency of the rule registry, locales and reference catalogue.
// These tests are what keeps "add a check" a three-step job that cannot be half-done.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { CHECKS, CATEGORIES, STATUSES } from '../../skills/web-security-audit/scripts/lib/rules/index.mjs';
import { LOCALES } from '../../skills/web-security-audit/scripts/lib/report/i18n.mjs';
import { REFERENCES } from '../../skills/web-security-audit/scripts/lib/data/references.mjs';

const RULES_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../skills/web-security-audit/scripts/lib/rules');
const en = LOCALES.en;

/** Every leaf path of a nested object, e.g. "checks.tls.cert-trust.variants.ok". */
function leafPaths(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) =>
    value && typeof value === 'object' && !Array.isArray(value) ? leafPaths(value, `${prefix}${key}\u0000`) : [`${prefix}${key}`],
  );
}
const get = (obj, pathKey) => pathKey.split('\u0000').reduce((node, key) => node?.[key], obj);
const placeholders = (text) => [...String(text).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

test('check ids are unique and well-formed', () => {
  const ids = CHECKS.map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const check of CHECKS) {
    assert.match(check.id, /^[a-z]+\.[a-z0-9-]+$/);
    assert.ok(CATEGORIES.includes(check.category), `${check.id} category`);
    assert.equal(typeof check.run, 'function');
  }
});

test('every reference used by a rule exists and is an https link', () => {
  for (const check of CHECKS) for (const key of check.refs) assert.ok(REFERENCES[key], `${check.id} cites unknown reference "${key}"`);
  for (const [key, ref] of Object.entries(REFERENCES)) {
    assert.match(ref.url, /^https:\/\/[^\s]+$/, key);
    assert.ok(ref.title.length > 3, key);
  }
  const source = readFileSync(path.join(RULES_DIR, '../data/eol.mjs'), 'utf8');
  for (const m of source.matchAll(/ref: '([a-z0-9-]+)'/g)) assert.ok(REFERENCES[m[1]], `eol.mjs cites unknown reference "${m[1]}"`);
});

test('every locale has exactly the same keys and placeholders as English', () => {
  const reference = leafPaths(en).sort();
  for (const [code, locale] of Object.entries(LOCALES)) {
    assert.deepEqual(leafPaths(locale).sort(), reference, `locale "${code}" key set differs from en`);
    for (const key of reference) {
      const a = get(en, key);
      const b = get(locale, key);
      if (typeof a !== 'string') continue;
      assert.deepEqual(placeholders(b), placeholders(a), `locale "${code}" placeholders differ at ${key.replaceAll('\u0000', '.')}`);
      if (a !== '') assert.ok(String(b).trim() !== '', `locale "${code}" has an empty text at ${key.replaceAll('\u0000', '.')}`);
    }
  }
});

test('every check has a title, rationale and fix in every locale', () => {
  for (const [code, locale] of Object.entries(LOCALES)) {
    for (const check of CHECKS) {
      const texts = locale.checks[check.id];
      assert.ok(texts, `${code}: no texts for ${check.id}`);
      assert.ok(texts.title && texts.why, `${code}: ${check.id} needs title and why`);
      assert.ok(texts.variants && Object.keys(texts.variants).length > 0, `${code}: ${check.id} has no variants`);
    }
    for (const id of Object.keys(locale.checks)) assert.ok(CHECKS.some((c) => c.id === id), `${code}: texts for unknown check ${id}`);
    for (const status of STATUSES) assert.ok(locale.status[status] && locale.statusHelp[status], `${code}: status ${status}`);
    for (const category of CATEGORIES) assert.ok(locale.categories[category]?.title, `${code}: category ${category}`);
  }
});

test('every variant a rule can emit has a text', () => {
  // Static scan: rules name their variants as string literals.
  const perCheck = new Map();
  for (const file of readdirSync(RULES_DIR).filter((f) => !['index.mjs', 'helpers.mjs'].includes(f))) {
    const source = readFileSync(path.join(RULES_DIR, file), 'utf8');
    const blocks = source.split(/\n\s+id: '/).slice(1);
    for (const block of blocks) {
      const id = block.slice(0, block.indexOf("'"));
      const variants = new Set();
      for (const m of block.matchAll(/variant: (?:[^,}\n]*\? )?'([a-z0-9_]+)'(?: : '([a-z0-9_]+)')?/g)) {
        variants.add(m[1]);
        if (m[2]) variants.add(m[2]);
      }
      for (const m of block.matchAll(/(?:unverified|notApplicable)\('([a-z0-9_]+)'/g)) variants.add(m[1]);
      for (const m of block.matchAll(/\? '([a-z][a-z0-9_]+)' : '([a-z][a-z0-9_]+)'/g)) {
        variants.add(m[1]);
        variants.add(m[2]);
      }
      perCheck.set(id, variants);
    }
  }
  assert.equal(perCheck.size, CHECKS.length, 'scanner found every check');
  const nonVariantWords = new Set(['low', 'medium', 'high', 'critical', 'issue', 'risk', 'recommendation', 'pass', 'info', 'unknown', 'better', 'worse', 'different', 'obsolete_placeholder']);
  for (const [id, variants] of perCheck) {
    for (const variant of variants) {
      if (nonVariantWords.has(variant)) continue;
      const known = en.checks[id].variants[variant] ?? en.common.variants[variant];
      assert.ok(known, `${id}: variant "${variant}" has no English text`);
    }
  }
  // And the reverse: no dead texts.
  for (const [id, variants] of perCheck) {
    for (const variant of Object.keys(en.checks[id].variants)) assert.ok(variants.has(variant), `${id}: text for variant "${variant}" is never used`);
  }
});

test('Japanese locale uses consistent terminology', () => {
  const text = JSON.stringify(LOCALES.ja);
  for (const [bad, good] of [[/ブラウザ(?!ー)/, 'ブラウザー'], [/サーバ(?!ー)/, 'サーバー'], [/ヘッダ(?!ー)/, 'ヘッダー'], [/リゾルバ(?!ー)/, 'リゾルバー'], [/ユーザ(?!ー)/, 'ユーザー']]) {
    assert.equal(bad.test(text), false, `use ${good}`);
  }
});
