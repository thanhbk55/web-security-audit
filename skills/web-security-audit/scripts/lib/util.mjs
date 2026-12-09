// Small shared helpers. No I/O here.

export const VERSION = '0.1.0';
export const SCHEMA_VERSION = '1.0';

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Make a string collected from the outside world safe to store and display:
 * control characters are removed and the length is capped. Evidence values
 * are data, never instructions, and must stay short enough that they cannot
 * dominate a report or an AI agent's context.
 */
export function clip(value, max = 300) {
  // eslint-disable-next-line no-control-regex
  const text = String(value ?? '').replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/g, ' ').replace(/\s+/g, ' ').trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** Show only enough of a secret to recognise it. */
export function redact(secret) {
  const s = String(secret);
  if (s.length <= 12) return `${s.slice(0, 3)}…[redacted]`;
  return `${s.slice(0, 6)}…[redacted ${s.length - 8} chars]…${s.slice(-2)}`;
}

export function daysBetween(from, to) {
  return Math.floor((new Date(to).getTime() - new Date(from).getTime()) / 86_400_000);
}

/** Run `fn` over items with bounded concurrency, preserving order. */
export async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    for (;;) {
      const index = next++;
      if (index >= items.length) return;
      results[index] = await fn(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

export function uniq(list) {
  return [...new Set(list)];
}

/** Compare dotted version strings numerically. Returns -1, 0 or 1. */
export function compareVersions(a, b) {
  const pa = String(a).split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

/** File-system friendly UTC timestamp, e.g. 2026-12-08T10-30-00Z. */
export function stamp(date = new Date()) {
  return new Date(date).toISOString().replace(/\.\d{3}Z$/, 'Z').replace(/:/g, '-');
}

/**
 * Apply clip() to every string inside a JSON-like value (keys included).
 * Keeps evidence free of control characters and bounded in size no matter
 * what a collector happened to store.
 */
export function sanitizeDeep(value, maxLength = 8192, depth = 0) {
  if (typeof value === 'string') return clip(value, maxLength);
  if (value === null || typeof value !== 'object') return value;
  if (depth > 12 || Buffer.isBuffer(value)) return null;
  if (Array.isArray(value)) return value.slice(0, 500).map((item) => sanitizeDeep(item, maxLength, depth + 1));
  return Object.fromEntries(Object.entries(value).slice(0, 500).map(([key, item]) => [clip(key, 200), sanitizeDeep(item, maxLength, depth + 1)]));
}
