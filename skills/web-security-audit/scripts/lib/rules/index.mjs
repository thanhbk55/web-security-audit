// Rule registry and evaluation. To add a check: add a rule object to one of
// the category modules, add its texts to every locale, and document it in
// docs/checks.md. tests/registry.test.mjs enforces the first two.

import transport from './transport.mjs';
import headers from './headers.mjs';
import email from './email.mjs';
import dns from './dns.mjs';
import web from './web.mjs';
import { resolveReferences } from '../data/references.mjs';
import { parseHsts } from '../parse/headers.mjs';
import { clip } from '../util.mjs';

export const CATEGORIES = ['transport', 'headers', 'email', 'dns', 'web'];

/**
 * Classification of a finding.
 *   issue          confirmed misconfiguration, backed by direct evidence
 *   risk           potential risk: evidence suggests a problem but cannot prove impact from outside
 *   recommendation hardening that is advisable but whose absence is not a vulnerability
 *   unverified     could not be determined (network, tooling or visibility limits)
 *   info           neutral observation
 *   pass           checked and found in order
 *   not_applicable does not apply to this target
 */
export const STATUSES = ['issue', 'risk', 'recommendation', 'unverified', 'info', 'pass', 'not_applicable'];
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const ACTIONABLE = new Set(['issue', 'risk', 'recommendation']);

export const CHECKS = [...transport, ...headers, ...email, ...dns, ...web];

/** P1 = act now, P2 = plan soon, P3 = when convenient. */
export function priorityOf(status, severity) {
  if (!ACTIONABLE.has(status)) return null;
  if (status === 'recommendation') return severity === 'low' ? 'P3' : 'P2';
  if (severity === 'critical' || severity === 'high') return 'P1';
  return severity === 'medium' ? 'P2' : 'P3';
}

/** Context that lets rules weigh severity by what the site actually does. */
export function buildFlags(ev) {
  const page = ev.http?.page ?? {};
  const cookies = ev.http?.https?.cookies ?? [];
  const hasLogin = Boolean(page.hasPasswordField);
  const sessionCookies = cookies.some((c) => c.sessionLike);
  const hstsValue = ev.http?.https?.headers?.['strict-transport-security']?.[0];
  const hsts = hstsValue ? parseHsts(hstsValue) : null;
  return {
    hasLogin,
    sessionCookies,
    interactive: hasLogin || sessionCookies || (page.formCount ?? 0) > 0,
    hasMx: ev.email?.mx?.status === 'found' && !ev.email.mx.nullMx,
    hstsActive: Boolean(hsts?.valid && hsts.maxAge > 0),
  };
}

/** Parameters end up in report sentences and terminal output: strip control characters and cap their length. */
function sanitizeParams(params = {}) {
  return Object.fromEntries(Object.entries(params).map(([key, value]) => [key, typeof value === 'string' ? clip(value, 300) : value]));
}

export function evaluate(evidence, { now = new Date() } = {}) {
  const ctx = { now: new Date(now), flags: buildFlags(evidence) };
  const findings = [];
  for (const check of CHECKS) {
    let res;
    try {
      res = check.run(evidence, ctx);
    } catch (err) {
      res = { status: 'unverified', variant: 'internal_error', params: { detail: String(err?.message ?? err).slice(0, 160) } };
    }
    if (!res) continue;
    const actionable = ACTIONABLE.has(res.status);
    const severity = actionable ? res.severity ?? 'low' : 'none';
    findings.push({
      id: check.id,
      category: check.category,
      status: res.status,
      severity,
      priority: priorityOf(res.status, severity),
      variant: res.variant,
      params: sanitizeParams(res.params),
      evidence: res.evidence ?? [],
      observedAt: res.observedAt ?? evidence.startedAt ?? ctx.now.toISOString(),
      references: resolveReferences([...check.refs, ...(res.extraRefs ?? [])]),
    });
  }
  return findings;
}

export function listChecks() {
  return CHECKS.map((c) => ({ id: c.id, category: c.category, references: resolveReferences(c.refs) }));
}
