// Shared helpers for rule modules.

import { clip } from '../util.mjs';

/** One piece of evidence: what was looked at and what was seen. */
export const E = (label, value) => ({ label: clip(label, 120), value: clip(value, 500) });

export const unverified = (variant, params = {}, evidence = []) => ({ status: 'unverified', variant, params, evidence });
export const notApplicable = (variant, params = {}, evidence = []) => ({ status: 'not_applicable', variant, params, evidence });

/** Returns an "unverified" result when no TLS evidence exists, otherwise null. */
export function tlsGate(ev) {
  if (ev.tls?.reachable) return null;
  const error = ev.tls?.error ? [E('TLS connection', `${ev.tls.error.code}: ${ev.tls.error.message}`)] : [];
  return unverified('no_https', {}, error);
}

/** Returns an "unverified" result when the HTTPS page could not be fetched, otherwise null. */
export function httpsGate(ev) {
  const https = ev.http?.https;
  if (https && https.status && !https.error) return null;
  const error = https?.error ? [E('HTTPS request', `${https.error.code}: ${https.error.message}`)] : [];
  return unverified('no_response', {}, error);
}

/** Returns a "not applicable" result when zone-level checks make no sense for this target. */
export function zoneGate(ev) {
  if (ev.target.isIp) return notApplicable('ip_target');
  if (ev.scope?.sharedPlatform) return notApplicable('shared_platform', { suffix: ev.scope.sharedPlatform });
  return null;
}

export const firstHeader = (ev, name) => ev.http?.https?.headers?.[name]?.[0] ?? null;
export const allHeaders = (ev, name) => ev.http?.https?.headers?.[name] ?? [];
