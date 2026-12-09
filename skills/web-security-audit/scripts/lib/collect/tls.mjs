// TLS evidence: certificate chain, trust result, negotiated parameters and
// accepted protocol versions.

import { tlsConnectRetry, probeVersions } from '../net/tls-probe.mjs';

export async function collectTls(target, ctx) {
  const out = { observedAt: new Date().toISOString(), reachable: false, port: target.httpsPort };
  let pinned;
  try {
    pinned = await ctx.guard.resolve(target.host);
  } catch (err) {
    return { ...out, error: { code: err.code ?? 'error', message: err.message } };
  }
  const endpoint = { host: target.host, address: pinned.address, family: pinned.family, port: ctx.guard.mapPort(target.host, target.httpsPort), ca: ctx.options.ca, timeoutMs: ctx.options.timeoutMs };
  out.ip = pinned.address;

  let main = await tlsConnectRetry(endpoint);
  if (!main.ok && main.error.kind === 'rejected') {
    // The server may only speak protocol versions modern clients refuse.
    const legacy = await tlsConnectRetry({ ...endpoint, minVersion: 'TLSv1', legacy: true });
    if (legacy.ok) main = { ...legacy, legacyOnly: true };
  }
  if (!main.ok) return { ...out, error: main.error };

  const { ok: _ok, ...details } = main;
  Object.assign(out, details, { reachable: true });
  if (ctx.options.tlsVersions !== false) {
    out.versions = await probeVersions(endpoint, main, { delayMs: ctx.options.delayMs });
  }
  return out;
}
