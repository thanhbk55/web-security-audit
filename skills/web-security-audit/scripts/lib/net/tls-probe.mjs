// TLS handshake probes. A probe completes the handshake, records what was
// negotiated and which certificates were presented, then closes the
// connection without sending any application data.

import tls from 'node:tls';
import { NetGuard } from './guard.mjs';
import { clip } from '../util.mjs';

const fmtName = (obj) => {
  if (!obj || typeof obj !== 'object') return '';
  return ['CN', 'O', 'OU', 'C']
    .filter((k) => obj[k])
    .map((k) => `${k}=${Array.isArray(obj[k]) ? obj[k].join('+') : obj[k]}`)
    .join(', ');
};

/** ISO timestamp, or null when the certificate carries a time that cannot be parsed. */
function safeIso(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

const firstOf = (value) => {
  const first = [value].flat().filter(Boolean)[0];
  return first === undefined ? null : clip(first, 200);
};

/** Certificate fields are attacker-controlled text: everything is length-capped and nothing here may throw. */
export function describeCert(cert) {
  if (!cert || !cert.raw) return null;
  return {
    subject: clip(fmtName(cert.subject), 400),
    subjectCN: firstOf(cert.subject?.CN),
    issuer: clip(fmtName(cert.issuer), 400),
    issuerOrg: firstOf(cert.issuer?.O) ?? firstOf(cert.issuer?.CN),
    validFrom: safeIso(cert.valid_from),
    validTo: safeIso(cert.valid_to),
    serialNumber: cert.serialNumber ? clip(cert.serialNumber, 80) : null,
    fingerprint256: cert.fingerprint256 ?? null,
    subjectAltNames: String(cert.subjectaltname ?? '')
      .split(/,\s*/)
      .filter(Boolean)
      .slice(0, 100)
      .map((name) => clip(name, 255)),
    keyType: cert.asn1Curve || cert.nistCurve ? 'EC' : cert.bits ? 'RSA' : 'unknown',
    keyBits: cert.bits ?? null,
    curve: cert.nistCurve ?? cert.asn1Curve ?? null,
    selfIssued: fmtName(cert.subject) === fmtName(cert.issuer),
    isCA: cert.ca === true,
  };
}

function collectChain(leaf) {
  const chain = [];
  const seen = new Set();
  let cert = leaf;
  while (cert && cert.raw && !seen.has(cert.fingerprint256) && chain.length < 10) {
    seen.add(cert.fingerprint256);
    chain.push(describeCert(cert));
    cert = cert.issuerCertificate;
  }
  return chain;
}

// Errors raised by the local TLS stack (not by the peer) when it is unable or
// unwilling to offer the requested protocol version.
const LOCAL_ERRORS = /NO_PROTOCOLS_AVAILABLE|UNSUPPORTED_PROTOCOL|ERR_TLS_INVALID_PROTOCOL_VERSION|ERR_TLS_PROTOCOL_VERSION_CONFLICT|no protocols available|NO_CIPHERS_AVAILABLE|INVALID_ARG/i;
const VERSION_REJECTED = /PROTOCOL_VERSION|ALERT_PROTOCOL|WRONG_VERSION|HANDSHAKE_FAILURE|VERSION_TOO_LOW|INAPPROPRIATE_FALLBACK|WRONG_SSL_VERSION|ECONNRESET|EPIPE|socket hang up|disconnected before secure/i;

/**
 * Open one TLS connection.
 * @returns {Promise<object>} never rejects; `ok` tells whether the handshake completed
 */
export function tlsConnect({ host, address, family, port = 443, minVersion, maxVersion, legacy = false, timeoutMs = 10000, ca, withCertificate = true }) {
  return new Promise((resolve) => {
    const observedAt = new Date().toISOString();
    let settled = false;
    let socket;
    const done = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.destroy();
      resolve({ observedAt, ...value });
    };
    const timer = setTimeout(() => done({ ok: false, error: { code: 'timeout', message: 'TLS handshake timed out', kind: 'network' } }), timeoutMs);
    const classify = (err) => {
      const text = `${err.code ?? ''} ${err.message ?? ''}`;
      let kind = 'network';
      if (LOCAL_ERRORS.test(text)) kind = 'local';
      else if (VERSION_REJECTED.test(text)) kind = 'rejected';
      else if (/^ERR_SSL|^EPROTO|SSL routines|alert/i.test(text)) kind = 'rejected';
      return { code: err.code ?? 'error', message: String(err.message ?? err).slice(0, 200), kind };
    };
    try {
      socket = tls.connect({
        host: address,
        port,
        servername: /^[\d.]+$|:/.test(host) ? undefined : host,
        lookup: NetGuard.pinnedLookup(address, family),
        rejectUnauthorized: false,
        ALPNProtocols: ['h2', 'http/1.1'],
        ...(minVersion ? { minVersion } : {}),
        ...(maxVersion ? { maxVersion } : {}),
        // TLS 1.0/1.1 can only be offered at OpenSSL security level 0.
        ...(legacy ? { ciphers: 'DEFAULT:@SECLEVEL=0' } : {}),
        ...(ca ? { ca } : {}),
      });
    } catch (err) {
      return done({ ok: false, error: classify(err) });
    }
    socket.once('error', (err) => done({ ok: false, error: classify(err) }));
    socket.once('secureConnect', () => {
      // This runs as an event listener: an exception here would escape every
      // try/catch upstream and terminate the process.
      try {
        done(readHandshake());
      } catch (err) {
        done({ ok: false, error: { code: 'malformed-handshake-data', message: String(err?.message ?? err).slice(0, 200), kind: 'network' } });
      }
    });
    const readHandshake = () => {
      const out = {
        ok: true,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher()?.standardName ?? socket.getCipher()?.name ?? null,
        alpn: socket.alpnProtocol || null,
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
      };
      const info = socket.getEphemeralKeyInfo?.();
      if (info && info.type) out.keyExchange = { type: info.type, name: info.name ?? null, size: info.size ?? null };
      if (withCertificate) {
        const peer = socket.getPeerCertificate(true);
        out.chain = collectChain(peer);
        const hostError = peer?.raw ? tls.checkServerIdentity(host, peer) : new Error('no certificate');
        out.hostnameMatch = !hostError;
        out.hostnameError = hostError ? String(hostError.message).slice(0, 200) : null;
      }
      return out;
    };
  });
}

const TRANSIENT = /ECONNRESET|EPIPE|socket hang up|disconnected before secure/i;

/** tlsConnect with one more try when the connection was reset, which is often a network hiccup rather than an answer. */
export async function tlsConnectRetry(options, { retries = 1, pauseMs = 400 } = {}) {
  let result = await tlsConnect(options);
  for (let i = 0; i < retries && !result.ok && TRANSIENT.test(`${result.error.code} ${result.error.message}`); i++) {
    await new Promise((r) => setTimeout(r, pauseMs));
    result = await tlsConnect(options);
  }
  return result;
}

export const PROBED_VERSIONS = ['TLSv1.3', 'TLSv1.2', 'TLSv1.1', 'TLSv1'];
const RANK = { TLSv1: 0, 'TLSv1.1': 1, 'TLSv1.2': 2, 'TLSv1.3': 3 };

/**
 * Determine which protocol versions the server accepts.
 *
 * The first handshake (`main`) offered every version this client supports, so
 * the version the server picked is its best one: higher versions are not
 * supported, and that conclusion needs no further connection. Each lower
 * version is tested with one handshake that offers only that version.
 *
 * Result per version: 'supported' | 'not-supported' | 'unknown'
 * ('unknown' = the local TLS library could not offer that version, or the network failed).
 */
export async function probeVersions(target, main, { delayMs = 150 } = {}) {
  const versions = {};
  const negotiated = main.protocol;
  for (const version of PROBED_VERSIONS) {
    if (version === negotiated) {
      versions[version] = { status: 'supported', cipher: main.cipher, detail: 'negotiated in the first handshake', observedAt: main.observedAt };
      continue;
    }
    if (negotiated in RANK && RANK[version] > RANK[negotiated]) {
      versions[version] = { status: 'not-supported', detail: `server chose ${negotiated} although ${version} was offered`, observedAt: main.observedAt };
      continue;
    }
    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
    const legacy = version === 'TLSv1' || version === 'TLSv1.1';
    const res = await tlsConnectRetry({ ...target, minVersion: version, maxVersion: version, legacy, withCertificate: false });
    if (res.ok) versions[version] = { status: 'supported', cipher: res.cipher };
    else if (res.error.kind === 'rejected') versions[version] = { status: 'not-supported', detail: res.error.code };
    else versions[version] = { status: 'unknown', detail: `${res.error.kind}: ${res.error.code}` };
    versions[version].observedAt = res.observedAt;
  }
  return versions;
}
