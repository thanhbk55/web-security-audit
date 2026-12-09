// Guarded HTTP(S) GET client. Plain requests only: no cookies are replayed,
// no credentials are sent, redirects are followed manually so that every hop
// is vetted by the NetGuard, and response bodies are size-capped.

import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import { NetGuard, GuardError } from './guard.mjs';
import { VERSION } from '../util.mjs';

// Identifies the tool honestly; override with --user-agent if a site's firewall requires it.
export const DEFAULT_USER_AGENT = `Mozilla/5.0 (compatible; web-security-audit/${VERSION})`;

const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);
// Connection-level hiccups worth exactly one more try.
const RETRYABLE = new Set(['ECONNRESET', 'EPIPE']);

function headerMap(rawHeaders) {
  const map = {};
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = rawHeaders[i].toLowerCase();
    (map[name] ??= []).push(rawHeaders[i + 1]);
  }
  return map;
}

function decoderFor(encoding) {
  switch (String(encoding ?? '').trim().toLowerCase()) {
    case 'gzip':
    case 'x-gzip':
      return zlib.createGunzip();
    case 'deflate':
      return zlib.createInflate();
    case 'br':
      return zlib.createBrotliDecompress();
    default:
      return null;
  }
}

function sniffCharset(contentType, bytes) {
  const fromHeader = /charset\s*=\s*["']?([\w.:-]+)/i.exec(contentType ?? '');
  if (fromHeader) return fromHeader[1];
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return 'utf-8';
  const head = bytes.subarray(0, 4096).toString('latin1');
  const meta = /<meta[^>]+charset\s*=\s*["']?([\w.:-]+)/i.exec(head);
  return meta ? meta[1] : 'utf-8';
}

export function decodeBody(bytes, contentType) {
  const charset = sniffCharset(contentType, bytes);
  try {
    return new TextDecoder(charset, { fatal: false }).decode(bytes);
  } catch {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }
}

/**
 * Perform one GET request (no redirect following).
 * Never throws for network errors: returns `{ error: {code, message} }`.
 */
export async function requestOnce(urlInput, {
  guard,
  headers = {},
  timeoutMs = 12000,
  maxBytes = 1_500_000,
  userAgent = DEFAULT_USER_AGENT,
  allowAnyPort = false,
  wantBody = true,
  ca,
} = {}) {
  const url = urlInput instanceof URL ? urlInput : new URL(urlInput);
  const observedAt = new Date().toISOString();
  const result = { url: url.href, observedAt };
  let pinned;
  try {
    guard.checkUrl(url, { allowAnyPort });
    pinned = await guard.resolve(url.hostname);
  } catch (err) {
    result.error = { code: err.code ?? 'error', message: err.message, blocked: err instanceof GuardError && String(err.code).startsWith('blocked'), dnsStatus: err.dnsStatus ?? null };
    return result;
  }
  result.ip = pinned.address;
  const isHttps = url.protocol === 'https:';
  const options = {
    method: 'GET',
    protocol: url.protocol,
    host: url.hostname.replace(/^\[|\]$/g, ''),
    port: guard.mapPort(url.hostname, Number(url.port) || (isHttps ? 443 : 80)),
    path: `${url.pathname}${url.search}`,
    agent: false,
    lookup: NetGuard.pinnedLookup(pinned.address, pinned.family),
    headers: {
      'User-Agent': userAgent,
      Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'en,ja;q=0.8',
      'Accept-Encoding': 'gzip, deflate, br',
      ...headers,
    },
    // Certificate problems are reported by the TLS checks; headers are still
    // worth collecting, so the fetch itself does not abort on them.
    rejectUnauthorized: false,
    ...(ca ? { ca } : {}),
  };

  return new Promise((resolve) => {
    let settled = false;
    const done = (extra) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(Object.assign(result, extra));
    };
    const req = (isHttps ? https : http).request(options, (res) => {
      try {
        onResponse(res);
      } catch (err) {
        // A listener must not throw: that would bypass every caller's error handling.
        res.destroy();
        done({ error: { code: 'malformed-response', message: String(err?.message ?? err).slice(0, 200) } });
      }
    });
    const onResponse = (res) => {
      result.status = res.statusCode;
      result.httpVersion = res.httpVersion;
      result.rawHeaders = [];
      for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) result.rawHeaders.push([res.rawHeaders[i], res.rawHeaders[i + 1]]);
      result.headers = headerMap(res.rawHeaders);
      if (isHttps && res.socket?.getPeerCertificate) {
        result.tls = {
          authorized: res.socket.authorized,
          authorizationError: res.socket.authorizationError ? String(res.socket.authorizationError) : null,
          protocol: res.socket.getProtocol?.() ?? null,
        };
      }
      if (!wantBody || REDIRECT_STATUS.has(res.statusCode)) {
        res.destroy();
        return done({ body: Buffer.alloc(0), truncated: false });
      }
      const chunks = [];
      let size = 0;
      let truncated = false;
      const decoder = decoderFor(result.headers['content-encoding']?.[0]);
      const stream = decoder ? res.pipe(decoder) : res;
      const finishBody = () => done({ body: Buffer.concat(chunks), truncated });
      stream.on('data', (chunk) => {
        if (truncated) return;
        if (size + chunk.length > maxBytes) {
          chunks.push(chunk.subarray(0, maxBytes - size));
          size = maxBytes;
          truncated = true;
          res.destroy();
          decoder?.destroy();
          finishBody();
          return;
        }
        chunks.push(chunk);
        size += chunk.length;
      });
      stream.on('end', finishBody);
      stream.on('close', finishBody);
      stream.on('error', finishBody); // keep whatever was decoded so far
      res.on('error', finishBody);
    };
    const timer = setTimeout(() => {
      req.destroy();
      done({ error: { code: 'timeout', message: `Request timed out after ${timeoutMs} ms` } });
    }, timeoutMs);
    req.on('error', (err) => {
      if (result.status) done({ body: Buffer.alloc(0), truncated: true });
      else done({ error: { code: err.code ?? 'network', message: err.message } });
    });
    req.end();
  });
}

/**
 * GET with manual redirect following.
 * @returns {Promise<{hops: object[], final: object|null, error: object|null, tooManyRedirects: boolean}>}
 */
export async function fetchChain(startUrl, { maxRedirects = 8, delayMs = 0, ...options } = {}) {
  const hops = [];
  const seen = new Set();
  let current = new URL(startUrl);
  let allowAnyPort = options.allowAnyPort ?? false;
  for (let i = 0; i <= maxRedirects; i++) {
    if (i > 0 && delayMs) await new Promise((r) => setTimeout(r, delayMs));
    let hop = await requestOnce(current, { ...options, allowAnyPort });
    if (hop.error && RETRYABLE.has(hop.error.code)) {
      await new Promise((r) => setTimeout(r, 300));
      hop = await requestOnce(current, { ...options, allowAnyPort });
    }
    hops.push(hop);
    if (hop.error) return { hops, final: null, error: hop.error, tooManyRedirects: false };
    const location = hop.headers.location?.[0];
    if (!REDIRECT_STATUS.has(hop.status) || !location) {
      return { hops, final: hop, error: null, tooManyRedirects: false };
    }
    let next;
    try {
      next = new URL(location, current);
    } catch {
      return { hops, final: hop, error: { code: 'bad-redirect', message: 'Redirect target is not a valid URL' }, tooManyRedirects: false };
    }
    next.hash = '';
    hop.redirectTo = next.href;
    if (seen.has(next.href)) {
      return { hops, final: hop, error: { code: 'redirect-loop', message: 'Redirect loop detected' }, tooManyRedirects: false };
    }
    seen.add(next.href);
    // An explicitly requested non-standard port is only honoured for the
    // original host; redirects elsewhere must use the standard web ports.
    if (next.host !== current.host) allowAnyPort = false;
    current = next;
  }
  return { hops, final: hops.at(-1), error: { code: 'too-many-redirects', message: `More than ${maxRedirects} redirects` }, tooManyRedirects: true };
}
