// HTTP evidence: the HTTPS page and its redirect chain, plain-HTTP behaviour,
// one CORS observation, and security.txt.

import { fetchChain, requestOnce, decodeBody } from '../net/http-client.mjs';
import { parseSetCookie, parseSecurityTxt } from '../parse/headers.mjs';
import { analyzePage, detectTechnologies } from './content.mjs';
import { clip, sleep } from '../util.mjs';

export const CORS_PROBE_ORIGIN = 'https://cors-probe.invalid';
const HEADER_VALUE_LIMIT = 8192;

/** Copy headers for storage: cookie values are dropped, control characters removed. */
function storeHeaders(headers) {
  const out = {};
  for (const [name, values] of Object.entries(headers ?? {}).slice(0, 80)) {
    if (name === 'set-cookie' || name === 'set-cookie2') continue;
    out[clip(name, 80)] = values.slice(0, 10).map((v) => clip(v, HEADER_VALUE_LIMIT));
  }
  return out;
}

function summarizeHop(hop) {
  return {
    url: clip(hop.url, 500),
    status: hop.status ?? null,
    ip: hop.ip ?? null,
    redirectTo: hop.redirectTo ? clip(hop.redirectTo, 500) : null,
    error: hop.error ?? null,
    hsts: hop.headers?.['strict-transport-security']?.[0] ? clip(hop.headers['strict-transport-security'][0], 200) : null,
    observedAt: hop.observedAt,
  };
}

function collectCookies(hops) {
  const cookies = new Map();
  for (const hop of hops) {
    for (const header of hop.headers?.['set-cookie'] ?? []) {
      const cookie = parseSetCookie(header);
      if (!cookie.name || cookie.deleted) continue;
      cookie.setBy = clip(hop.url, 200);
      cookie.overHttps = hop.url.startsWith('https:');
      cookies.set(cookie.name, cookie);
    }
  }
  return [...cookies.values()].slice(0, 50);
}

function looksLikeChallenge(final) {
  if (!final || final.status < 400) return false;
  const h = final.headers ?? {};
  return Boolean(h['cf-mitigated']?.length) || /captcha|challenge|access denied|request blocked/i.test(final.body?.subarray(0, 4000).toString('latin1') ?? '');
}

export async function collectHttp(target, ctx) {
  const { guard, options } = ctx;
  const fetchOptions = {
    guard,
    timeoutMs: options.timeoutMs,
    userAgent: options.userAgent,
    delayMs: options.delayMs,
    allowAnyPort: target.customPorts,
    ca: options.ca,
  };
  const out = { observedAt: new Date().toISOString(), https: null, plain: null, cors: null, securityTxt: null, page: null };

  // 1. The HTTPS page.
  const secure = await fetchChain(target.url, fetchOptions);
  const final = secure.final;
  out.https = {
    startUrl: target.url,
    hops: secure.hops.map(summarizeHop),
    error: secure.error,
    finalUrl: final ? clip(final.url, 500) : null,
    status: final?.status ?? null,
    headers: final ? storeHeaders(final.headers) : {},
    cookies: collectCookies(secure.hops),
    contentType: final?.headers?.['content-type']?.[0] ? clip(final.headers['content-type'][0], 120) : null,
    bodyBytes: final?.body?.length ?? 0,
    truncated: Boolean(final?.truncated),
    challenge: looksLikeChallenge(final),
    offHost: final ? new URL(final.url).hostname !== target.host : false,
    observedAt: final?.observedAt ?? secure.hops.at(-1)?.observedAt ?? out.observedAt,
  };

  if (final && !secure.error) {
    const isHtml = /html/i.test(out.https.contentType ?? '') || /^\s*<(!doctype|html)/i.test(final.body.subarray(0, 200).toString('latin1'));
    if (isHtml && final.status >= 200 && final.status < 300 && final.body.length > 0) {
      try {
        const html = decodeBody(final.body, out.https.contentType);
        out.page = analyzePage(html, final.url, { headers: final.headers, cookies: out.https.cookies, siteDomains: ctx.siteDomains ?? [] });
      } catch (err) {
        out.page = { analyzed: false, reason: `analysis failed: ${clip(err.message, 100)}` };
      }
    } else {
      out.page = { analyzed: false, reason: isHtml ? `HTTP status ${final.status}` : 'response is not an HTML document' };
    }
  } else {
    out.page = { analyzed: false, reason: secure.error ? clip(secure.error.message, 160) : 'no response' };
  }
  if (!out.page.analyzed && final) {
    out.page.technologies = detectTechnologies({ headers: final.headers, cookies: out.https.cookies });
  }

  // 2. Plain HTTP: does it lead to HTTPS?
  await sleep(options.delayMs);
  const plain = await fetchChain(target.httpUrl, { ...fetchOptions, maxBytes: 20_000 });
  const plainFinal = plain.final;
  const firstRedirect = plain.hops[0]?.redirectTo ?? null;
  out.plain = {
    startUrl: target.httpUrl,
    hops: plain.hops.map(summarizeHop),
    error: plain.error,
    finalUrl: plainFinal ? clip(plainFinal.url, 500) : null,
    status: plainFinal?.status ?? null,
    endsOnHttps: plainFinal ? plainFinal.url.startsWith('https:') : false,
    firstRedirect,
    firstRedirectSameHostHttps: firstRedirect ? firstRedirect.startsWith('https:') && new URL(firstRedirect).hostname === target.host : null,
    observedAt: plain.hops[0]?.observedAt ?? out.observedAt,
  };

  // 3. CORS: one ordinary GET carrying a foreign Origin header.
  if (final && !secure.error && options.cors !== false) {
    await sleep(options.delayMs);
    const probe = await requestOnce(final.url, { ...fetchOptions, headers: { Origin: CORS_PROBE_ORIGIN }, wantBody: false });
    out.cors = {
      tested: !probe.error,
      probeOrigin: CORS_PROBE_ORIGIN,
      baselineAllowOrigin: final.headers['access-control-allow-origin']?.[0] ? clip(final.headers['access-control-allow-origin'][0], 200) : null,
      allowOrigin: probe.headers?.['access-control-allow-origin']?.[0] ? clip(probe.headers['access-control-allow-origin'][0], 200) : null,
      allowCredentials: /^true$/i.test(probe.headers?.['access-control-allow-credentials']?.[0] ?? ''),
      status: probe.status ?? null,
      error: probe.error ?? null,
      observedAt: probe.observedAt,
    };
  }

  // 4. security.txt (RFC 9116), a well-known public file.
  if (!secure.error && options.securityTxt !== false) {
    await sleep(options.delayMs);
    const origin = new URL(target.url).origin;
    const url = `${origin}/.well-known/security.txt`;
    const res = await fetchChain(url, { ...fetchOptions, maxRedirects: 3, maxBytes: 30_000 });
    const st = { url, status: 'missing', httpStatus: res.final?.status ?? null, observedAt: res.hops[0]?.observedAt ?? out.observedAt };
    if (res.error) {
      st.status = 'error';
      st.detail = clip(res.error.message, 120);
    } else if (res.final.status === 200) {
      const text = decodeBody(res.final.body, res.final.headers['content-type']?.[0]);
      const parsed = parseSecurityTxt(text);
      if (parsed.contact.length > 0 && !/<html/i.test(text.slice(0, 500))) {
        st.status = 'found';
        st.contactCount = parsed.contact.length;
        st.expires = parsed.expires;
        st.hasExpiresField = parsed.hasExpiresField;
        st.signed = parsed.signed;
      }
    } else if (res.final.status >= 500 || res.final.status === 403 || res.final.status === 429) {
      st.status = 'error';
      st.detail = `HTTP ${res.final.status}`;
    }
    out.securityTxt = st;
  }
  return out;
}
