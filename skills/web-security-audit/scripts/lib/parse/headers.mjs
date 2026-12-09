// Parsers for HTTP response headers. Pure functions, no I/O.

/** Strict-Transport-Security (RFC 6797). */
export function parseHsts(value) {
  const out = { raw: value, maxAge: null, includeSubDomains: false, preload: false, valid: true, errors: [] };
  const seen = new Set();
  for (const part of String(value).split(';')) {
    const directive = part.trim();
    if (!directive) continue;
    const [nameRaw, ...rest] = directive.split('=');
    const name = nameRaw.trim().toLowerCase();
    const arg = rest.join('=').trim().replace(/^"(.*)"$/, '$1');
    if (seen.has(name)) {
      out.valid = false;
      out.errors.push(`duplicate directive ${name}`);
      continue;
    }
    seen.add(name);
    if (name === 'max-age') {
      if (/^\d+$/.test(arg)) out.maxAge = Number(arg);
      else {
        out.valid = false;
        out.errors.push('max-age is not a number');
      }
    } else if (name === 'includesubdomains') out.includeSubDomains = true;
    else if (name === 'preload') out.preload = true;
  }
  if (out.maxAge === null) {
    out.valid = false;
    if (!out.errors.length) out.errors.push('max-age is missing');
  }
  return out;
}

/** Content-Security-Policy → { directive: [sources...] }. First occurrence of a directive wins (CSP3). */
export function parseCsp(value) {
  const policy = {};
  for (const part of String(value).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const name = tokens[0].toLowerCase();
    if (!(name in policy)) policy[name] = tokens.slice(1);
  }
  return policy;
}

const has = (list, token) => list.some((s) => s.toLowerCase() === token);
const hasNonceOrHash = (list) => list.some((s) => /^'(nonce-|sha(256|384|512)-)/i.test(s));

/**
 * Identify the weaknesses in a CSP that matter for script execution and framing.
 * @returns {{weaknesses: string[], scriptSrc: string[]|null, frameAncestors: string[]|null, upgradeInsecure: boolean}}
 */
export function analyzeCsp(policy) {
  const weaknesses = [];
  const scriptSrc = policy['script-src'] ?? policy['default-src'] ?? null;
  if (!scriptSrc) {
    weaknesses.push('no-script-restriction');
  } else {
    const strict = hasNonceOrHash(scriptSrc);
    const strictDynamic = has(scriptSrc, "'strict-dynamic'");
    // With a nonce/hash, CSP2+ browsers ignore 'unsafe-inline'; with
    // 'strict-dynamic', host and scheme sources are ignored as well.
    if (has(scriptSrc, "'unsafe-inline'") && !strict) weaknesses.push('unsafe-inline');
    if (has(scriptSrc, "'unsafe-eval'")) weaknesses.push('unsafe-eval');
    if (!(strict && strictDynamic)) {
      if (scriptSrc.some((s) => s === '*' || /^https?:$/i.test(s) || /^https?:\/\/\*$/i.test(s))) weaknesses.push('wildcard-source');
      if (scriptSrc.some((s) => /^data:$/i.test(s))) weaknesses.push('data-scheme');
    }
  }
  const objectSrc = policy['object-src'] ?? policy['default-src'] ?? null;
  if (!objectSrc || !(objectSrc.length === 0 || has(objectSrc, "'none'"))) {
    if (!objectSrc || objectSrc.some((s) => s === '*' || /^https?:$/i.test(s))) weaknesses.push('object-src-open');
  }
  if (!policy['base-uri']) weaknesses.push('base-uri-missing');
  return {
    weaknesses,
    scriptSrc,
    frameAncestors: policy['frame-ancestors'] ?? null,
    upgradeInsecure: 'upgrade-insecure-requests' in policy,
  };
}

const SESSION_COOKIE = /(^|[_.-])(sess(ion)?(id)?|sid|auth|login|token|jwt|secure|sso|remember|user_?id|account)([_.-]|$)|^(phpsessid|jsessionid|asp\.net_sessionid|aspsessionid\w*|connect\.sid|laravel_session|ci_session|cfid|cftoken|_session_id|wordpress_logged_in\w*|wordpress_sec\w*|sessionid|csrftoken|eccube)$/i;
// Cookies that scripts are meant to read (CSRF double-submit tokens): HttpOnly does not apply.
const SCRIPT_READABLE = /(^|[_-])(xsrf|csrf)[_-]?token$|^csrftoken$/i;

/** Parse one Set-Cookie header. The cookie VALUE is deliberately discarded. */
export function parseSetCookie(header) {
  const parts = String(header).split(';');
  const first = parts.shift() ?? '';
  const eq = first.indexOf('=');
  // Without "=", browsers treat the text as the VALUE of a nameless cookie: keep none of it.
  const name = eq >= 0 ? first.slice(0, eq).trim() : '';
  const cookie = {
    name: name.slice(0, 80),
    secure: false,
    httpOnly: false,
    sameSite: null,
    domain: null,
    path: null,
    persistent: false,
    sessionLike: SESSION_COOKIE.test(name),
    scriptReadable: SCRIPT_READABLE.test(name),
    prefix: /^__Host-Http-/.test(name) ? '__Host-Http-' : /^__Host-/.test(name) ? '__Host-' : /^__Http-/.test(name) ? '__Http-' : /^__Secure-/.test(name) ? '__Secure-' : null,
    deleted: false,
  };
  for (const part of parts) {
    const [k, ...v] = part.split('=');
    const key = k.trim().toLowerCase();
    const val = v.join('=').trim();
    if (key === 'secure') cookie.secure = true;
    else if (key === 'httponly') cookie.httpOnly = true;
    else if (key === 'samesite') cookie.sameSite = val.toLowerCase() || null;
    else if (key === 'domain') cookie.domain = val.toLowerCase().slice(0, 100);
    else if (key === 'path') cookie.path = val.slice(0, 100);
    else if (key === 'max-age') {
      cookie.persistent = true;
      if (/^-?\d+$/.test(val) && Number(val) <= 0) cookie.deleted = true;
    } else if (key === 'expires') {
      cookie.persistent = true;
      const when = Date.parse(val);
      if (!Number.isNaN(when) && when < Date.now()) cookie.deleted = true;
    }
  }
  const problems = [];
  const hostPrefix = cookie.prefix === '__Host-' || cookie.prefix === '__Host-Http-';
  const httpPrefix = cookie.prefix === '__Http-' || cookie.prefix === '__Host-Http-';
  if (cookie.prefix && !cookie.secure) problems.push('prefix-requires-secure');
  if (hostPrefix && (cookie.domain || cookie.path !== '/')) problems.push('prefix-host-scope');
  if (httpPrefix && !cookie.httpOnly) problems.push('prefix-requires-httponly');
  if (cookie.sameSite === 'none' && !cookie.secure) problems.push('samesite-none-insecure');
  cookie.problems = problems;
  return cookie;
}

/** security.txt (RFC 9116). */
export function parseSecurityTxt(text) {
  const fields = {};
  for (const line of String(text).split(/\r?\n/)) {
    const m = /^([A-Za-z-]+):\s*(.+)$/.exec(line.trim());
    if (m) (fields[m[1].toLowerCase()] ??= []).push(m[2].trim().slice(0, 300));
  }
  const expires = fields.expires?.[0] ? new Date(fields.expires[0]) : null;
  return {
    contact: fields.contact ?? [],
    expires: expires && !Number.isNaN(expires.getTime()) ? expires.toISOString() : null,
    hasExpiresField: Boolean(fields.expires),
    signed: /-----BEGIN PGP SIGNED MESSAGE-----/.test(text),
    fieldNames: Object.keys(fields),
  };
}

/** Pull a product name and version out of a banner such as "nginx/1.18.0 (Ubuntu)" or "PHP/7.4.33". */
export function parseBanner(value) {
  const products = [];
  for (const m of String(value).matchAll(/([A-Za-z][A-Za-z0-9._ -]{0,40}?)[/ ]v?(\d+(?:\.\d+){1,3})/g)) {
    products.push({ name: m[1].trim().replace(/\s+/g, ' '), version: m[2] });
  }
  return products;
}
