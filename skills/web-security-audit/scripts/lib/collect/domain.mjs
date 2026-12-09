// Domain registration evidence from public registry data: RDAP where the
// registry offers it, WHOIS (port 43) otherwise. Only registration facts are
// kept (dates, registrar, status codes); registrant contact data is never read.

import { fetchChain } from '../net/http-client.mjs';
import { whoisQuery, whoisServerFor, parseWhois } from '../net/whois.mjs';
import { clip } from '../util.mjs';

const RDAP_BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
// Registries known to offer WHOIS only; saves the IANA referral query.
const WHOIS_SERVERS = { jp: 'whois.jprs.jp' };

async function loadBootstrap(ctx) {
  ctx.shared.rdapBootstrap ??= (async () => {
    const res = await fetchChain(RDAP_BOOTSTRAP_URL, { guard: ctx.guard, maxRedirects: 2, maxBytes: 2_000_000, timeoutMs: ctx.options.timeoutMs, userAgent: ctx.options.userAgent });
    if (res.error || res.final?.status !== 200) return null;
    try {
      const data = JSON.parse(res.final.body.toString('utf8'));
      const map = {};
      for (const [tlds, urls] of data.services ?? []) {
        const url = urls.find((u) => u.startsWith('https://'));
        if (url) for (const tld of tlds) map[tld.toLowerCase()] = url.endsWith('/') ? url : `${url}/`;
      }
      return map;
    } catch {
      return null;
    }
  })();
  return ctx.shared.rdapBootstrap;
}

export function parseRdap(json) {
  const event = (action) => {
    const found = (json.events ?? []).find((e) => e.eventAction === action);
    const date = found ? new Date(found.eventDate) : null;
    return date && !Number.isNaN(date.getTime()) ? date.toISOString() : null;
  };
  const registrarEntity = (json.entities ?? []).find((e) => (e.roles ?? []).includes('registrar'));
  let registrar = null;
  const vcard = registrarEntity?.vcardArray?.[1];
  if (Array.isArray(vcard)) registrar = vcard.find((item) => item[0] === 'fn')?.[3] ?? null;
  return {
    expiresAt: event('expiration'),
    registeredAt: event('registration'),
    registrar: registrar ? clip(registrar, 120) : null,
    statuses: (json.status ?? []).map((s) => clip(String(s).toLowerCase(), 60)).slice(0, 20),
    delegationSigned: typeof json.secureDNS?.delegationSigned === 'boolean' ? json.secureDNS.delegationSigned : null,
  };
}

/** The apex itself, then its parents down to two labels (a delegated sub-zone is not a registration). */
function registrationCandidates(apex) {
  const labels = apex.split('.');
  const names = [];
  for (let i = 0; i <= labels.length - 2 && names.length < 3; i++) names.push(labels.slice(i).join('.'));
  return names;
}

export async function collectDomain(apex, ctx) {
  const out = { domain: apex, source: null, status: 'unknown', expiresAt: null, registeredAt: null, registrar: null, statuses: [], delegationSigned: null, detail: null, observedAt: new Date().toISOString() };
  const tld = apex.split('.').pop();
  const candidates = registrationCandidates(apex);

  const bootstrap = await loadBootstrap(ctx);
  const base = bootstrap?.[tld];
  if (base) {
    for (const name of candidates) {
      const res = await fetchChain(`${base}domain/${name}`, {
        guard: ctx.guard,
        headers: { Accept: 'application/rdap+json, application/json' },
        maxRedirects: 3,
        maxBytes: 500_000,
        timeoutMs: ctx.options.timeoutMs,
        userAgent: ctx.options.userAgent,
      });
      out.observedAt = res.hops[0]?.observedAt ?? out.observedAt;
      if (res.error) {
        out.detail = clip(`RDAP: ${res.error.message}`, 160);
        break;
      }
      if (res.final.status === 404) continue;
      if (res.final.status !== 200) {
        out.detail = `RDAP server returned HTTP ${res.final.status}`;
        break;
      }
      try {
        const parsed = parseRdap(JSON.parse(res.final.body.toString('utf8')));
        return { ...out, ...parsed, domain: name, source: 'rdap', status: 'found', detail: null };
      } catch {
        out.detail = 'RDAP response could not be parsed';
        break;
      }
    }
  }

  if (ctx.options.whois === false) return out;
  let server = WHOIS_SERVERS[tld] ?? null;
  if (!server) {
    const referral = await whoisServerFor(tld, { guard: ctx.guard, timeoutMs: ctx.options.timeoutMs });
    server = referral.server ?? null;
    if (!server) {
      out.detail ??= referral.error ? clip(`WHOIS: ${referral.error.message}`, 160) : `no RDAP or WHOIS service is published for .${tld}`;
      return out;
    }
  }
  for (const name of candidates) {
    const res = await whoisQuery(server, tld === 'jp' ? `${name}/e` : name, { guard: ctx.guard, timeoutMs: ctx.options.timeoutMs });
    out.observedAt = res.observedAt;
    if (res.error) {
      out.detail = clip(`WHOIS (${server}): ${res.error.message}`, 160);
      return out;
    }
    const parsed = parseWhois(res.text ?? '');
    if (!parsed.found) continue;
    return {
      ...out,
      domain: name,
      source: 'whois',
      status: parsed.expiresAt ? 'found' : 'no-expiry',
      expiresAt: parsed.expiresAt,
      registrar: parsed.registrar,
      statuses: parsed.statuses.map((s) => s.toLowerCase()),
      detail: parsed.expiresAt ? null : `the WHOIS answer from ${server} does not state an expiry date`,
    };
  }
  out.detail ??= `no registration record found via ${server}`;
  return out;
}
