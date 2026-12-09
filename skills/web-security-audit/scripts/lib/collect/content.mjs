// Page analysis: pure function over the markup and headers of the page that
// was already fetched. Nothing is executed and no further requests are made.

import { scanHtml } from '../parse/html.mjs';
import { parseBanner } from '../parse/headers.mjs';
import { clip, redact, uniq } from '../util.mjs';
import {
  TECH_SIGNATURES, LIBRARY_PATTERNS, COMPROMISED_SCRIPT_HOSTS, STATIC_CDN_HOSTS, SECRET_PATTERNS, DEBUG_PATTERNS,
} from '../data/signatures.mjs';

const ACTIVE_TAGS = new Set(['script', 'iframe', 'link', 'object', 'embed']);

function resolveUrl(value, base) {
  try {
    const url = new URL(value, base);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url : null;
  } catch {
    return null;
  }
}

const hostIn = (host, list) => list.some((entry) => host === entry || host.endsWith(`.${entry}`));

export function detectTechnologies({ headers = {}, cookies = [], doc = null, assetUrls = [] }) {
  const found = new Map();
  const add = (sig, version, source) => {
    const existing = found.get(sig.name);
    if (existing) {
      if (!existing.version && version) existing.version = version;
      return;
    }
    found.set(sig.name, { name: sig.name, category: sig.category, stack: sig.stack ?? null, version: version || null, source });
  };
  const generators = doc ? doc.metas.filter((m) => m.name === 'generator').map((m) => m.content) : [];
  for (const sig of TECH_SIGNATURES) {
    if (sig.header) {
      for (const value of headers[sig.header[0]] ?? []) {
        const m = sig.header[1].exec(value);
        if (m) add(sig, m[1], `${sig.header[0]} header`);
      }
    }
    if (sig.generator) {
      for (const value of generators) {
        const m = sig.generator.exec(value.trim());
        if (m) add(sig, m[1], 'meta generator');
      }
    }
    if (sig.asset && assetUrls.some((u) => sig.asset.test(u))) add(sig, null, 'asset URL');
    if (sig.cookie && cookies.some((c) => sig.cookie.test(c.name))) add(sig, null, 'cookie name');
  }
  return [...found.values()];
}

export function detectLibraries(assetUrls) {
  const libs = new Map();
  for (const url of assetUrls) {
    for (const lib of LIBRARY_PATTERNS) {
      const match = lib.patterns.map((p) => p.exec(url)).find(Boolean);
      if (!match) continue;
      const key = `${lib.name}@${match[1]}`;
      if (!libs.has(key)) libs.set(key, { name: lib.name, version: match[1], url: clip(url, 200) });
      break; // a URL names one library; more specific patterns come first
    }
  }
  return [...libs.values()];
}

export function findSecrets(text) {
  const hits = [];
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    const seen = new Set();
    let m;
    while ((m = pattern.regex.exec(text)) && hits.length < 20) {
      if (seen.has(m[0]) || pattern.ignore?.(m[0])) continue;
      seen.add(m[0]);
      hits.push({ type: pattern.type, severity: pattern.severity, status: pattern.status, preview: redact(m[0]) });
      if (seen.size >= 3) break;
    }
  }
  return hits;
}

/** Replace anything that matches a credential pattern with its redacted preview (used for URLs kept as evidence). */
export function scrubSecrets(text) {
  let out = String(text);
  for (const pattern of SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    out = out.replace(pattern.regex, (match) => (pattern.ignore?.(match) ? match : redact(match)));
  }
  return out;
}

export function findDebugOutput(text) {
  const hits = [];
  for (const pattern of DEBUG_PATTERNS) {
    const m = pattern.regex.exec(text);
    if (m) hits.push({ type: pattern.type, preview: clip(m[0].replace(/<[^>]+>/g, ' '), 120) });
  }
  return hits;
}

/**
 * @param {string} html decoded markup of the final page
 * @param {string} pageUrl URL the markup was served from
 * @param {{headers?: object, cookies?: object[], siteDomains?: string[]}} context
 */
export function analyzePage(html, pageUrl, { headers = {}, cookies = [], siteDomains = [] } = {}) {
  const doc = scanHtml(html);
  const page = new URL(pageUrl);
  const base = resolveUrl(doc.baseHref ?? '', page) ?? page;
  const own = uniq([page.hostname, ...siteDomains].filter(Boolean));
  const isHttps = page.protocol === 'https:';

  const scripts = [];
  const styles = [];
  const mixed = { active: [], passive: [], forms: [] };
  const noteMixed = (tag, url) => {
    if (!isHttps || url.protocol !== 'http:') return;
    (ACTIVE_TAGS.has(tag) ? mixed.active : mixed.passive).push({ tag, url: clip(scrubSecrets(url.href), 200) });
  };

  for (const s of doc.scripts) {
    const url = resolveUrl(s.src, base);
    if (!url) continue;
    noteMixed('script', url);
    scripts.push({
      url: clip(scrubSecrets(url.href), 300),
      host: url.hostname,
      thirdParty: !hostIn(url.hostname, own),
      integrity: Boolean(s.integrity),
      staticCdn: hostIn(url.hostname, STATIC_CDN_HOSTS),
    });
  }
  for (const l of doc.links) {
    const rels = l.rel.split(/\s+/);
    const isStyle = rels.includes('stylesheet');
    const isScriptPreload = (rels.includes('preload') || rels.includes('modulepreload')) && (l.as === 'script' || rels.includes('modulepreload'));
    if (!isStyle && !isScriptPreload) continue;
    const url = resolveUrl(l.href, base);
    if (!url) continue;
    noteMixed('link', url);
    if (isStyle) {
      styles.push({
        url: clip(scrubSecrets(url.href), 300),
        host: url.hostname,
        thirdParty: !hostIn(url.hostname, own),
        integrity: Boolean(l.integrity),
        staticCdn: hostIn(url.hostname, STATIC_CDN_HOSTS),
      });
    }
  }
  for (const e of doc.embeds) {
    const url = resolveUrl(e.src, base);
    if (url) noteMixed(e.tag, url);
  }
  for (const f of doc.forms) {
    const url = resolveUrl(f.action || page.href, base);
    if (url && isHttps && url.protocol === 'http:') mixed.forms.push(clip(scrubSecrets(url.href), 200));
  }

  const assetUrls = [...scripts.map((s) => s.url), ...styles.map((s) => s.url)];
  const thirdPartyScriptHosts = uniq(scripts.filter((s) => s.thirdParty).map((s) => s.host)).sort();
  const sriCandidates = [...scripts, ...styles].filter((r) => r.thirdParty && r.staticCdn);
  const metaCsp = doc.metas.find((m) => m.httpEquiv === 'content-security-policy')?.content ?? null;

  const versionDisclosures = [];
  for (const name of ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']) {
    for (const value of headers[name] ?? []) {
      const products = name.startsWith('x-aspnet') ? [{ name: name === 'x-aspnet-version' ? 'ASP.NET' : 'ASP.NET MVC', version: value.trim() }] : parseBanner(value);
      for (const p of products) versionDisclosures.push({ source: `${name} header`, product: clip(p.name, 40), version: clip(p.version, 20), raw: clip(value, 120) });
    }
  }
  for (const meta of doc.metas.filter((m) => m.name === 'generator')) {
    for (const p of parseBanner(meta.content)) {
      versionDisclosures.push({ source: 'meta generator', product: clip(p.name, 40), version: clip(p.version, 20), raw: clip(meta.content, 120) });
    }
  }

  return {
    analyzed: true,
    url: page.href,
    title: clip(doc.title ?? '', 120),
    hasPasswordField: doc.hasPasswordField,
    formCount: doc.forms.length,
    scriptCount: scripts.length + doc.inlineScripts.length,
    inlineScriptCount: doc.inlineScripts.length,
    externalScripts: scripts.slice(0, 80),
    stylesheets: styles.slice(0, 40),
    thirdPartyScriptHosts,
    compromisedHosts: uniq(scripts.map((s) => s.host).filter((h) => hostIn(h, COMPROMISED_SCRIPT_HOSTS))),
    sri: {
      candidates: sriCandidates.length,
      missing: sriCandidates.filter((r) => !r.integrity).map((r) => r.url).slice(0, 20),
    },
    mixed: { active: mixed.active.slice(0, 20), passive: mixed.passive.slice(0, 20), forms: mixed.forms.slice(0, 10) },
    metaCsp: metaCsp ? metaCsp.slice(0, 4000) : null,
    technologies: detectTechnologies({ headers, cookies, doc, assetUrls }),
    libraries: detectLibraries(assetUrls),
    versionDisclosures: versionDisclosures.slice(0, 20),
    secrets: findSecrets(html),
    debugOutput: findDebugOutput(html),
  };
}
