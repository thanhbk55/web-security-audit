// Rules: what the site reveals about its software, third-party code, and
// sensitive content in the fetched page.

import { assessComponent } from '../data/eol.mjs';
import { E, unverified, notApplicable, httpsGate } from './helpers.mjs';

const SEVERITY_ORDER = ['low', 'medium', 'high', 'critical'];
const maxSeverity = (list) => list.reduce((max, s) => (SEVERITY_ORDER.indexOf(s) > SEVERITY_ORDER.indexOf(max) ? s : max), 'low');

function pageGate(ev) {
  const gate = httpsGate(ev);
  if (gate) return gate;
  if (!ev.http.page?.analyzed) return unverified('not_analyzed', { reason: ev.http.page?.reason ?? '' });
  return null;
}

/** Every component whose version is publicly visible, de-duplicated. */
export function visibleComponents(ev) {
  const page = ev.http?.page ?? {};
  const items = new Map();
  const add = (name, version, source) => {
    if (!name || !version) return;
    const key = `${name.toLowerCase()}@${version}`;
    if (!items.has(key)) items.set(key, { name, version, source });
  };
  for (const t of page.technologies ?? []) add(t.name, t.version, t.source);
  for (const l of page.libraries ?? []) add(l.name, l.version, 'asset URL');
  for (const d of page.versionDisclosures ?? []) add(d.product, d.version, d.source);
  return [...items.values()];
}

export default [
  {
    id: 'web.technology',
    category: 'web',
    refs: [],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const tech = ev.http.page?.technologies ?? [];
      const observedAt = ev.http.https.observedAt;
      if (!tech.length) return { status: 'info', variant: 'none', observedAt };
      return {
        status: 'info',
        variant: 'detected',
        params: { list: tech.map((t) => (t.version ? `${t.name} ${t.version}` : t.name)).join(', ') },
        evidence: tech.slice(0, 15).map((t) => E(t.name + (t.version ? ` ${t.version}` : ''), `${t.category}, seen in ${t.source}`)),
        observedAt,
      };
    },
  },
  {
    id: 'web.version-disclosure',
    category: 'web',
    refs: ['owasp-headers', 'owasp-fingerprint'],
    run(ev) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const observedAt = ev.http.https.observedAt;
      const list = ev.http.page?.versionDisclosures ?? [];
      if (!list.length) return { status: 'pass', variant: 'ok', observedAt };
      return {
        status: 'recommendation',
        severity: 'low',
        variant: 'disclosed',
        params: { list: [...new Set(list.map((d) => `${d.product} ${d.version}`))].slice(0, 6).join(', ') },
        evidence: list.slice(0, 8).map((d) => E(d.source, d.raw)),
        observedAt,
      };
    },
  },
  {
    id: 'web.outdated-components',
    category: 'web',
    refs: ['owasp-a06', 'endoflife'],
    run(ev, ctx) {
      const gate = httpsGate(ev);
      if (gate) return gate;
      const observedAt = ev.http.https.observedAt;
      const components = visibleComponents(ev);
      if (!components.length) return { ...unverified('nothing_visible'), observedAt };
      const flagged = components
        .map((c) => ({ ...c, assessment: assessComponent(c.name, c.version, ctx.now) }))
        .filter((c) => c.assessment);
      if (!flagged.length) {
        return {
          status: 'pass',
          variant: 'ok',
          params: { count: components.length },
          evidence: components.slice(0, 10).map((c) => E(`${c.name} ${c.version}`, `seen in ${c.source}`)),
          observedAt,
        };
      }
      const hasVulnerable = flagged.some((c) => c.assessment.kind === 'vulnerable');
      return {
        status: 'risk',
        severity: hasVulnerable || flagged.some((c) => /php|iis|apache|drupal|wordpress/i.test(c.name)) ? 'medium' : 'low',
        variant: 'found',
        params: { list: flagged.map((c) => `${c.name} ${c.version}`).slice(0, 6).join(', '), count: flagged.length },
        evidence: flagged.slice(0, 8).map((c) => E(`${c.name} ${c.version} (${c.source})`, c.assessment.detail)),
        observedAt,
        extraRefs: [...new Set(flagged.map((c) => c.assessment.ref))],
      };
    },
  },
  {
    id: 'web.third-party-scripts',
    category: 'web',
    refs: ['owasp-third-party-js', 'sansec-polyfill'],
    run(ev) {
      const gate = pageGate(ev);
      if (gate) return gate;
      const page = ev.http.page;
      const observedAt = ev.http.https.observedAt;
      const hosts = page.thirdPartyScriptHosts;
      if (page.compromisedHosts.length) {
        return {
          status: 'risk',
          severity: 'high',
          variant: 'compromised_host',
          params: { hosts: page.compromisedHosts.join(', ') },
          evidence: page.externalScripts.filter((s) => page.compromisedHosts.some((h) => s.host === h || s.host.endsWith(`.${h}`))).slice(0, 5).map((s) => E('<script src>', s.url)),
          observedAt,
        };
      }
      if (!hosts.length) return { status: 'pass', variant: 'none', observedAt };
      return { status: 'info', variant: 'listed', params: { count: hosts.length }, evidence: [E('Third-party script hosts', hosts.slice(0, 25).join(', '))], observedAt };
    },
  },
  {
    id: 'web.sri',
    category: 'web',
    refs: ['mdn-sri', 'w3c-sri'],
    run(ev) {
      const gate = pageGate(ev);
      if (gate) return gate;
      const { sri } = ev.http.page;
      const observedAt = ev.http.https.observedAt;
      if (!sri.candidates) return { ...notApplicable('no_cdn_resources'), observedAt };
      if (!sri.missing.length) return { status: 'pass', variant: 'ok', params: { count: sri.candidates }, observedAt };
      return {
        status: 'recommendation',
        severity: 'low',
        variant: 'missing',
        params: { missing: sri.missing.length, total: sri.candidates },
        evidence: sri.missing.slice(0, 6).map((u) => E('No integrity attribute', u)),
        observedAt,
      };
    },
  },
  {
    id: 'web.exposed-secrets',
    category: 'web',
    refs: ['owasp-secrets', 'cwe-798'],
    run(ev) {
      const gate = pageGate(ev);
      if (gate) return gate;
      const hits = ev.http.page.secrets;
      const observedAt = ev.http.https.observedAt;
      if (!hits.length) return { status: 'pass', variant: 'ok', observedAt };
      const confirmed = hits.filter((h) => h.status === 'issue');
      const relevant = confirmed.length ? confirmed : hits;
      return {
        status: confirmed.length ? 'issue' : 'risk',
        severity: maxSeverity(relevant.map((h) => h.severity)),
        variant: 'found',
        params: { types: [...new Set(hits.map((h) => h.type))].join(', '), count: hits.length },
        evidence: hits.slice(0, 8).map((h) => E(h.type, h.preview)),
        observedAt,
      };
    },
  },
  {
    id: 'web.debug-output',
    category: 'web',
    refs: ['owasp-error-handling', 'cwe-209'],
    run(ev) {
      const gate = pageGate(ev);
      if (gate) return gate;
      const hits = ev.http.page.debugOutput;
      const observedAt = ev.http.https.observedAt;
      if (!hits.length) return { status: 'pass', variant: 'ok', observedAt };
      return {
        status: 'risk',
        severity: 'medium',
        variant: 'found',
        params: { types: hits.map((h) => h.type).join(', ') },
        evidence: hits.slice(0, 6).map((h) => E(h.type, h.preview)),
        observedAt,
      };
    },
  },
];
