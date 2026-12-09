// Builds the project site (GitHub Pages) into _site/:
//
//   index.html, ja/index.html    landing pages (English, Japanese)
//   demo/<template>.<lang>.html  every report template in every language, from fictional sample data
//   demo/batch.<lang>.html       the multi-site summary in every language
//   demo/checklist.<lang>.md     the checklist as Markdown (en, ja)
//   demo/result.json             the stored result the samples are rendered from
//   assets/                      style sheet, script, preview images
//
//   node tools/build-site.mjs [outDir]
//
// No network access and no dependencies. The landing pages load nothing from
// other hosts and carry a Content-Security-Policy that only allows this site.

import { copyFile, mkdir, readdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderHtml, renderBatchHtml, esc } from '../skills/web-security-audit/scripts/lib/report/html.mjs';
import { renderMarkdown } from '../skills/web-security-audit/scripts/lib/report/markdown.mjs';
import { SUPPORTED_LANGUAGES } from '../skills/web-security-audit/scripts/lib/report/i18n.mjs';
import { LANGUAGE_NAMES, PAGES, TEMPLATE_ORDER } from './site/content.mjs';
import { SAMPLE_BRAND, sampleBatch, sampleLogo, sampleSite } from './samples.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const SITE_SOURCE = path.join(ROOT, 'tools/site');
const IMAGES = path.join(ROOT, 'docs/images');

/** "owner/name" of the repository: from GitHub Actions when building there, otherwise the canonical one. */
export const REPO = /^[\w.-]+\/[\w.-]+$/.test(process.env.GITHUB_REPOSITORY ?? '') ? process.env.GITHUB_REPOSITORY : 'thanhbk55/web-security-audit';
const [OWNER, NAME] = REPO.split('/');
export const SITE_URL = `https://${OWNER.toLowerCase()}.github.io/${NAME}/`;
const REPO_URL = `https://github.com/${REPO}`;

const CSP = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'";

const withRepo = (text) => String(text).replaceAll('{repo}', REPO);
const code = (text, { copy = true, lang = '' } = {}) =>
  `<div class="code"${copy ? ' data-copy' : ''}><pre${lang ? ` data-lang="${esc(lang)}"` : ''}><code>${esc(withRepo(text))}</code></pre></div>`;

const ICON = `<svg class="logo" viewBox="0 0 32 32" aria-hidden="true" focusable="false"><path d="M16 2.5 4.5 6.8v8.4c0 7.2 4.9 12.6 11.5 14.3 6.6-1.7 11.5-7.1 11.5-14.3V6.8L16 2.5Z" fill="currentColor"/><path d="m10.6 16.2 3.7 3.7 7.3-7.6" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

function page(lang) {
  const t = PAGES[lang];
  const up = lang === 'en' ? '' : '../';
  const img = (name) => `${up}assets/img/${name}.${lang}.webp`;
  const demo = (file) => `${up}demo/${file}`;
  // English lives at the root, other languages in a folder of their own.
  const other = `${up}${t.otherLang.code === 'en' ? '' : `${t.otherLang.code}/`}` || './';

  const templateCards = TEMPLATE_ORDER.map((id) => {
    const item = t.templates.items[id];
    return `<article class="tcard" data-template="${id}">
  <a class="tcard-shot" href="${demo(`${id}.${lang}.html`)}" data-preview="${id}" aria-label="${esc(`${t.templates.preview}: ${item.name}`)}"><img src="${img(`card-${id}`)}" alt="" loading="lazy" width="1000" height="900"></a>
  <div class="tcard-body">
    <h3>${esc(item.name)}</h3>
    <p class="tcard-flag"><code>--template ${id}</code></p>
    <p class="tcard-for"><span>${esc(t.templates.forLabel)}</span>${esc(item.for)}</p>
    <p>${esc(item.contains)}</p>
    <p class="tcard-foot"><a class="btn btn-small" href="${demo(`${id}.${lang}.html`)}" data-preview="${id}">${esc(t.templates.preview)} →</a></p>
  </div>
</article>`;
  }).join('\n');

  const languageOptions = SUPPORTED_LANGUAGES.map((code) => `<option value="${code}"${code === lang ? ' selected' : ''}>${esc(LANGUAGE_NAMES[code])}</option>`).join('');
  const matrixRows = [...TEMPLATE_ORDER.map((id) => [t.templates.items[id].name, id]), [t.templates.matrix.batch, 'batch']]
    .map(([label, id]) => `<tr><th scope="row">${esc(label)}</th>${SUPPORTED_LANGUAGES.map((code) => `<td><a href="${demo(`${id}.${code}.html`)}" lang="${code}">${esc(LANGUAGE_NAMES[code])}</a></td>`).join('')}</tr>`)
    .join('');

  const steps = t.how.steps
    .map((s, i) => `<li class="step"><span class="step-n">${i + 1}</span><h3>${esc(s.title)}</h3><p>${esc(s.text)}</p>${s.code ? code(s.code) : ''}${s.quote ? `<blockquote>${esc(s.quote)}</blockquote>` : ''}</li>`)
    .join('');

  const tabs = t.install.tabs;
  const installTabs = `<div class="tabs" data-tabs>
  <div class="tablist" role="tablist">${tabs.map((tab, i) => `<button type="button" role="tab" id="tab-${tab.id}" aria-controls="panel-${tab.id}" aria-selected="${i === 0}"${i === 0 ? '' : ' tabindex="-1"'}>${esc(tab.label)}</button>`).join('')}</div>
  ${tabs.map((tab, i) => `<div class="tabpanel" role="tabpanel" id="panel-${tab.id}" aria-labelledby="tab-${tab.id}"${i === 0 ? '' : ' data-inactive'}>
    <h3 class="tabpanel-title">${esc(tab.label)}</h3>
    <p>${esc(tab.text)}</p>${code(tab.code)}${tab.extra ? `<p>${esc(tab.extra)}</p>${code(tab.extraCode)}` : ''}
  </div>`).join('\n  ')}
</div>`;

  return `<!doctype html>
<html lang="${t.htmlLang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<meta name="referrer" content="strict-origin-when-cross-origin">
<title>${esc(t.title)}</title>
<meta name="description" content="${esc(t.description)}">
<link rel="canonical" href="${SITE_URL}${lang === 'en' ? '' : `${lang}/`}">
<link rel="alternate" hreflang="en" href="${SITE_URL}">
<link rel="alternate" hreflang="ja" href="${SITE_URL}ja/">
<meta property="og:type" content="website">
<meta property="og:title" content="${esc(t.title)}">
<meta property="og:description" content="${esc(t.description)}">
<meta property="og:url" content="${SITE_URL}${lang === 'en' ? '' : `${lang}/`}">
<meta property="og:image" content="${SITE_URL}assets/img/template-full.${lang}.webp">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${up}assets/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="${up}assets/site.css">
<script src="${up}assets/site.js" defer></script>
</head>
<body data-lang="${lang}" data-copy-label="${esc(t.install.copy)}" data-copied-label="${esc(t.install.copied)}">
<a class="skip" href="#main">${lang === 'ja' ? '本文へ移動' : 'Skip to content'}</a>
<header class="topbar">
  <div class="wrap topbar-inner">
    <a class="brand" href="${up || './'}">${ICON}<span>web-security-audit</span></a>
    <nav class="nav" aria-label="${lang === 'ja' ? 'ページ内' : 'On this page'}">
      <a href="#how">${esc(t.nav.how)}</a><a href="#templates">${esc(t.nav.templates)}</a><a href="#checks">${esc(t.nav.checks)}</a><a href="#install">${esc(t.nav.install)}</a>
    </nav>
    <div class="topbar-end"><a class="lang" href="${other}" hreflang="${t.otherLang.code}" lang="${t.otherLang.code}">${esc(t.otherLang.label)}</a><a class="btn btn-ghost" href="${REPO_URL}">${esc(t.nav.github)}</a></div>
  </div>
</header>

<main id="main">
<section class="hero">
  <div class="wrap hero-inner">
    <div class="hero-text">
      <p class="eyebrow">${esc(t.hero.eyebrow)}</p>
      <h1>${esc(t.hero.title)}</h1>
      <p class="lead">${esc(t.hero.lead)}</p>
      <p class="actions"><a class="btn" href="#templates">${esc(t.hero.primary)}</a><a class="btn btn-ghost" href="#install">${esc(t.hero.secondary)}</a></p>
      <ul class="facts">${t.hero.facts.map((f) => `<li>${esc(f)}</li>`).join('')}</ul>
    </div>
    <figure class="frame hero-shot">
      <div class="frame-bar" aria-hidden="true"><i></i><i></i><i></i><span>report.${lang}.html</span></div>
      <img src="${img('template-full')}" alt="${esc(t.hero.imageAlt)}" width="1000" height="1300">
    </figure>
  </div>
</section>

<section id="how" class="band">
  <div class="wrap">
    <h2>${esc(t.how.title)}</h2>
    <ol class="steps">${steps}</ol>
    <p class="cli-note">${esc(t.how.cli)}</p>
    ${code(t.how.cliCode)}
  </div>
</section>

<section id="templates" class="band band-soft">
  <div class="wrap">
    <h2>${esc(t.templates.title)}</h2>
    <p class="section-lead">${esc(t.templates.lead)}</p>
    <div class="tgrid">${templateCards}</div>

    <div class="viewer" id="viewer">
      <div class="viewer-bar">
        <h3 class="viewer-title"><span>${esc(t.templates.viewer.title)}</span> <strong data-viewer-name>${esc(t.templates.items.full.name)}</strong></h3>
        <label class="viewer-lang">${esc(t.templates.viewer.language)}
          <select data-viewer-lang>${languageOptions}</select>
        </label>
        <a class="btn btn-small btn-ghost" data-viewer-open href="${demo(`full.${lang}.html`)}" target="_blank" rel="noopener">${esc(t.templates.viewer.open)} ↗</a>
      </div>
      <div class="viewer-tabs" role="group">${TEMPLATE_ORDER.map((id) => `<button type="button" data-viewer-template="${id}" aria-pressed="${id === 'full'}">${esc(t.templates.items[id].name)}</button>`).join('')}</div>
      <iframe data-viewer-frame src="${demo(`full.${lang}.html`)}" title="${esc(t.templates.viewer.title)}" loading="lazy" data-names="${esc(JSON.stringify(Object.fromEntries(TEMPLATE_ORDER.map((id) => [id, t.templates.items[id].name]))))}" data-base="${up}demo/"></iframe>
      <p class="viewer-note">${esc(t.templates.viewer.note)}</p>
    </div>

    <div class="choose">
      <div>
        <h3>${esc(t.templates.choose.title)}</h3>
        <dl class="choose-list">${t.templates.choose.rows.map(([when, what]) => `<div><dt>${esc(when)}</dt><dd>${esc(what)}</dd></div>`).join('')}</dl>
      </div>
      <div>${code(t.templates.command, { lang: 'bash' })}</div>
    </div>

    <details class="matrix">
      <summary>${esc(t.templates.matrix.title)}</summary>
      <div class="table-scroll"><table><thead><tr><th scope="col">${esc(t.templates.matrix.template)}</th>${SUPPORTED_LANGUAGES.map((c) => `<th scope="col">${c}</th>`).join('')}</tr></thead><tbody>${matrixRows}</tbody></table></div>
      <p class="matrix-more"><a href="${demo(`checklist.${lang}.md`)}">checklist.${lang}.md</a> · <a href="${demo('result.json')}">result.json</a></p>
    </details>
  </div>
</section>

<section class="band">
  <div class="wrap split">
    <div>
      <h2>${esc(t.batch.title)}</h2>
      <p>${esc(t.batch.text)}</p>
      <p><a class="btn btn-ghost" href="${demo(`batch.${lang}.html`)}">${esc(t.batch.link)}</a></p>
    </div>
    <figure class="frame"><div class="frame-bar" aria-hidden="true"><i></i><i></i><i></i><span>summary.${lang}.html</span></div><img src="${img('batch')}" alt="${esc(t.batch.imageAlt)}" loading="lazy" width="1000" height="1100"></figure>
  </div>
</section>

<section id="checks" class="band band-soft">
  <div class="wrap">
    <h2>${esc(t.checks.title)}</h2>
    <p class="section-lead">${esc(t.checks.lead)}</p>
    <div class="areas">${t.checks.areas.map((a) => `<article class="area"><h3>${esc(a.title)}</h3><p>${esc(a.items)}</p></article>`).join('')}</div>
  </div>
</section>

<section class="band">
  <div class="wrap split split-top">
    <div>
      <h2>${esc(t.trust.title)}</h2>
      <p>${esc(t.trust.lead)}</p>
      <ul class="classes">${t.trust.classes.map(([key, name, text]) => `<li><span class="pill pill-${key}">${esc(name)}</span><span>${esc(text)}</span></li>`).join('')}</ul>
      <p class="never">${esc(t.trust.never)}</p>
    </div>
    <div>
      <h2>${esc(t.trust.languagesTitle)}</h2>
      <p>${esc(t.trust.languagesText)}</p>
      <ul class="langs">${SUPPORTED_LANGUAGES.map((c) => `<li><a href="${demo(`full.${c}.html`)}" lang="${c}">${esc(LANGUAGE_NAMES[c])}</a><code>--lang ${c}</code></li>`).join('')}</ul>
    </div>
  </div>
</section>

<section class="band band-soft">
  <div class="wrap">
    <h2>${esc(t.safety.title)}</h2>
    <div class="safety">${t.safety.items.map(([title, text]) => `<article><h3>${esc(title)}</h3><p>${esc(text)}</p></article>`).join('')}</div>
    <p class="warning">${esc(t.safety.warning)}</p>
  </div>
</section>

<section id="install" class="band">
  <div class="wrap">
    <h2>${esc(t.install.title)}</h2>
    <p class="section-lead">${esc(t.install.lead)}</p>
    ${installTabs}
  </div>
</section>
</main>

<footer class="footer">
  <div class="wrap footer-inner">
    <p class="brand">${ICON}<span>web-security-audit</span></p>
    <nav aria-label="${lang === 'ja' ? 'リンク' : 'Links'}">${t.footer.links.map(([label, href]) => `<a href="${REPO_URL}${href}">${esc(label)}</a>`).join('')}<span>${esc(t.footer.licence)}</span></nav>
    <p class="footer-note">${esc(t.footer.note)}</p>
  </div>
</footer>
</body>
</html>
`;
}

/** Build the whole site into outDir (removed first). Returns the list of files written, relative to outDir. */
export async function buildSite(outDir) {
  await rm(outDir, { recursive: true, force: true });
  for (const dir of ['assets/img', 'demo', 'ja']) await mkdir(path.join(outDir, dir), { recursive: true });
  const written = [];
  const write = async (rel, content) => {
    await writeFile(path.join(outDir, rel), content);
    written.push(rel);
  };

  // Sample reports, from the real renderers.
  const logoDataUri = await sampleLogo();
  for (const lang of SUPPORTED_LANGUAGES) {
    const { result, comparison, options } = sampleSite(lang, logoDataUri);
    for (const template of TEMPLATE_ORDER) await write(`demo/${template}.${lang}.html`, renderHtml(result, { ...options, template }));
    if (lang === 'en' || lang === 'ja') await write(`demo/checklist.${lang}.md`, renderMarkdown(result, { ...options, template: 'checklist' }));
    if (lang === 'en') await write('demo/result.json', `${JSON.stringify({ ...result, comparison }, null, 2)}\n`);
    const { batch } = sampleBatch(lang);
    await write(`demo/batch.${lang}.html`, renderBatchHtml(batch, { lang, brand: { ...(SAMPLE_BRAND[lang] ?? SAMPLE_BRAND.en), logoDataUri } }));
  }

  // Assets.
  for (const file of ['site.css', 'site.js', 'icon.svg']) {
    await copyFile(path.join(SITE_SOURCE, file), path.join(outDir, 'assets', file));
    written.push(`assets/${file}`);
  }
  for (const file of (await readdir(IMAGES)).filter((f) => f.endsWith('.webp'))) {
    await copyFile(path.join(IMAGES, file), path.join(outDir, 'assets/img', file));
    written.push(`assets/img/${file}`);
  }

  // Landing pages.
  await write('index.html', page('en'));
  await write('ja/index.html', page('ja'));
  return written;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = path.resolve(process.argv[2] ?? path.join(ROOT, '_site'));
  const files = await buildSite(out);
  console.log(`Site written to ${path.relative(process.cwd(), out) || '.'} (${files.length} files) for ${SITE_URL}`);
}
