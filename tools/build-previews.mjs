// Regenerates the images in docs/images/ used by the README and the project site:
//
//   template-full.<ui>.webp     first page of a full report (hero image)
//   card-<template>.<ui>.webp   close-up of the part that makes each template different
//   batch.<ui>.webp             multi-site summary
//   demo.<ui>.webp              animation: the preview switching templates and languages
//   languages.webp              the same report in all eight languages
//   how-it-works.<ui>.svg       diagram: agent → CLI → result → reports
//
// <ui> is en or ja (the README languages). Reports are rendered from the
// fictional sample data in tools/samples.mjs, so the images always match the
// current renderers.
//
//   node tools/build-previews.mjs
//
// Maintainer tool only: it needs Google Chrome or Chromium (headless) and
// ImageMagick 7 (`magick`). Set CHROME=/path/to/chrome if Chrome is not found.
// Nothing in the skill, the CLI or the tests depends on it.

import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { renderBatchHtml, renderHtml, esc } from '../skills/web-security-audit/scripts/lib/report/html.mjs';
import { SUPPORTED_LANGUAGES } from '../skills/web-security-audit/scripts/lib/report/i18n.mjs';
import { LANGUAGE_NAMES, PAGES, TEMPLATE_ORDER } from './site/content.mjs';
import { SAMPLE_BRAND, sampleBatch, sampleLogo, sampleSite } from './samples.mjs';

const run = promisify(execFile);
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'docs/images');
const UI_LANGS = ['en', 'ja'];
const WIDTH = 1000;

// Sections that show what is particular to each template (by section id in the report).
const CLOSE_UP = {
  full: ['summary', 'actions'],
  executive: ['key-actions'],
  checklist: ['overview', 'p1', 'p2', 'p3'],
  periodic: ['changes', 'dates'],
};

// Animation frames: [template, report language]. Templates first, then languages.
const FRAMES = {
  en: [['full', 'en'], ['executive', 'en'], ['checklist', 'en'], ['periodic', 'en'], ['executive', 'ja'], ['checklist', 'de'], ['full', 'zh'], ['periodic', 'fr']],
  ja: [['full', 'ja'], ['executive', 'ja'], ['checklist', 'ja'], ['periodic', 'ja'], ['executive', 'en'], ['checklist', 'vi'], ['full', 'ko'], ['periodic', 'es']],
};

const SANS = 'system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif';
const SANS_JA = '"Hiragino Sans","Hiragino Kaku Gothic ProN","Yu Gothic UI","Yu Gothic","Noto Sans JP",Meiryo,system-ui,sans-serif';

async function findChrome() {
  const candidates = [
    process.env.CHROME,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  ].filter(Boolean);
  for (const file of candidates) {
    try {
      await access(file);
      return file;
    } catch {}
  }
  for (const name of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    try {
      await run(name, ['--version']);
      return name;
    } catch {}
  }
  throw new Error('Chrome or Chromium not found. Set CHROME=/path/to/chrome.');
}

/** A copy of a report that shows only the given sections. Reports allow inline styles, nothing else. */
function closeUp(html, ids) {
  const only = ids.map((id) => `.page>#${id}`).join(',');
  return html.replace('</head>', `<style>.page>*{display:none!important}${only}{display:block!important}.page{padding-top:8px!important}</style></head>`);
}

async function main() {
  const chrome = await findChrome();
  await run('magick', ['-version']).catch(() => {
    throw new Error('ImageMagick 7 ("magick") is required to convert the screenshots.');
  });
  await mkdir(OUT, { recursive: true });
  const work = await mkdtemp(path.join(tmpdir(), 'wsa-previews-'));
  let counter = 0;

  /** Render an HTML string in headless Chrome at twice the size; returns the PNG path. */
  const shoot = async (html, { width = WIDTH, height }) => {
    const base = path.join(work, `shot-${++counter}`);
    await writeFile(`${base}.html`, html);
    await run(chrome, [
      '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', '--force-device-scale-factor=2', '--allow-file-access-from-files',
      `--window-size=${width},${height}`, `--screenshot=${base}.png`, pathToFileURL(`${base}.html`).href,
    ]);
    return `${base}.png`;
  };
  const toWebp = async (png, name, width = WIDTH) => {
    await run('magick', [png, '-resize', `${width}x`, '-strip', '-quality', '82', path.join(OUT, name)]);
    console.log(`wrote docs/images/${name}`);
  };

  try {
    const logo = await sampleLogo();
    const reports = new Map();
    const report = (template, lang) => {
      const key = `${template}.${lang}`;
      if (!reports.has(key)) {
        const { result, options } = sampleSite(lang, logo);
        reports.set(key, renderHtml(result, { ...options, template }));
      }
      return reports.get(key);
    };

    for (const ui of UI_LANGS) {
      // Hero, cards and batch overview.
      await toWebp(await shoot(report('full', ui), { height: 1300 }), `template-full.${ui}.webp`);
      for (const template of TEMPLATE_ORDER) await toWebp(await shoot(closeUp(report(template, ui), CLOSE_UP[template]), { height: 900 }), `card-${template}.${ui}.webp`);
      const { batch } = sampleBatch(ui);
      await toWebp(await shoot(renderBatchHtml(batch, { lang: ui, brand: { ...SAMPLE_BRAND[ui], logoDataUri: logo } }), { height: 1100 }), `batch.${ui}.webp`);

      // Animation: the same frame as the site's live preview, with the template tab and language changing.
      const t = PAGES[ui];
      const frames = [];
      for (const [template, lang] of FRAMES[ui]) {
        const shot = await shoot(closeUp(report(template, lang), CLOSE_UP[template]), { height: 900 });
        const tabs = TEMPLATE_ORDER.map((id) => `<span class="tab${id === template ? ' on' : ''}">${esc(t.templates.items[id].name)}</span>`).join('');
        const frame = `<!doctype html><html lang="${ui}"><head><meta charset="utf-8"><style>
body{margin:0;background:linear-gradient(160deg,#eef3f9,#e2eaf3);font-family:${ui === 'ja' ? SANS_JA : SANS};color:#17212f}
.win{margin:22px;background:#fff;border:1px solid #d5dde7;border-radius:14px;box-shadow:0 10px 30px rgba(16,24,40,.12);overflow:hidden}
.bar{display:flex;align-items:center;gap:7px;padding:10px 14px;background:#f1f4f8;border-bottom:1px solid #dde3ea;font:12px ui-monospace,Menlo,monospace;color:#5a6575}
.bar i{width:11px;height:11px;border-radius:50%;background:#d4dae2}.bar span{margin-left:10px}
.tools{display:flex;align-items:flex-end;gap:6px;padding:12px 16px 0;border-bottom:1px solid #dde3ea;background:#fbfcfd}
.tab{font-weight:650;font-size:14px;padding:9px 14px;border:1px solid #dde3ea;border-bottom:0;border-radius:8px 8px 0 0;background:#f4f6f9;color:#5a6575}
.tab.on{background:#fff;color:#1d4f7c;border-color:#1d4f7c;box-shadow:0 2px 0 #fff;position:relative;top:1px}
.lang{margin:0 0 8px auto;font-size:14px;font-weight:650;color:#143a5c;background:#e8f0f8;border:1px solid #cfe0f1;padding:5px 12px;border-radius:999px}
.lang b{font-weight:500;color:#5a6575;margin-right:6px}
.view{height:470px;overflow:hidden;position:relative}.view img{width:100%;display:block}
.view:after{content:"";position:absolute;left:0;right:0;bottom:0;height:70px;background:linear-gradient(rgba(255,255,255,0),#fff)}
</style></head><body><div class="win">
<div class="bar"><i></i><i></i><i></i><span>${template}.${lang}.html</span></div>
<div class="tools">${tabs}<span class="lang"><b>${esc(t.templates.viewer.language)}</b>${esc(LANGUAGE_NAMES[lang])}</span></div>
<div class="view"><img src="${pathToFileURL(shot).href}" alt=""></div>
</div></body></html>`;
        frames.push(await shoot(frame, { height: 618 }));
      }
      const resized = [];
      for (const [i, png] of frames.entries()) {
        const small = path.join(work, `frame-${ui}-${i}.png`);
        await run('magick', [png, '-resize', `${WIDTH}x`, small]);
        resized.push(small);
      }
      await run('magick', ['-delay', '220', '-loop', '0', ...resized, '-strip', '-quality', '78', path.join(OUT, `demo.${ui}.webp`)]);
      console.log(`wrote docs/images/demo.${ui}.webp`);

      await writeFile(path.join(OUT, `how-it-works.${ui}.svg`), diagram(ui));
      console.log(`wrote docs/images/how-it-works.${ui}.svg`);
    }

    // The same report in every language: the first screen of each, in a grid.
    const tiles = [];
    for (const lang of SUPPORTED_LANGUAGES) tiles.push([lang, await shoot(report('full', lang), { height: 760 })]);
    const grid = `<!doctype html><html><head><meta charset="utf-8"><style>
body{margin:0;padding:26px;background:#f4f6f9;font-family:${SANS}}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:20px}
figure{margin:0;background:#fff;border:1px solid #dde3ea;border-radius:12px;overflow:hidden;box-shadow:0 2px 8px rgba(16,24,40,.06)}
img{width:100%;display:block;border-bottom:1px solid #dde3ea}
figcaption{display:flex;justify-content:space-between;align-items:center;padding:10px 14px;font-size:17px;font-weight:700;color:#17212f}
figcaption code{font:600 13px ui-monospace,Menlo,monospace;color:#1d4f7c;background:#e8f0f8;padding:2px 8px;border-radius:5px}
</style></head><body><div class="grid">${tiles
      .map(([lang, png]) => `<figure><img src="${pathToFileURL(png).href}" alt=""><figcaption><span lang="${lang}">${esc(LANGUAGE_NAMES[lang])}</span><code>--lang ${lang}</code></figcaption></figure>`)
      .join('')}</div></body></html>`;
    await toWebp(await shoot(grid, { width: 1600, height: 730 }), 'languages.webp', 1600);
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

/** "How it works" diagram. Plain SVG with its own white background, so it also reads in dark mode. */
function diagram(ui) {
  const L = {
    en: {
      ask: 'Ask your agent', askSub: ['Claude Code, Codex and other', 'Agent Skills agents'], orCli: 'or run it yourself, or in CI',
      cli: 'wsa CLI', cliSub: ['DNS records, one TLS handshake,', 'a few ordinary web requests'], cliNote: 'Public information only · no AI in the checks',
      result: 'result.json', resultSub: ['41 checks, each with evidence,', 'classification and references'], history: 'Kept for the next comparison',
      reports: 'Reports', langs: '8 languages · HTML, Markdown, CSV',
      t: ['full', 'executive', 'checklist', 'periodic'], tSub: ['complete record', 'for the client', 'for the developer', 'monthly report'],
    },
    ja: {
      ask: 'エージェントに依頼', askSub: ['Claude Code、Codex など', 'Agent Skills 対応エージェント'], orCli: 'CLI の直接実行や CI でも利用可能',
      cli: 'wsa CLI', cliSub: ['DNS の参照、TLS 接続 1 回、', '通常の Web リクエスト数回'], cliNote: '公開情報のみ · 判定に AI は不使用',
      result: 'result.json', resultSub: ['41 項目それぞれの根拠、', '分類、参考資料'], history: '次回の比較のために保存',
      reports: 'レポート', langs: '8 言語 · HTML、Markdown、CSV',
      t: ['full', 'executive', 'checklist', 'periodic'], tSub: ['詳細な記録', 'お客様向け', '開発者向け', '月次報告'],
    },
  }[ui];
  const font = ui === 'ja' ? "'Hiragino Sans','Yu Gothic','Noto Sans JP',Meiryo,sans-serif" : "-apple-system,'Segoe UI',Helvetica,Arial,sans-serif";
  const box = (x, y, w, h, title, lines, { fill = '#fff', stroke = '#c9d6e3', titleFill = '#17212f' } = {}) => `
  <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="12" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>
  <text x="${x + w / 2}" y="${y + 34}" text-anchor="middle" font-size="19" font-weight="700" fill="${titleFill}">${esc(title)}</text>
  ${lines.map((line, i) => `<text x="${x + w / 2}" y="${y + 60 + i * 20}" text-anchor="middle" font-size="13.5" fill="#4a5868">${esc(line)}</text>`).join('')}`;
  const arrow = (x1, x2, y) => `<path d="M${x1} ${y}H${x2 - 8}" stroke="#1d4f7c" stroke-width="2.5"/><path d="M${x2 - 10} ${y - 6}L${x2} ${y}L${x2 - 10} ${y + 6}Z" fill="#1d4f7c"/>`;
  const docs = L.t.map((name, i) => {
    const y = 34 + i * 47;
    return `<rect x="790" y="${y}" width="254" height="39" rx="8" fill="#fff" stroke="#c9d6e3" stroke-width="1.5"/>
  <rect x="790" y="${y}" width="6" height="39" rx="3" fill="${['#1d4f7c', '#1a5fb4', '#0b6b43', '#b54708'][i]}"/>
  <text x="808" y="${y + 25}" font-size="14.5" font-weight="700" fill="#17212f" font-family="ui-monospace,Menlo,Consolas,monospace">${name}</text>
  <text x="1032" y="${y + 25}" text-anchor="end" font-size="12.5" fill="#5a6575">${esc(L.tSub[i])}</text>`;
  }).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1060 300" width="1060" height="300" font-family="${font}" role="img" aria-label="${esc(`${L.ask} → ${L.cli} → ${L.result} → ${L.reports}`)}">
  <rect width="1060" height="300" rx="16" fill="#f7f9fc"/>
  ${box(16, 60, 214, 120, L.ask, L.askSub)}
  <text x="123" y="208" text-anchor="middle" font-size="12.5" fill="#5a6575">${esc(L.orCli)}</text>
  ${arrow(230, 276, 120)}
  ${box(276, 60, 230, 120, L.cli, L.cliSub, { fill: '#1d4f7c', stroke: '#1d4f7c', titleFill: '#fff' }).replaceAll('fill="#4a5868"', 'fill="#d6e4f2"')}
  <text x="391" y="208" text-anchor="middle" font-size="12.5" fill="#5a6575">${esc(L.cliNote)}</text>
  ${arrow(506, 548, 120)}
  ${box(548, 60, 200, 120, L.result, L.resultSub)}
  <text x="648" y="208" text-anchor="middle" font-size="12.5" fill="#5a6575">${esc(L.history)}</text>
  ${arrow(748, 790, 120)}
  <text x="917" y="22" text-anchor="middle" font-size="13" font-weight="700" fill="#17212f">${esc(L.reports)}</text>
  ${docs}
  <text x="917" y="244" text-anchor="middle" font-size="12.5" fill="#5a6575">${esc(L.langs)}</text>
  <text x="530" y="282" text-anchor="middle" font-size="12" fill="#8592a3">web-security-audit</text>
</svg>
`;
}

await main();
