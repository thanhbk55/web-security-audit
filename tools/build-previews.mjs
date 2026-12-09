// Regenerates the preview images in docs/images/ from the sample reports in
// examples/. Used by the README and the project site.
//
//   node tools/build-examples.mjs     first, so the samples are current
//   node tools/build-previews.mjs
//
// Maintainer tool only: it needs Google Chrome or Chromium (headless) and
// ImageMagick 7 (`magick`). Set CHROME=/path/to/chrome if Chrome is not found.
// Nothing in the skill, the CLI or the tests depends on it.

import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const run = promisify(execFile);
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'docs/images');

// First page as a reader opens it: [sample file in examples/, image name, height in CSS pixels]
const SHOTS = [
  ['single/report.{lang}.html', 'template-full.{lang}', 1300],
  ['batch/summary.{lang}.html', 'batch.{lang}', 1100],
];
// Close-ups of the part that makes each template different, for cards and the README grid:
// [sample file, image name, section ids to keep (by id in the report), height].
const CLOSE_UPS = [
  ['single/report.{lang}.html', 'card-full.{lang}', ['summary', 'actions'], 900],
  ['single/executive.{lang}.html', 'card-executive.{lang}', ['key-actions'], 900],
  ['single/checklist.{lang}.html', 'card-checklist.{lang}', ['overview', 'p1', 'p2', 'p3'], 900],
  ['single/periodic.{lang}.html', 'card-periodic.{lang}', ['changes', 'dates'], 900],
];
const LANGS = ['en', 'ja'];
const WIDTH = 1000;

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

async function main() {
  const chrome = await findChrome();
  await run('magick', ['-version']).catch(() => {
    throw new Error('ImageMagick 7 ("magick") is required to convert the screenshots.');
  });
  await mkdir(OUT, { recursive: true });
  const work = await mkdtemp(path.join(tmpdir(), 'wsa-previews-'));
  try {
    for (const lang of LANGS) {
      for (const [source, name, height] of SHOTS) {
        const file = path.join(ROOT, 'examples', source.replace('{lang}', lang));
        const png = path.join(work, `${name.replace('{lang}', lang)}.png`);
        const webp = path.join(OUT, `${name.replace('{lang}', lang)}.webp`);
        // Captured at twice the size and scaled down, so text stays sharp.
        await run(chrome, [
          '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', '--force-device-scale-factor=2',
          `--window-size=${WIDTH},${height}`, `--screenshot=${png}`, pathToFileURL(file).href,
        ]);
        await run('magick', [png, '-resize', `${WIDTH}x`, '-strip', '-quality', '82', webp]);
        console.log(`wrote ${path.relative(ROOT, webp)}`);
      }
      for (const [source, name, keep, height] of CLOSE_UPS) {
        // A copy of the report that shows only the chosen sections. Reports allow inline styles, nothing else.
        const html = await readFile(path.join(ROOT, 'examples', source.replace('{lang}', lang)), 'utf8');
        const only = keep.map((id) => `.page>#${id}`).join(',');
        const style = `<style>.page>*{display:none!important}${only}{display:block!important}.page{padding-top:8px!important}</style>`;
        const copy = path.join(work, `${name.replace('{lang}', lang)}.html`);
        await writeFile(copy, html.replace('</head>', `${style}</head>`));
        const png = copy.replace(/\.html$/, '.png');
        const webp = path.join(OUT, `${name.replace('{lang}', lang)}.webp`);
        await run(chrome, [
          '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run', '--force-device-scale-factor=2',
          `--window-size=${WIDTH},${height}`, `--screenshot=${png}`, pathToFileURL(copy).href,
        ]);
        await run('magick', [png, '-resize', `${WIDTH}x`, '-strip', '-quality', '82', webp]);
        console.log(`wrote ${path.relative(ROOT, webp)}`);
      }
    }
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

await main();
