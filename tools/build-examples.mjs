// Regenerates the sample reports in examples/ from the fictional data in
// tools/samples.mjs. No network access.
//
//   node tools/build-examples.mjs

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderHtml, renderBatchHtml } from '../skills/web-security-audit/scripts/lib/report/html.mjs';
import { renderMarkdown } from '../skills/web-security-audit/scripts/lib/report/markdown.mjs';
import { renderBatchCsv, renderFindingsCsv, renderBatchMarkdown } from '../skills/web-security-audit/scripts/lib/report/csv.mjs';
import { SUPPORTED_LANGUAGES } from '../skills/web-security-audit/scripts/lib/report/i18n.mjs';
import { TEMPLATE_NAMES, reportFileName } from '../skills/web-security-audit/scripts/lib/report/templates.mjs';
import { SAMPLE_BRAND, sampleBatch, sampleLogo, sampleSite } from './samples.mjs';

const OUT = path.join(path.dirname(fileURLToPath(import.meta.url)), '../examples');
// The full report is kept in every language; the other templates in these two.
// The project site (tools/build-site.mjs) renders every template in every language.
const TEMPLATE_SAMPLE_LANGS = ['en', 'ja'];

async function main() {
  const logoDataUri = await sampleLogo();

  const single = path.join(OUT, 'single');
  await mkdir(single, { recursive: true });
  for (const lang of SUPPORTED_LANGUAGES) {
    const { result, comparison, options } = sampleSite(lang, logoDataUri);
    for (const template of TEMPLATE_SAMPLE_LANGS.includes(lang) ? TEMPLATE_NAMES : ['full']) {
      await writeFile(path.join(single, reportFileName(template, lang, 'html')), renderHtml(result, { ...options, template }));
      if (TEMPLATE_SAMPLE_LANGS.includes(lang)) await writeFile(path.join(single, reportFileName(template, lang, 'md')), renderMarkdown(result, { ...options, template }));
    }
    if (lang === 'en') await writeFile(path.join(single, 'result.json'), `${JSON.stringify({ ...result, comparison }, null, 2)}\n`);
  }

  const batchDir = path.join(OUT, 'batch');
  await mkdir(batchDir, { recursive: true });
  for (const lang of TEMPLATE_SAMPLE_LANGS) {
    const { results, batch } = sampleBatch(lang);
    await writeFile(path.join(batchDir, `summary.${lang}.html`), renderBatchHtml(batch, { lang, brand: { ...SAMPLE_BRAND[lang], logoDataUri } }));
    await writeFile(path.join(batchDir, `summary.${lang}.md`), renderBatchMarkdown(batch, { lang }));
    await writeFile(path.join(batchDir, `summary.${lang}.csv`), renderBatchCsv(batch, { lang }));
    await writeFile(path.join(batchDir, `findings.${lang}.csv`), renderFindingsCsv(results, { lang }));
  }
  console.log(`Examples written to ${path.relative(process.cwd(), OUT)}`);
}

await main();
