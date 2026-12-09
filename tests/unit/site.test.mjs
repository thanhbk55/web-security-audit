// The project site: every link resolves, nothing loads from other hosts, and
// every template is available in every language.

import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { buildSite } from '../../tools/build-site.mjs';
import { SUPPORTED_LANGUAGES } from '../../skills/web-security-audit/scripts/lib/report/i18n.mjs';
import { TEMPLATE_NAMES } from '../../skills/web-security-audit/scripts/lib/report/templates.mjs';

const exists = (file) => stat(file).then(() => true, () => false);

test('the project site builds, links resolve and nothing loads from other hosts', async (t) => {
  const out = await mkdtemp(path.join(tmpdir(), 'wsa-site-'));
  t.after(() => rm(out, { recursive: true, force: true }));
  const files = await buildSite(out);

  for (const lang of SUPPORTED_LANGUAGES) {
    for (const template of TEMPLATE_NAMES) assert.ok(files.includes(`demo/${template}.${lang}.html`), `${template}.${lang}`);
    assert.ok(files.includes(`demo/batch.${lang}.html`), `batch.${lang}`);
  }

  for (const [page, lang] of [['index.html', 'en'], ['ja/index.html', 'ja']]) {
    const html = await readFile(path.join(out, page), 'utf8');
    assert.match(html, new RegExp(`<html lang="${lang}">`));
    assert.match(html, /<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'">/);
    assert.equal(/\sstyle="/.test(html), false, `${page}: no inline styles (the CSP would block them)`);
    assert.equal(/<script>(?!<\/script>)/.test(html), false, `${page}: no inline scripts`);
    assert.equal(html.includes('{repo}'), false, `${page}: every {repo} placeholder is filled`);

    // Resources are local; only ordinary links may point elsewhere.
    for (const m of html.matchAll(/\s(src|href)="([^"]+)"/g)) {
      const [, attr, url] = m;
      if (/^https?:/.test(url)) {
        assert.equal(attr, 'href', `${page}: ${url} must not be loaded as a resource`);
        assert.match(url, /^https:\/\/(github\.com|[a-z0-9-]+\.github\.io)\//, `${page}: unexpected external link ${url}`);
        continue;
      }
      if (url.startsWith('#')) {
        assert.ok(html.includes(`id="${url.slice(1)}"`), `${page}: anchor ${url} exists`);
        continue;
      }
      const target = path.join(out, path.dirname(page), url.split('#')[0]);
      assert.ok(await exists(url.endsWith('/') || url === './' ? path.join(target, 'index.html') : target), `${page}: ${url} resolves`);
    }
  }

  // The script only builds URLs from the template ids and languages it was given.
  const script = await readFile(path.join(out, 'assets/site.js'), 'utf8');
  assert.equal(/innerHTML|eval\(|new Function/.test(script), false, 'site.js builds no markup from strings');
});
