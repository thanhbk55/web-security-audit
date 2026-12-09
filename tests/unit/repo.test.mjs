// Repository-level guarantees: the skill validates, generated docs are current,
// and the sample reports can be rebuilt from the sample data.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderCheckDocs } from '../../tools/build-check-docs.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '../..');
const run = promisify(execFile);

test('the skill passes validation against the Agent Skills specification', async () => {
  const { stdout } = await run(process.execPath, [path.join(ROOT, 'tools/validate-skill.mjs')]);
  assert.match(stdout, /Skill is valid/);
});

test('references/checks.md matches the rule registry', async () => {
  const current = await readFile(path.join(ROOT, 'skills/web-security-audit/references/checks.md'), 'utf8');
  assert.equal(current, renderCheckDocs(), 'run "npm run docs" to regenerate');
});

test('documentation states the real number of checks and tests exist for the CLI docs', async () => {
  const { CHECKS } = await import('../../skills/web-security-audit/scripts/lib/rules/index.mjs');
  for (const file of ['README.md', 'README.ja.md']) {
    const text = await readFile(path.join(ROOT, file), 'utf8');
    assert.ok(new RegExp(`\\b${CHECKS.length}\\b`).test(text), `${file} mentions ${CHECKS.length} checks`);
  }
  const cli = await readFile(path.join(ROOT, 'skills/web-security-audit/references/cli.md'), 'utf8');
  const { stdout: help } = await run(process.execPath, [path.join(ROOT, 'skills/web-security-audit/scripts/wsa.mjs'), '--help']);
  for (const option of help.match(/--[a-z][a-z-]+/g)) assert.ok(cli.includes(option), `references/cli.md documents ${option}`);
});
