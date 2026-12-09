// Validates the skill folder against the Agent Skills specification
// (https://agentskills.io/specification) and this repository's conventions.
// Exits with code 1 and a list of problems when something is wrong.
//
//   node tools/validate-skill.mjs

import { readFile, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const SKILL_DIR = path.join(ROOT, 'skills', 'web-security-audit');
const problems = [];
const check = (ok, message) => {
  if (!ok) problems.push(message);
};
const exists = (file) => stat(file).then(() => true, () => false);

/** Minimal parser for the flat frontmatter this skill uses (key: value, one nested map). */
function parseFrontmatter(text) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/.exec(text);
  if (!match) return null;
  const data = {};
  let parent = null;
  for (const line of match[1].split(/\r?\n/)) {
    if (!line.trim()) continue;
    const nested = /^\s{2,}([\w-]+):\s*(.*)$/.exec(line);
    const top = /^([\w-]+):\s*(.*)$/.exec(line);
    if (nested && parent) data[parent][nested[1]] = nested[2].replace(/^"(.*)"$/, '$1');
    else if (top) {
      if (top[2] === '') {
        parent = top[1];
        data[parent] = {};
      } else {
        parent = null;
        data[top[1]] = top[2].replace(/^"(.*)"$/, '$1');
      }
    } else return null;
  }
  return { data, body: match[2] };
}

const skillMd = await readFile(path.join(SKILL_DIR, 'SKILL.md'), 'utf8');
const parsed = parseFrontmatter(skillMd);
check(parsed, 'SKILL.md must start with YAML frontmatter');
if (parsed) {
  const { data, body } = parsed;
  const allowed = ['name', 'description', 'license', 'compatibility', 'metadata', 'allowed-tools'];
  for (const key of Object.keys(data)) check(allowed.includes(key), `frontmatter field "${key}" is not part of the specification`);

  check(typeof data.name === 'string' && /^[a-z0-9]+(-[a-z0-9]+)*$/.test(data.name) && data.name.length <= 64, 'name: 1-64 chars, lowercase letters, digits and single hyphens');
  check(data.name === path.basename(SKILL_DIR), `name "${data.name}" must match the directory name "${path.basename(SKILL_DIR)}"`);
  check(typeof data.description === 'string' && data.description.length >= 1 && data.description.length <= 1024, `description must be 1-1024 characters (is ${data.description?.length ?? 0})`);
  check(!/[<>]/.test(data.description ?? ''), 'description must not contain angle brackets');
  check(data.compatibility === undefined || (data.compatibility.length >= 1 && data.compatibility.length <= 500), 'compatibility must be 1-500 characters');
  check(data.metadata === undefined || Object.values(data.metadata).every((v) => typeof v === 'string'), 'metadata values must be strings');

  const lines = body.split('\n').length;
  check(lines < 500, `SKILL.md body should stay under 500 lines (is ${lines})`);
  check(body.length < 25_000, `SKILL.md body should stay under about 5000 tokens (is ${body.length} characters)`);

  // Relative links must resolve, and stay one level deep.
  for (const m of body.matchAll(/\]\(([^)#\s]+)(?:#[^)]*)?\)/g)) {
    if (/^[a-z]+:/i.test(m[1])) continue;
    check(await exists(path.join(SKILL_DIR, m[1])), `SKILL.md links to a missing file: ${m[1]}`);
    check(m[1].split('/').length <= 2, `file reference should be at most one level deep: ${m[1]}`);
  }
  for (const m of body.matchAll(/<skill-dir>\/([\w./-]+)/g)) check(await exists(path.join(SKILL_DIR, m[1])), `SKILL.md mentions a missing file: ${m[1]}`);

  const pkg = JSON.parse(await readFile(path.join(ROOT, 'package.json'), 'utf8'));
  check(data.metadata?.version === pkg.version, `metadata.version (${data.metadata?.version}) must equal package.json version (${pkg.version})`);
  check(!pkg.dependencies && !pkg.devDependencies, 'package.json must not declare dependencies');
  const util = await readFile(path.join(SKILL_DIR, 'scripts/lib/util.mjs'), 'utf8');
  check(util.includes(`VERSION = '${pkg.version}'`), 'scripts/lib/util.mjs VERSION must equal package.json version');
  for (const manifest of ['.claude-plugin/plugin.json']) {
    const json = JSON.parse(await readFile(path.join(ROOT, manifest), 'utf8'));
    check(json.version === pkg.version, `${manifest} version must equal package.json version`);
    check(json.name === data.name, `${manifest} name must equal the skill name`);
  }
}

// The skill folder must be self-contained: no imports that leave it, no dependencies.
async function* walk(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(full);
    else yield full;
  }
}
for await (const file of walk(path.join(SKILL_DIR, 'scripts'))) {
  if (!file.endsWith('.mjs')) continue;
  const source = await readFile(file, 'utf8');
  // Static imports/re-exports (possibly multi-line) and dynamic import() with a literal.
  const IMPORTS = /^\s*(?:import|export)\b[^'";]*?\bfrom\s*['"]([^'"]+)['"]|^\s*import\s*['"]([^'"]+)['"]|\bimport\(\s*['"]([^'"]+)['"]\s*\)/gm;
  for (const m of source.matchAll(IMPORTS)) {
    const spec = m[1] ?? m[2] ?? m[3];
    if (spec.startsWith('node:')) continue;
    const rel = path.relative(ROOT, file);
    check(spec.startsWith('.'), `${rel} imports a package ("${spec}"); the skill must have no dependencies`);
    if (spec.startsWith('.')) {
      const target = path.resolve(path.dirname(file), spec);
      check(target.startsWith(SKILL_DIR + path.sep), `${rel} imports a file outside the skill folder: ${spec}`);
      check(await exists(target), `${rel} imports a missing file: ${spec}`);
    }
  }
}
for (const required of ['scripts/wsa.mjs', 'references/checks.md', 'references/cli.md', 'references/interpretation.md', 'references/reporting.md', 'agents/openai.yaml']) {
  check(await exists(path.join(SKILL_DIR, required)), `missing ${required}`);
}
for (const required of ['README.md', 'README.ja.md', 'LICENSE', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', '.claude-plugin/marketplace.json', '.github/workflows/ci.yml']) {
  check(await exists(path.join(ROOT, required)), `missing ${required}`);
}

if (problems.length) {
  console.error(`Skill validation failed:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
  process.exit(1);
}
console.log('Skill is valid: frontmatter, links, versions and self-containment all check out.');
