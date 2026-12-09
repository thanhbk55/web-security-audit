// Result storage on the local file system. Layout:
//
//   <out>/<host>/<timestamp>/result.json        full result (evidence included)
//   <out>/<host>/<timestamp>/report.<lang>.md   reports
//   <out>/<host>/<timestamp>/report.<lang>.html
//   <out>/_batch/<timestamp>/summary.*          batch overviews
//
// Nothing is ever sent anywhere; history is just these files.

import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { stamp } from './util.mjs';

const RUN_DIR = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z(-\d+)?$/;

/** Directory-safe form of a host name (hosts are already ASCII). */
export function hostDirName(host) {
  return String(host).toLowerCase().replace(/[^a-z0-9.-]/g, '_').replace(/\.{2,}/g, '_').replace(/^\./, '_').slice(0, 200) || '_';
}

async function listRuns(hostDir) {
  try {
    return (await readdir(hostDir, { withFileTypes: true })).filter((e) => e.isDirectory() && RUN_DIR.test(e.name)).map((e) => e.name).sort();
  } catch {
    return [];
  }
}

/** Most recent stored result for a host, optionally strictly before a given run directory name. */
export async function loadPrevious(outDir, host, { before = null } = {}) {
  const hostDir = path.join(outDir, hostDirName(host));
  const runs = (await listRuns(hostDir)).filter((name) => !before || name < before);
  for (const name of runs.reverse()) {
    try {
      const result = JSON.parse(await readFile(path.join(hostDir, name, 'result.json'), 'utf8'));
      if (result?.findings && result?.target) return { result, dir: path.join(hostDir, name) };
    } catch {
      /* skip unreadable runs */
    }
  }
  return null;
}


/**
 * Write a run. `files` maps file name → string content.
 * @returns {Promise<{dir: string, runName: string, paths: Record<string, string>}>}
 */
export async function saveRun(outDir, host, files, { date = new Date() } = {}) {
  const hostDir = path.join(outDir, hostDirName(host));
  await mkdir(hostDir, { recursive: true });
  const base = stamp(date);
  let runName = base;
  let dir = path.join(hostDir, runName);
  for (let i = 2; ; i++) {
    try {
      await mkdir(dir); // not recursive: fails if another run already owns this name
      break;
    } catch (err) {
      if (err.code !== 'EEXIST' || i > 500) throw err;
      runName = `${base}-${i}`;
      dir = path.join(hostDir, runName);
    }
  }
  const paths = {};
  for (const [name, content] of Object.entries(files)) {
    const file = path.join(dir, path.basename(name));
    await writeFile(file, content, 'utf8');
    paths[name] = file;
  }
  return { dir, runName, paths };
}

export async function loadResult(file) {
  const result = JSON.parse(await readFile(file, 'utf8'));
  if (!result?.findings || !result?.target) throw new Error(`${file} is not a web-security-audit result`);
  return result;
}
