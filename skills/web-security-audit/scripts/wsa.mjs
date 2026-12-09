#!/usr/bin/env node
// web-security-audit command-line entry point. Requires Node.js 20 or newer; no dependencies.

const [major] = process.versions.node.split('.').map(Number);
if (major < 20) {
  process.stderr.write(`web-security-audit needs Node.js 20 or newer (found ${process.versions.node}).\n`);
  process.exit(1);
}

const { main } = await import('./lib/cli.mjs');
process.exitCode = await main(process.argv.slice(2));
