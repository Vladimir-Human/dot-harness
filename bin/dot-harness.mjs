#!/usr/bin/env node
// START_MODULE_CONTRACT
// PURPOSE: Unified CLI entrypoint for @vladimir-human/dot-harness dispatching stage, queue, watch, triage, and install-skill subcommands.
// SCOPE: Zero-dependency Node 24 CLI router; lazy-loads subcommand modules so --help and --version never touch SQLite or mutate disk.
// DEPENDS: Node.js built-ins; ../package.json; ../scripts/{stage-dot-pack,dot-queue,dot-watch,triage-dot-output,install-skill}.mjs.
// LINKS: ../package.json; ../scripts/stage-dot-pack.mjs; ../scripts/dot-queue.mjs; ../scripts/dot-watch.mjs; ../scripts/triage-dot-output.mjs; ../scripts/install-skill.mjs.
// END_MODULE_CONTRACT

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKG_PATH = path.resolve(HERE, '..', 'package.json');

function readPackageVersion({ strict = false } = {}) {
  try {
    const pkg = JSON.parse(readFileSync(PKG_PATH, 'utf8'));
    const ver = typeof pkg?.version === 'string' ? pkg.version.trim() : '';
    if (!ver) {
      throw new Error('package.json is missing a non-empty "version" field');
    }
    return ver;
  } catch (err) {
    if (strict) {
      throw new Error(`Unable to read package version from package.json: ${err?.message || String(err)}`);
    }
    return 'unknown';
  }
}

function usageText() {
  const version = readPackageVersion({ strict: false });
  return [
    `dot-harness ${version} — zero-dependency CLI for secret-scrubbed code-pack staging, SQLite WAL queueing, local arrival watching, and citation verification`,
    '',
    'Usage: dot-harness <command> [options]',
    '',
    'Commands:',
    '  stage          Stage secret-scrubbed, SHA-256-anchored code packs and prompts (shorthand: dot-stage)',
    '  queue          Manage the local single-writer SQLite WAL job queue (shorthand: dot-queue)',
    '  watch          Watch a local output sink without sidecars and publish verified copies/receipts (shorthand: dot-watch)',
    '  triage         Verify report framing, citations, SHA-256 anchors, and workspace drift (shorthand: dot-triage)',
    '  install-skill  Copy-safe installer for the bundled dot-harness Agent Skill',
    '',
    'Global options:',
    '  -h, --help     Show this help (or command help: dot-harness <command> --help)',
    '  -V, --version  Print version',
    '',
    'Exit codes: 0=ok, 1=usage/IO, 2=hard/security/strict fail, 3=drift-only, 4=partial/timeout, 5=unknown-delivery, 6=queue-gate/no-capacity',
  ].join('\n');
}

async function main(argv) {
  const cmd = argv[0];
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    process.stdout.write(`${usageText()}\n`);
    return 0;
  }
  if (cmd === '-V' || cmd === '--version' || cmd === 'version') {
    try {
      process.stdout.write(`dot-harness ${readPackageVersion({ strict: true })}\n`);
      return 0;
    } catch (err) {
      process.stderr.write(`Error: ${err?.message || String(err)}\n`);
      return 1;
    }
  }

  const rest = argv.slice(1);
  switch (cmd) {
    case 'stage': {
      const mod = await import('../scripts/stage-dot-pack.mjs');
      return mod.runCli(rest);
    }
    case 'queue': {
      const mod = await import('../scripts/dot-queue.mjs');
      return mod.runCli(rest);
    }
    case 'watch': {
      const mod = await import('../scripts/dot-watch.mjs');
      return mod.runCli(rest);
    }
    case 'triage': {
      const mod = await import('../scripts/triage-dot-output.mjs');
      return mod.runCli(rest);
    }
    case 'install-skill': {
      const mod = await import('../scripts/install-skill.mjs');
      return mod.runCli(rest);
    }
    default:
      process.stderr.write(`Error: Unknown command "${cmd}". Run "dot-harness --help" for usage.\n`);
      return 1;
  }
}

process.exitCode = await main(process.argv.slice(2));
