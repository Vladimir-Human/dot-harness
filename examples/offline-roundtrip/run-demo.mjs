#!/usr/bin/env node
// Runnable zero-network offline roundtrip demo for dot-harness:
//   1. dot-stage -> stages src/a.js + src/b.js with SHA-256 anchors
//   2. dot-watch --once -> inspects local-disk arrival without sidecars (exit 0)
//   3. dot-triage --strict -> verifies clean canned report (exit 0)
//   4. Edit copied src/a.js + dot-triage --strict --separate-drift -> detects pure workspace drift (exit 3)
//   5. dot-triage --strict on canned-tampered.md -> rejects fabricated line/SHA (exit 2)

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkNodeVersion } from '../../lib/node-version.mjs';

checkNodeVersion();

const DEMO_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(DEMO_DIR, '..', '..');
const BIN = path.join(REPO_ROOT, 'bin', 'dot-harness.mjs');

function runCli(args, cwd) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

const tmp = (realpathSync.native || realpathSync)(mkdtempSync(path.join(os.tmpdir(), 'dot-harness-demo-')));
try {
  const workRepo = path.join(tmp, 'sample-repo');
  const stageDir = path.join(tmp, 'staged-pack');
  const sinkDir = path.join(tmp, 'report-sink');
  cpSync(path.join(DEMO_DIR, 'src'), path.join(workRepo, 'src'), { recursive: true });
  mkdirSync(sinkDir, { recursive: true });

  // Step 1: Stage code pack with local-disk delivery contract.
  const stageRes = runCli([
    'stage',
    '--files', path.join(workRepo, 'src', 'a.js'), path.join(workRepo, 'src', 'b.js'),
    '--root', workRepo,
    '--delivery', 'local-disk',
    '--local-out', sinkDir,
    '--out', stageDir,
    '--task', 'Audit amount parsing and summation error handling',
  ], tmp);
  assert.equal(stageRes.status, 0, `stage failed: ${stageRes.stderr}`);
  const staged = JSON.parse(stageRes.stdout);

  // Step 2: Copy valid canned report (LF-normalized for cross-OS git checkouts) into sink dir and inspect with dot-watch --once.
  const cannedReportLf = readFileSync(path.join(DEMO_DIR, 'canned-report.md'), 'utf8').replace(/\r\n/g, '\n');
  const sinkReportPath = path.join(sinkDir, 'slice-1.md');
  writeFileSync(sinkReportPath, cannedReportLf, 'utf8');
  const sinkInventoryBefore = readdirSync(sinkDir).sort();
  const sinkDigestBefore = createHash('sha256').update(readFileSync(sinkReportPath)).digest('hex');

  const watchRes = runCli([
    'watch',
    '--manifest', staged.manifestPath,
    '--expected-manifest-sha256', staged.manifestSha256,
    '--report-dir', sinkDir,
    '--root', workRepo,
    '--once',
    '--json',
  ], tmp);
  assert.equal(watchRes.status, 0, `watch --once failed: ${watchRes.stdout} ${watchRes.stderr}`);
  const watchJson = JSON.parse(watchRes.stdout);
  assert.equal(watchJson.reason, 'BATCH_VALID');
  assert.deepEqual(readdirSync(sinkDir).sort(), sinkInventoryBefore, 'dot-watch --once must leave zero sidecars in report sink');
  assert.equal(
    createHash('sha256').update(readFileSync(sinkReportPath)).digest('hex'),
    sinkDigestBefore,
    'dot-watch --once must never modify the incoming report file',
  );

  // Step 3: Verify the same normalized report via dot-triage --strict (exit 0).
  const triageOk = runCli([
    'triage',
    '--report', sinkReportPath,
    '--manifest', staged.manifestPath,
    '--root', workRepo,
    '--strict',
    '--json',
  ], tmp);
  assert.equal(triageOk.status, 0, `triage --strict failed: ${triageOk.stdout} ${triageOk.stderr}`);
  const okJson = JSON.parse(triageOk.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(okJson.deliveryOk, true);
  assert.equal(okJson.taskDisposition, 'RESOLVED');
  assert.equal(okJson.summary.verifiedCount, 2);

  // Step 4: Modify live src/a.js and verify --separate-drift exits 3 (DRIFT_ONLY).
  const origA = readFileSync(path.join(workRepo, 'src', 'a.js'), 'utf8');
  writeFileSync(path.join(workRepo, 'src', 'a.js'), `${origA}// edited after staging\n`, 'utf8');
  const triageDrift = runCli([
    'triage',
    '--report', sinkReportPath,
    '--manifest', staged.manifestPath,
    '--root', workRepo,
    '--strict',
    '--separate-drift',
    '--json',
  ], tmp);
  assert.equal(triageDrift.status, 3, `expected exit 3 DRIFT_ONLY, got ${triageDrift.status}: ${triageDrift.stdout}`);
  const driftJson = JSON.parse(triageDrift.stdout);
  assert.equal(driftJson.driftOnly, true);

  // Step 5: Tampered/fabricated report (LF-normalized outside watched sink) MUST exit 2 under --strict with concrete citation rejection reasons.
  const tamperedPath = path.join(tmp, 'canned-tampered.md');
  writeFileSync(tamperedPath, readFileSync(path.join(DEMO_DIR, 'canned-tampered.md'), 'utf8').replace(/\r\n/g, '\n'), 'utf8');
  const triageBad = runCli([
    'triage',
    '--report', tamperedPath,
    '--manifest', staged.manifestPath,
    '--root', workRepo,
    '--strict',
    '--json',
  ], tmp);
  assert.equal(triageBad.status, 2, `expected exit 2 for tampered report, got ${triageBad.status}`);
  const badJson = JSON.parse(triageBad.stdout);
  assert.equal(badJson.ok, false);
  const badReasons = new Set((badJson.unverifiedOrOutOfRange || []).map((u) => u.reason));
  assert.ok(
    badReasons.has('line-out-of-range') || badReasons.has('sha256-mismatch'),
    `expected fabricated line-out-of-range or sha256-mismatch rejection, got ${JSON.stringify([...badReasons])}`,
  );

  process.stdout.write(`${JSON.stringify({
    ok: true,
    manifestSha256: staged.manifestSha256,
    steps: {
      stage: 0,
      watchOnce: watchRes.status,
      triageClean: triageOk.status,
      triageDrift: triageDrift.status,
      triageTampered: triageBad.status,
    },
  }, null, 2)}\n`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
