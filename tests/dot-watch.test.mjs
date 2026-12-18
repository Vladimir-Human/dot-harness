// START_MODULE_CONTRACT
// PURPOSE: Automated unit, portability, and adversarial verification suite for scripts/dot-watch.mjs.
// SCOPE: Clean arrival with zero sink sidecars & exclusive verified copy, mutual disjointness of --receipt-dir and --verified-dir, --expected-manifest-sha256 pinning, publish-mode >=3000ms settle guard, non-publishing --once inspection, unified terminal exit 2 revocation on final-batch mutation (valid A -> mutated valid B), portable OS file-lock test (pwsh -> powershell.exe fallback on Win32), hard hygiene rejections (BOM/CR/CRLF/NUL/UTF-8/stray-post-sentinel/hardlink/>cap), --separate-drift (exit 3 vs exit 2), design-md & heal-v2 contracts, and structured JSON errors on all exits.
// DEPENDS: node:test, node:assert/strict, node:child_process, node:fs, node:os, node:path, ../scripts/stage-dot-pack.mjs, ../scripts/triage-dot-output.mjs, ../scripts/dot-watch.mjs.
// LINKS: ../scripts/dot-watch.mjs; ../scripts/triage-dot-output.mjs; ../scripts/stage-dot-pack.mjs.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { after } from 'node:test';
import { fileURLToPath } from 'node:url';

import { END_OF_REPORT_MARKER, stageDotPack } from '../scripts/stage-dot-pack.mjs';
import { verifySliceFileHandle } from '../scripts/triage-dot-output.mjs';
import { watchDotBurst } from '../scripts/dot-watch.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const WATCH_CLI = path.join(REPO_ROOT, 'scripts', 'dot-watch.mjs');

const scratchRoot = mkdtempSync(path.join(os.tmpdir(), 'dot-harness-watch-test-'));
after(() => rmSync(scratchRoot, { recursive: true, force: true }));

function runWatchSync(args, { env = process.env, timeout = 20_000 } = {}) {
  return spawnSync(process.execPath, [WATCH_CLI, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    timeout,
    env,
  });
}

function makeFixture(name, { contract = 'audit-findings-v2', slices = 1 } = {}) {
  const base = path.join(scratchRoot, name);
  const repo = path.join(base, 'repo');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 1;\nexport const a2 = 2;\n', 'utf8');
  if (slices >= 2) {
    writeFileSync(path.join(repo, 'src', 'b.mjs'), 'export const b = 3;\nexport const b2 = 4;\n', 'utf8');
  }
  const reportDir = path.join(base, 'repo-dot-out', 'runs', 'att-1');
  const receiptDir = path.join(base, 'control', 'receipts', 'att-1');
  const verifiedDir = path.join(base, 'control', 'verified-copies', 'att-1');
  const stageDir = path.join(base, 'stage');
  mkdirSync(reportDir, { recursive: true });

  const staged = stageDotPack({
    files: [repo],
    mode: slices > 1 ? 'sharded' : 'deep',
    slices,
    contract,
    delivery: 'local-disk',
    localOut: reportDir,
    out: stageDir,
  });
  return { base, repo, reportDir, receiptDir, verifiedDir, staged };
}

function findWindowsPowerShell() {
  for (const exe of ['pwsh', 'powershell.exe']) {
    const probe = spawnSync(exe, ['-NoProfile', '-Command', 'Write-Output ok'], { encoding: 'utf8', windowsHide: true });
    if (!probe.error && probe.status === 0) return exe;
  }
  return null;
}

test('clean arrival settles to exit 0, writes zero sidecars, pins --expected-manifest-sha256, refuses overwriting existing verified copy, and enforces disjoint control dirs', async () => {
  const fx = makeFixture('clean-arrival');
  const aMeta = fx.staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const reportContent = `checked: ${aMeta.rel}\nnot checked: none\nSee \`${aMeta.rel}:1\` (sha256=${aMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fx.reportDir, 'slice-1.md'), reportContent, 'utf8');

  // --expected-manifest-sha256 mismatch -> exit 2 immediately!
  const badPin = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    expectedManifestSha256: '0'.repeat(64),
    reportDir: fx.reportDir,
    once: true,
  });
  assert.equal(badPin.exitCode, 2);
  assert.equal(badPin.reason, 'MANIFEST_SHA256_MISMATCH');

  // Overlapping --receipt-dir and --verified-dir with EACH OTHER -> exit 2!
  const sameCtrl = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.receiptDir,
    rootDir: fx.repo,
    once: true,
  });
  assert.equal(sameCtrl.exitCode, 2);
  assert.equal(sameCtrl.reason, 'CONTROL_DIR_CONTAMINATION');

  // Non-existent --root -> fail closed exit 2 (never fallback to raw string)!
  const badRoot = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    rootDir: path.join(fx.base, 'does-not-exist'),
    once: true,
  });
  assert.equal(badRoot.exitCode, 2);
  assert.equal(badRoot.reason, 'INVALID_ROOT_DIR');

  // --once is non-publishing inspection: writes ZERO files in verifiedDir OR receiptDir!
  const onceInspect = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    expectedManifestSha256: fx.staged.manifestSha256,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    once: true,
  });
  assert.equal(onceInspect.exitCode, 0);
  assert.equal(onceInspect.published, false);
  assert.equal(existsSync(fx.verifiedDir), false);
  assert.equal(existsSync(fx.receiptDir), false);

  // Publish mode enforces >=3000ms settle threshold on CLI even when DOT_HARNESS_ALLOW_SHORT_SETTLE=1 is set in env!
  for (const envVal of [undefined, '1']) {
    const testEnv = { ...process.env };
    if (envVal === undefined) {
      delete testEnv.DOT_HARNESS_ALLOW_SHORT_SETTLE;
    } else {
      testEnv.DOT_HARNESS_ALLOW_SHORT_SETTLE = envVal;
    }
    const shortSettleCli = runWatchSync([
      '--manifest', fx.staged.manifestPath,
      '--report-dir', fx.reportDir,
      '--receipt-dir', fx.receiptDir,
      '--verified-dir', fx.verifiedDir,
      '--settle-ms', '0',
      '--json',
    ], { env: testEnv });
    assert.equal(shortSettleCli.status, 1);
    const shortErr = JSON.parse(shortSettleCli.stdout);
    assert.equal(shortErr.exitCode, 1);
    assert.match(shortErr.error, /settle-ms >= 3000/i);
  }

  // --report-dir overlapping --root fails closed exit 2 (REPORT_DIR_OVERLAPS_ROOT) in all directions.
  const nestedSinkInRepo = path.join(fx.repo, 'nested-sink');
  mkdirSync(nestedSinkInRepo, { recursive: true });
  for (const [label, rDir, rtDir] of [
    ['same-dir', fx.repo, fx.repo],
    ['sink-inside-root', nestedSinkInRepo, fx.repo],
    ['root-inside-sink', fx.base, fx.repo],
  ]) {
    const overlapRes = await watchDotBurst({
      manifestPath: fx.staged.manifestPath,
      reportDir: rDir,
      rootDir: rtDir,
      once: true,
    });
    assert.equal(overlapRes.exitCode, 2, `${label}: ${JSON.stringify(overlapRes)}`);
    assert.equal(overlapRes.ok, false, label);
    assert.equal(overlapRes.reason, 'REPORT_DIR_OVERLAPS_ROOT', label);
    assert.ok(Array.isArray(overlapRes.hardFailures) && overlapRes.hardFailures.length > 0, label);
  }
  rmSync(nestedSinkInRepo, { recursive: true, force: true });

  // CLI --help reflects updated flag descriptions.
  const watchHelp = runWatchSync(['--help']);
  assert.equal(watchHelp.status, 0);
  assert.match(watchHelp.stdout, /exclusive write-once, SHA-256-verified copies/);
  assert.match(watchHelp.stdout, /defaults to manifest\.contract, fallback audit-findings-v2/);
  assert.match(watchHelp.stdout, /\(requires --root\)/);
  assert.match(watchHelp.stdout, /except -h\/--help/);

  // Normal settled publish succeeds and writes zero sidecars in --report-dir!
  const res = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    expectedManifestSha256: fx.staged.manifestSha256,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 40,
    settleMs: 120,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(res.exitCode, 0, JSON.stringify(res));
  assert.equal(res.published, true);
  assert.deepEqual(res.unexpectedFiles, []);
  assert.deepEqual(readdirSync(fx.reportDir).sort(), ['slice-1.md']);
  assert.equal(readFileSync(path.join(fx.verifiedDir, 'slice-1.md'), 'utf8'), reportContent);

  // Re-running with DISTINCT valid incoming bytes into the SAME verifiedDir MUST refuse (wx) AND leave the original verified copy untouched!
  const distinctReport = `checked: ${aMeta.rel}\nnot checked: none\nSee \`${aMeta.rel}:1\` (sha256=${aMeta.sha256Short}) DIFFERENT_INCOMING.\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fx.reportDir, 'slice-1.md'), distinctReport, 'utf8');
  const origVerifiedStat = statSync(path.join(fx.verifiedDir, 'slice-1.md'), { bigint: true });
  const rerunRes = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: path.join(fx.base, 'control', 'receipts-2'),
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 40,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(rerunRes.exitCode, 2);
  assert.equal(rerunRes.reason, 'RECONCILE_REQUIRED');
  assert.ok(rerunRes.hardFailures.some((h) => h.reason === 'reconcile-required'));
  assert.equal(readFileSync(path.join(fx.verifiedDir, 'slice-1.md'), 'utf8'), reportContent);
  assert.equal(statSync(path.join(fx.verifiedDir, 'slice-1.md'), { bigint: true }).ino, origVerifiedStat.ino);
});

test('final-batch mutation (valid A -> mutated valid B via onBeforeFinalBatch) exits terminal 2, revokes verified copy, and never accepts replacement bytes', async () => {
  const fx = makeFixture('revoke-mutated-terminal');
  const m = fx.staged.manifest.files[0];
  const target = path.join(fx.reportDir, 'slice-1.md');
  const v1 = `checked: ${m.rel}\nnot checked: none\nSee \`${m.rel}:1\` (sha256=${m.sha256Short}) V1_ORIGINAL.\n${END_OF_REPORT_MARKER}\n`;
  const v2 = `checked: ${m.rel}\nnot checked: none\nSee \`${m.rel}:1\` (sha256=${m.sha256Short}) V2_REPLACED.\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(target, v1, 'utf8');

  let sawVerifiedBeforeMutate = false;
  const res = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 40,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
    onBeforeFinalBatch: ({ verifiedDir }) => {
      sawVerifiedBeforeMutate = existsSync(path.join(verifiedDir, 'slice-1.md'));
      writeFileSync(target, v2, 'utf8');
    },
  });

  assert.equal(sawVerifiedBeforeMutate, false, 'SB-P2-2: verified copy MUST NOT be published before final batch gate passes');
  assert.equal(res.exitCode, 2, `Final-batch mutation MUST terminate exit 2 (never reschedule or exit 4), got ${JSON.stringify(res)}`);
  assert.equal(res.reason, 'SLICE_MUTATED_DURING_BATCH');
  assert.equal(existsSync(path.join(fx.verifiedDir, 'slice-1.md')), false, 'Stale verified copy MUST NOT exist');
  const batchReceipt = JSON.parse(readFileSync(path.join(fx.receiptDir, 'batch-receipt.json'), 'utf8'));
  assert.equal(batchReceipt.exitCode, 2);
  assert.equal(batchReceipt.reason, 'SLICE_MUTATED_DURING_BATCH');

  // Planting a raced file at verifiedDir before final batch commit MUST fail closed exit 2 without overwriting it!
  const fxDel = makeFixture('verified-copy-raced');
  const dm = fxDel.staged.manifest.files[0];
  writeFileSync(
    path.join(fxDel.reportDir, 'slice-1.md'),
    `checked: ${dm.rel}\nnot checked: none\nSee \`${dm.rel}:1\` (sha256=${dm.sha256Short}).\n${END_OF_REPORT_MARKER}\n`,
    'utf8',
  );
  const delRes = await watchDotBurst({
    manifestPath: fxDel.staged.manifestPath,
    reportDir: fxDel.reportDir,
    receiptDir: fxDel.receiptDir,
    verifiedDir: fxDel.verifiedDir,
    rootDir: fxDel.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
    onBeforeFinalBatch: ({ verifiedDir }) => {
      mkdirSync(verifiedDir, { recursive: true });
      writeFileSync(path.join(verifiedDir, 'slice-1.md'), 'raced foreign verified copy\n', 'utf8');
    },
  });
  assert.equal(delRes.exitCode, 2);
  assert.ok(delRes.hardFailures.some((h) => h.reason === 'verified-copy-already-exists'));
  assert.equal(readFileSync(path.join(fxDel.verifiedDir, 'slice-1.md'), 'utf8'), 'raced foreign verified copy\n');

  // Late terminal batch receipt write failure (injected right before commit!) MUST revoke the just-written verified copy under held lease (published=false, exitCode=2)!
  const fxBadRec = makeFixture('receipt-write-fail-revokes');
  const bm = fxBadRec.staged.manifest.files[0];
  const badRecBody = `checked: ${bm.rel}\nnot checked: none\nSee \`${bm.rel}:1\` (sha256=${bm.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxBadRec.reportDir, 'slice-1.md'), badRecBody, 'utf8');
  let sawVerifiedBeforeReceiptFail = true;
  const badRecRes = await watchDotBurst({
    manifestPath: fxBadRec.staged.manifestPath,
    reportDir: fxBadRec.reportDir,
    receiptDir: fxBadRec.receiptDir,
    verifiedDir: fxBadRec.verifiedDir,
    rootDir: fxBadRec.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
    onBeforeFinalBatch: ({ verifiedDir }) => {
      const vPath = path.join(verifiedDir, 'slice-1.md');
      sawVerifiedBeforeReceiptFail = existsSync(vPath);
      mkdirSync(path.join(fxBadRec.receiptDir, 'batch-receipt.json'), { recursive: true });
    },
  });
  assert.equal(sawVerifiedBeforeReceiptFail, false, 'SB-P2-2: verified copy must NOT exist prior to final batch commit');
  assert.equal(badRecRes.exitCode, 2);
  assert.equal(badRecRes.published, false);
  assert.equal(existsSync(path.join(fxBadRec.verifiedDir, 'slice-1.md')), false, 'Revocation on batch-receipt write error must clean up owned verified copy');
  assert.ok(
    badRecRes.hardFailures.some((h) => /receipt/i.test(String(h.reason || h.detail || ''))),
    `Expected terminal receipt write diagnostic, got ${JSON.stringify(badRecRes.hardFailures)}`,
  );
  assert.equal(existsSync(path.join(fxBadRec.verifiedDir, 'slice-1.md')), false, 'Verified copy must be revoked if terminal batch receipt write fails');

  // Zero-arrival watchdog timeout reports published: false and publishedSlices: []!
  const fxTimeout = makeFixture('zero-arrival-timeout');
  const toRes = await watchDotBurst({
    manifestPath: fxTimeout.staged.manifestPath,
    reportDir: fxTimeout.reportDir,
    receiptDir: fxTimeout.receiptDir,
    verifiedDir: fxTimeout.verifiedDir,
    rootDir: fxTimeout.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 0.15,
  });
  assert.equal(toRes.exitCode, 4);
  assert.equal(toRes.reason, 'WATCHDOG_TIMEOUT');
  assert.equal(toRes.published, false);
  assert.deepEqual(toRes.publishedSlices, []);
});

test('chunked partial write, same-size/same-mtime SHA reset, hard rejections (BOM/CR/CRLF/NUL/UTF-8/hardlink/>cap), and --separate-drift', async () => {
  const fx = makeFixture('chunked-rewrite');
  const aMeta = fx.staged.manifest.files[0];
  const target = path.join(fx.reportDir, 'slice-1.md');

  writeFileSync(target, `checked: ${aMeta.rel}\nnot checked: none\nStreaming...\n`, 'utf8');
  const oncePartial = runWatchSync(['--manifest', fx.staged.manifestPath, '--report-dir', fx.reportDir, '--root', fx.repo, '--once', '--json']);
  assert.equal(oncePartial.status, 4);

  // Deterministic same-size/same-mtime SHA reset: rewrite V1 -> V2 near end of settle window with exact fixed-second mtimeNs equality and verify settle timer restarts!
  const bodyV1 = `checked: ${aMeta.rel}\nnot checked: none\nSee \`${aMeta.rel}:1\` (sha256=${aMeta.sha256Short}) AAA1.\n${END_OF_REPORT_MARKER}\n`;
  const bodyV2 = `checked: ${aMeta.rel}\nnot checked: none\nSee \`${aMeta.rel}:1\` (sha256=${aMeta.sha256Short}) BBB2.\n${END_OF_REPORT_MARKER}\n`;
  const fixedSec = Math.floor(Date.now() / 1000) - 60;
  writeFileSync(target, bodyV1, 'utf8');
  utimesSync(target, fixedSec, fixedSec);
  const st1 = statSync(target, { bigint: true });
  let v1FirstSeenMs = 0;
  let v2RewriteMs = 0;
  let publishedBeforeRewrite = false;
  let publishCommitMs = 0;
  let rewroteV2 = false;
  let st2 = null;
  const resetRes = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 30,
    settleMs: 260,
    allowShortSettle: true,
    timeoutSec: 5,
    onBeforeFinalBatch: () => {
      publishCommitMs = Date.now();
    },
    sliceVerifier(candidatePath, canonicalDir, fileName, opts) {
      const sv = verifySliceFileHandle(candidatePath, canonicalDir, fileName, opts);
      if (sv.complete && !v1FirstSeenMs) {
        v1FirstSeenMs = Date.now();
      }
      if (!rewroteV2 && v1FirstSeenMs && (Date.now() - v1FirstSeenMs) >= 140) {
        publishedBeforeRewrite = existsSync(path.join(fx.verifiedDir, 'slice-1.md'));
        rewroteV2 = true;
        writeFileSync(target, bodyV2, 'utf8');
        utimesSync(target, fixedSec, fixedSec);
        st2 = statSync(target, { bigint: true });
        v2RewriteMs = Date.now();
      }
      return sv;
    },
  });
  assert.equal(resetRes.exitCode, 0, JSON.stringify(resetRes));
  assert.equal(rewroteV2, true);
  assert.equal(publishedBeforeRewrite, false, 'Must not publish V1 before settle deadline');
  assert.equal(st2.size, st1.size, 'V2 must keep identical byte size');
  assert.equal(st2.mtimeNs, st1.mtimeNs, 'V2 must keep identical nanosecond mtime');
  assert.ok((publishCommitMs - v2RewriteMs) >= 200, `Settle clock must restart on SHA change despite identical mtime/size (elapsed=${publishCommitMs - v2RewriteMs}ms)`);
  assert.equal(readFileSync(path.join(fx.verifiedDir, 'slice-1.md'), 'utf8'), bodyV2);

  // Incomplete trailing multibyte UTF-8 at EOF stays PARTIAL (exit 4 on --once) instead of immediate exit 2!
  const fxUtf = makeFixture('partial-utf8-eof');
  const um = fxUtf.staged.manifest.files[0];
  writeFileSync(
    path.join(fxUtf.reportDir, 'slice-1.md'),
    Buffer.concat([Buffer.from(`checked: ${um.rel}\nnot checked: none\n`, 'utf8'), Buffer.from([0xE2, 0x82])]),
  );
  const utfPartial = runWatchSync(['--manifest', fxUtf.staged.manifestPath, '--report-dir', fxUtf.reportDir, '--root', fxUtf.repo, '--once', '--json']);
  assert.equal(utfPartial.status, 4, utfPartial.stdout);

  // Unverified citation MUST NOT publish verified copy (exit 2, verifiedDir remains empty)!
  const fxBadCite = makeFixture('unverified-cite-no-pub');
  writeFileSync(
    path.join(fxBadCite.reportDir, 'slice-1.md'),
    `checked: ${um.rel}\nnot checked: none\nSee \`src/nonexistent.mjs:1\` (sha256=${um.sha256Short}).\n${END_OF_REPORT_MARKER}\n`,
    'utf8',
  );
  const badCiteRes = await watchDotBurst({
    manifestPath: fxBadCite.staged.manifestPath,
    reportDir: fxBadCite.reportDir,
    receiptDir: fxBadCite.receiptDir,
    verifiedDir: fxBadCite.verifiedDir,
    rootDir: fxBadCite.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(badCiteRes.exitCode, 2);
  assert.equal(existsSync(path.join(fxBadCite.verifiedDir, 'slice-1.md')), false);

  // Hard rejections (each mutates a known-good envelope by a single defect and verifies exact structured diagnostic + maxFileBytes cap!)
  const makeGoodLine = (m) => `checked: ${m.rel}\nnot checked: none\nSee \`${m.rel}:1\` (sha256=${m.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const hardCases = [
    ['utf8-bom', 'utf8-bom', (m) => Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from(makeGoodLine(m), 'utf8')])],
    ['bare-cr', 'bare-cr', (m) => Buffer.from(makeGoodLine(m).replace('\n', '\r'), 'utf8')],
    ['crlf', 'crlf-not-allowed', (m) => Buffer.from(makeGoodLine(m).replace(/\n/g, '\r\n'), 'utf8')],
    ['null-byte', 'null-byte', (m) => Buffer.from(makeGoodLine(m).replace('none', 'no\0ne'), 'utf8')],
    ['invalid-utf8', 'invalid-utf8', (m) => Buffer.concat([Buffer.from(`checked: ${m.rel}\n`, 'utf8'), Buffer.from([0xFF, 0xFE]), Buffer.from(`\nnot checked: none\n${END_OF_REPORT_MARKER}\n`, 'utf8')])],
    ['stray-post-sentinel', 'stray-post-sentinel-bytes', (m) => Buffer.from(`${makeGoodLine(m)}extra\n`, 'utf8')],
  ];
  for (const [label, expectedReason, makeBuf] of hardCases) {
    const hfx = makeFixture(`hard-${label}`);
    writeFileSync(path.join(hfx.reportDir, 'slice-1.md'), makeBuf(hfx.staged.manifest.files[0]));
    const cli = runWatchSync(['--manifest', hfx.staged.manifestPath, '--report-dir', hfx.reportDir, '--root', hfx.repo, '--once', '--json']);
    assert.equal(cli.status, 2, `Expected exit 2 for ${label}, got ${cli.status}: ${cli.stdout}`);
    const parsed = JSON.parse(cli.stdout);
    assert.ok(parsed.hardFailures.some((h) => h.reason === expectedReason), `Expected ${expectedReason} for ${label}, got ${JSON.stringify(parsed.hardFailures)}`);
  }

  // Exact maxFileBytes boundary: at-limit passes, limit + 1 fails with oversized-report!
  const fxCap = makeFixture('size-cap');
  const capGood = Buffer.from(makeGoodLine(fxCap.staged.manifest.files[0]), 'utf8');
  writeFileSync(path.join(fxCap.reportDir, 'slice-1.md'), capGood);
  const atCap = await watchDotBurst({ manifestPath: fxCap.staged.manifestPath, reportDir: fxCap.reportDir, rootDir: fxCap.repo, maxFileBytes: capGood.length, once: true });
  assert.equal(atCap.exitCode, 0);
  const overCap = await watchDotBurst({ manifestPath: fxCap.staged.manifestPath, reportDir: fxCap.reportDir, rootDir: fxCap.repo, maxFileBytes: capGood.length - 1, once: true });
  assert.equal(overCap.exitCode, 2);
  assert.ok(overCap.hardFailures.some((h) => h.reason === 'oversized-report'));

  // Multi-slice (2 slices) + alternate contract (design-md) arrival smoke!
  const fxMulti = makeFixture('multi-slice-design', { contract: 'design-md', slices: 2 });
  const mf0 = fxMulti.staged.manifest.files[0];
  const mf1 = fxMulti.staged.manifest.files[1];
  writeFileSync(path.join(fxMulti.reportDir, 'slice-1.md'), `checked: ${mf0.rel}\nnot checked: none\nSee \`${mf0.rel}:1\`.\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  writeFileSync(path.join(fxMulti.reportDir, 'slice-2.md'), `checked: ${mf1.rel}\nnot checked: none\nSee \`${mf1.rel}:1\`.\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  const multiRes = await watchDotBurst({
    manifestPath: fxMulti.staged.manifestPath,
    reportDir: fxMulti.reportDir,
    receiptDir: fxMulti.receiptDir,
    verifiedDir: fxMulti.verifiedDir,
    rootDir: fxMulti.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(multiRes.exitCode, 0, JSON.stringify(multiRes));
  assert.equal(multiRes.published, true);
  assert.deepEqual(readdirSync(fxMulti.verifiedDir).sort(), ['slice-1.md', 'slice-2.md']);

  // Hardlink refused (exit 2)
  const fxHl = makeFixture('hard-hardlink');
  const hlMeta = fxHl.staged.manifest.files[0];
  const extFile = path.join(fxHl.base, 'ext.md');
  writeFileSync(extFile, `checked: ${hlMeta.rel}\nnot checked: none\nSee \`${hlMeta.rel}:1\` (sha256=${hlMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  linkSync(extFile, path.join(fxHl.reportDir, 'slice-1.md'));
  const hlCli = runWatchSync(['--manifest', fxHl.staged.manifestPath, '--report-dir', fxHl.reportDir, '--once', '--json']);
  assert.equal(hlCli.status, 2);
  assert.match(hlCli.stdout, /hardlink-refused/);

  // --separate-drift -> exit 3 on pure drift, exit 2 when combined with missing-sha256
  const fxDrift = makeFixture('drift-sep');
  const dm = fxDrift.staged.manifest.files[0];
  writeFileSync(path.join(fxDrift.reportDir, 'slice-1.md'), `checked: ${dm.rel}\nnot checked: none\nSee \`${dm.rel}:1\` (sha256=${dm.sha256Short}).\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  writeFileSync(path.join(fxDrift.repo, 'src', 'a.mjs'), 'export const a = 999;\nexport const a2 = 2;\n', 'utf8');
  assert.equal(runWatchSync(['--manifest', fxDrift.staged.manifestPath, '--report-dir', fxDrift.reportDir, '--root', fxDrift.repo, '--separate-drift', '--once', '--json']).status, 3);
  writeFileSync(path.join(fxDrift.reportDir, 'slice-1.md'), `checked: ${dm.rel}\nnot checked: none\nSee \`${dm.rel}:1\` without hash.\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  assert.equal(runWatchSync(['--manifest', fxDrift.staged.manifestPath, '--report-dir', fxDrift.reportDir, '--root', fxDrift.repo, '--separate-drift', '--once', '--json']).status, 2);
});

test('handles transient file locks (portable Windows PowerShell fallback + persistent lock cap) and post-ready mutation', async () => {
  // 1. Deterministic transient lock clears cleanly to exit 0
  const fxLock = makeFixture('transient-lock');
  const m = fxLock.staged.manifest.files[0];
  const validText = `checked: ${m.rel}\nnot checked: none\nSee \`${m.rel}:1\` (sha256=${m.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxLock.reportDir, 'slice-1.md'), validText, 'utf8');
  let calls = 0;
  const resLocked = await watchDotBurst({
    manifestPath: fxLock.staged.manifestPath,
    reportDir: fxLock.reportDir,
    receiptDir: fxLock.receiptDir,
    verifiedDir: fxLock.verifiedDir,
    rootDir: fxLock.repo,
    scanMs: 40,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
    sliceVerifier(candidatePath, canonicalDir, fileName, opts) {
      calls += 1;
      if (calls <= 2) {
        return {
          file: fileName, present: true, complete: false, truncated: true, partial: true,
          transientLock: true, transientWrite: false, lockCode: 'EBUSY',
          malformedReason: 'file-locked', hygieneErrors: [{ file: fileName, reason: 'file-locked', detail: 'Simulated EBUSY' }],
          contractErrors: [], findingsCount: 0, validFindingsCount: 0, unsatBlocks: [], hasUnsatOrConflict: false, evaluated: [],
        };
      }
      return verifySliceFileHandle(candidatePath, canonicalDir, fileName, opts);
    },
  });
  assert.equal(resLocked.exitCode, 0);
  assert.ok(calls >= 3);

  // 2. Persistent file lock beyond maxLockWaitMs fails closed exit 2 (never spins forever!)
  const fxPermLock = makeFixture('persistent-lock');
  writeFileSync(path.join(fxPermLock.reportDir, 'slice-1.md'), validText, 'utf8');
  const permRes = await watchDotBurst({
    manifestPath: fxPermLock.staged.manifestPath,
    reportDir: fxPermLock.reportDir,
    rootDir: fxPermLock.repo,
    scanMs: 30,
    settleMs: 60,
    maxLockWaitMs: 120,
    timeoutSec: 3,
    sliceVerifier: (_p, _d, fileName) => ({
      file: fileName, present: true, complete: false, truncated: true, partial: true,
      transientLock: true, transientWrite: false, lockCode: 'EBUSY',
      malformedReason: 'file-locked', hygieneErrors: [{ file: fileName, reason: 'file-locked', detail: 'Stuck lock' }],
      contractErrors: [], findingsCount: 0, validFindingsCount: 0, unsatBlocks: [], hasUnsatOrConflict: false, evaluated: [],
    }),
  });
  assert.equal(permRes.exitCode, 2);
  assert.ok(permRes.hardFailures.some((h) => h.reason === 'persistent-file-lock'));

  // 2b. Transient lock on an ALREADY-SETTLED slice (in a 2-slice batch) suspends readiness and resumes cleanly without false REVOKED_MUTATED!
  const fxPubLock = makeFixture('published-slice-transient-lock', { slices: 2 });
  const pm0 = fxPubLock.staged.manifest.files[0];
  const pm1 = fxPubLock.staged.manifest.files[1];
  writeFileSync(path.join(fxPubLock.reportDir, 'slice-1.md'), `checked: ${pm0.rel}\nnot checked: none\nSee \`${pm0.rel}:1\` (sha256=${pm0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  let slice1SeenCount = 0;
  let slice1LockInjected = false;
  let slice2Written = false;
  const pubLockRes = await watchDotBurst({
    manifestPath: fxPubLock.staged.manifestPath,
    reportDir: fxPubLock.reportDir,
    receiptDir: fxPubLock.receiptDir,
    verifiedDir: fxPubLock.verifiedDir,
    rootDir: fxPubLock.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
    sliceVerifier(candidatePath, canonicalDir, fileName, opts) {
      if (fileName === 'slice-1.md') {
        slice1SeenCount += 1;
        if (slice1SeenCount >= 5 && !slice1LockInjected) {
          slice1LockInjected = true;
          return {
            file: fileName, present: true, complete: false, truncated: true, partial: true,
            transientLock: true, transientWrite: false, lockCode: 'EBUSY',
            malformedReason: 'file-locked', hygieneErrors: [{ file: fileName, reason: 'file-locked', detail: 'Transient EBUSY on settled slice' }],
            contractErrors: [], findingsCount: 0, validFindingsCount: 0, unsatBlocks: [], hasUnsatOrConflict: false, evaluated: [],
          };
        }
      }
      if (fileName === 'slice-2.md' && slice1LockInjected && !slice2Written) {
        slice2Written = true;
        writeFileSync(path.join(fxPubLock.reportDir, 'slice-2.md'), `checked: ${pm1.rel}\nnot checked: none\nSee \`${pm1.rel}:1\` (sha256=${pm1.sha256Short}).\n${END_OF_REPORT_MARKER}\n`, 'utf8');
      }
      return verifySliceFileHandle(candidatePath, canonicalDir, fileName, opts);
    },
  });
  assert.equal(slice1LockInjected, true);
  assert.equal(pubLockRes.exitCode, 0, JSON.stringify(pubLockRes));

  // 3. Portable Windows NTFS FileShare.None lock test (holds lock until watcher ACTUALLY observes >=2 real OS sharing-violation locks, then releases via stdin handshake!)
  if (process.platform === 'win32') {
    const psExe = findWindowsPowerShell();
    assert.ok(psExe, 'Expected pwsh or powershell.exe on Windows');
    const fxWin = makeFixture('win-sharelock');
    const wm = fxWin.staged.manifest.files[0];
    const winBody = `checked: ${wm.rel}\nnot checked: none\nSee \`${wm.rel}:1\` (sha256=${wm.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
    const target = path.join(fxWin.reportDir, 'slice-1.md');
    const payloadSrc = path.join(fxWin.base, 'win-payload.md');
    writeFileSync(payloadSrc, winBody, 'utf8');
    const psScript = [
      "$ErrorActionPreference = 'Stop'",
      '$bytes = [System.IO.File]::ReadAllBytes($env:DOT_TEST_SRC)',
      '$fs = [System.IO.File]::Open($env:DOT_TEST_TARGET, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)',
      'try {',
      '  $fs.Write($bytes, 0, $bytes.Length)',
      '  $fs.Flush()',
      '  [Console]::Out.WriteLine("LOCK_ACQUIRED")',
      '  [Console]::Out.Flush()',
      '  [void][Console]::In.ReadLine()',
      '} finally {',
      '  if ($fs) { $fs.Close() }',
      '}',
    ].join('; ');
    const locker = spawn(psExe, ['-NoProfile', '-Command', psScript], {
      windowsHide: true,
      env: { ...process.env, DOT_TEST_SRC: payloadSrc, DOT_TEST_TARGET: target },
    });
    let lockerErr = '';
    locker.stderr.on('data', (d) => { lockerErr += d.toString('utf8'); });
    try {
      await new Promise((resolve, reject) => {
        let buf = '';
        const acqTimer = setTimeout(() => reject(new Error(`Timed out waiting for LOCK_ACQUIRED: ${lockerErr}`)), 10_000);
        locker.stdout.on('data', (d) => {
          buf += d.toString('utf8');
          if (buf.includes('LOCK_ACQUIRED')) {
            clearTimeout(acqTimer);
            resolve();
          }
        });
        locker.on('error', (e) => { clearTimeout(acqTimer); reject(e); });
        locker.on('close', (code) => {
          clearTimeout(acqTimer);
          if (!buf.includes('LOCK_ACQUIRED')) reject(new Error(`Locker exited (${code}) before acquiring lock: ${lockerErr}`));
        });
      });

      let observedContention = 0;
      let released = false;
      const winRes = await watchDotBurst({
        manifestPath: fxWin.staged.manifestPath,
        reportDir: fxWin.reportDir,
        receiptDir: fxWin.receiptDir,
        verifiedDir: fxWin.verifiedDir,
        rootDir: fxWin.repo,
        scanMs: 30,
        settleMs: 100,
        allowShortSettle: true,
        timeoutSec: 10,
        sliceVerifier(candidatePath, canonicalDir, fileName, opts) {
          const sv = verifySliceFileHandle(candidatePath, canonicalDir, fileName, opts);
          if (sv.transientLock) {
            observedContention += 1;
            if (observedContention >= 2 && !released) {
              released = true;
              locker.stdin.end('RELEASE\n');
            }
          }
          return sv;
        },
      });
      if (!released) {
        try { locker.stdin.end('RELEASE\n'); } catch { /* ignore */ }
      }
      const lockExit = await new Promise((resolve) => {
        if (locker.exitCode !== null) return resolve(locker.exitCode);
        locker.on('close', resolve);
      });
      assert.ok(observedContention >= 2, `Expected >=2 real Windows NTFS sharing-violation hits, got ${observedContention}`);
      assert.equal(lockExit, 0, lockerErr);
      assert.equal(winRes.exitCode, 0, JSON.stringify(winRes));
      assert.equal(readFileSync(path.join(fxWin.verifiedDir, 'slice-1.md'), 'utf8'), winBody);
    } finally {
      if (locker.exitCode === null) {
        try { locker.stdin.end('RELEASE\n'); } catch { /* ignore */ }
        try { locker.kill('SIGKILL'); } catch { /* ignore */ }
      }
    }
  }
});

test('DOT-11/DOT-12 regressions: WATCHDOG_TIMEOUT revokes partial verified copies for clean retry, and --manifest dir overlap fails closed exit 2', async () => {
  // [DOT-11] Multi-slice WATCHDOG_TIMEOUT revokes partial slice-1 verified copy so subsequent retry succeeds exit 0!
  const fxPartial = makeFixture('dot11-partial-timeout-retry', { slices: 2 });
  const m0 = fxPartial.staged.manifest.files[0];
  const m1 = fxPartial.staged.manifest.files[1];
  const body1 = `checked: ${m0.rel}\nnot checked: none\nSee \`${m0.rel}:1\` (sha256=${m0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const body2 = `checked: ${m1.rel}\nnot checked: none\nSee \`${m1.rel}:1\` (sha256=${m1.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxPartial.reportDir, 'slice-1.md'), body1, 'utf8');

  const firstRun = await watchDotBurst({
    manifestPath: fxPartial.staged.manifestPath,
    reportDir: fxPartial.reportDir,
    receiptDir: fxPartial.receiptDir,
    verifiedDir: fxPartial.verifiedDir,
    rootDir: fxPartial.repo,
    scanMs: 25,
    settleMs: 60,
    allowShortSettle: true,
    timeoutSec: 0.25,
  });
  assert.equal(firstRun.exitCode, 4, JSON.stringify(firstRun));
  assert.equal(firstRun.reason, 'WATCHDOG_TIMEOUT');
  assert.equal(firstRun.published, false);
  assert.deepEqual(firstRun.publishedSlices, []);
  assert.equal(existsSync(path.join(fxPartial.verifiedDir, 'slice-1.md')), false, 'SB-P2-2: Partial verified copy must NEVER be written before full batch passes');

  // Now slice-2 arrives -> re-running watchDotBurst on the SAME verifiedDir MUST succeed exit 0 (no verified-copy-exists)!
  writeFileSync(path.join(fxPartial.reportDir, 'slice-2.md'), body2, 'utf8');
  const retryRun = await watchDotBurst({
    manifestPath: fxPartial.staged.manifestPath,
    reportDir: fxPartial.reportDir,
    receiptDir: fxPartial.receiptDir,
    verifiedDir: fxPartial.verifiedDir,
    rootDir: fxPartial.repo,
    scanMs: 25,
    settleMs: 60,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(retryRun.exitCode, 0, JSON.stringify(retryRun));
  assert.equal(retryRun.reason, 'BATCH_VALID');
  assert.equal(retryRun.published, true);
  assert.equal(readFileSync(path.join(fxPartial.verifiedDir, 'slice-1.md'), 'utf8'), body1);
  assert.equal(readFileSync(path.join(fxPartial.verifiedDir, 'slice-2.md'), 'utf8'), body2);

  // [DOT-12] --manifest parent dir overlapping --report-dir, --receipt-dir, or --verified-dir fails closed exit 2 (MANIFEST_DIR_OVERLAP)!
  const fxOverlap = makeFixture('dot12-manifest-overlap');
  const stageDir = path.dirname(fxOverlap.staged.manifestPath);
  for (const [label, opts] of [
    ['report-equals-stage', { reportDir: stageDir }],
    ['receipt-equals-stage', { reportDir: fxOverlap.reportDir, receiptDir: stageDir }],
    ['verified-equals-stage', { reportDir: fxOverlap.reportDir, verifiedDir: stageDir }],
    ['verified-inside-stage', { reportDir: fxOverlap.reportDir, verifiedDir: path.join(stageDir, 'sub-v') }],
  ]) {
    const ovRes = await watchDotBurst({
      manifestPath: fxOverlap.staged.manifestPath,
      rootDir: fxOverlap.repo,
      once: true,
      ...opts,
    });
    assert.equal(ovRes.exitCode, 2, `${label}: ${JSON.stringify(ovRes)}`);
    assert.equal(ovRes.reason, 'MANIFEST_DIR_OVERLAP', `${label}: ${JSON.stringify(ovRes)}`);
  }
});

test('Wave-2 regressions (M2-S1-P2-06, sliceDigests, --wait-all): SLICE_OBSERVED_NO_COPY without --verified-dir, batch-receipt sliceDigests, and opt-in --wait-all', async () => {
  // [M2-S1-P2-06] --receipt-dir WITHOUT --verified-dir emits SLICE_OBSERVED_NO_COPY (never SLICE_READY with verifiedCopyPath: null).
  const fxNoCopy = makeFixture('w2-no-verified-dir');
  const m0 = fxNoCopy.staged.manifest.files[0];
  const okBody = `checked: ${m0.rel}\nnot checked: none\nSee \`${m0.rel}:1\` (sha256=${m0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxNoCopy.reportDir, 'slice-1.md'), okBody, 'utf8');

  const noCopyRes = await watchDotBurst({
    manifestPath: fxNoCopy.staged.manifestPath,
    reportDir: fxNoCopy.reportDir,
    receiptDir: fxNoCopy.receiptDir,
    verifiedDir: null,
    rootDir: fxNoCopy.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(noCopyRes.exitCode, 0, JSON.stringify(noCopyRes));
  const sliceRec = JSON.parse(readFileSync(path.join(fxNoCopy.receiptDir, 'slice-slice-1.md.json'), 'utf8'));
  assert.equal(sliceRec.result, 'SLICE_OBSERVED_NO_COPY');
  assert.equal(sliceRec.verifiedCopyPath, null);
  const batchRec = JSON.parse(readFileSync(path.join(fxNoCopy.receiptDir, 'batch-receipt.json'), 'utf8'));
  assert.equal(batchRec.sliceDigests['slice-1.md'], sliceRec.sha256);

  // [Bonus --wait-all] Defers non-security contract failure (missing-sha256) on slice-1 until slice-2 arrives, then fails closed exit 2 revoking slice-2 verified copy.
  const fxWait = makeFixture('w2-wait-all', { slices: 2 });
  const wm0 = fxWait.staged.manifest.files[0];
  const wm1 = fxWait.staged.manifest.files[1];
  const badShaSlice1 = `checked: ${wm0.rel}\nnot checked: none\nSee \`${wm0.rel}:1\` without sha.\n${END_OF_REPORT_MARKER}\n`;
  const goodSlice2 = `checked: ${wm1.rel}\nnot checked: none\nSee \`${wm1.rel}:1\` (sha256=${wm1.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxWait.reportDir, 'slice-1.md'), badShaSlice1, 'utf8');

  // Default waitAll=false fails fast immediately while slice-2 is still MISSING.
  const failFastRes = await watchDotBurst({
    manifestPath: fxWait.staged.manifestPath,
    reportDir: fxWait.reportDir,
    rootDir: fxWait.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(failFastRes.exitCode, 2);
  assert.equal(failFastRes.sliceStates['slice-2.md'].state, 'MISSING');

  // waitAll=true waits for slice-2 to arrive and settle, then exits 2 revoking slice-2's partial verified copy!
  const writeTimer = setTimeout(() => {
    writeFileSync(path.join(fxWait.reportDir, 'slice-2.md'), goodSlice2, 'utf8');
  }, 140);
  let waitAllRes;
  try {
    waitAllRes = await watchDotBurst({
      manifestPath: fxWait.staged.manifestPath,
      reportDir: fxWait.reportDir,
      receiptDir: fxWait.receiptDir,
      verifiedDir: fxWait.verifiedDir,
      rootDir: fxWait.repo,
      scanMs: 25,
      settleMs: 50,
      allowShortSettle: true,
      waitAll: true,
      timeoutSec: 5,
    });
  } finally {
    clearTimeout(writeTimer);
  }
  assert.equal(waitAllRes.exitCode, 2, JSON.stringify(waitAllRes));
  assert.equal(waitAllRes.waitedForAllSlices, true);
  assert.equal(waitAllRes.sliceStates['slice-1.md'].state, 'FAILED_DEFERRED');
  assert.equal(waitAllRes.sliceStates['slice-2.md'].state, 'SLICE_READY');
  assert.equal(waitAllRes.published, false);
  assert.equal(existsSync(path.join(fxWait.verifiedDir, 'slice-2.md')), false, 'slice-2 verified copy must be revoked on final exit 2');

  // Security/BOM failure STILL fails fast immediately even under waitAll=true!
  const fxWaitBom = makeFixture('w2-wait-all-bom', { slices: 2 });
  writeFileSync(path.join(fxWaitBom.reportDir, 'slice-1.md'), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(goodSlice2, 'utf8')]));
  const bomRes = await watchDotBurst({
    manifestPath: fxWaitBom.staged.manifestPath,
    reportDir: fxWaitBom.reportDir,
    rootDir: fxWaitBom.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    waitAll: true,
    timeoutSec: 5,
  });
  assert.equal(bomRes.exitCode, 2);
  assert.equal(bomRes.sliceStates['slice-2.md'].state, 'MISSING', 'BOM must still fail fast without waiting');
});

test('Wave-3 regression (W-01): atomic .watch.lock lease returns WATCH_BUSY (exit 6), dead-PID lock is reclaimed, and crash-restart adopts valid prior verified copy or fails RECONCILE_REQUIRED on mismatch', async () => {
  // 1) Concurrent watcher on the same receiptDir returns exit 6 WATCH_BUSY!
  const fxBusy = makeFixture('w3-watch-busy', { slices: 2 });
  const p1 = watchDotBurst({
    manifestPath: fxBusy.staged.manifestPath,
    reportDir: fxBusy.reportDir,
    receiptDir: fxBusy.receiptDir,
    verifiedDir: fxBusy.verifiedDir,
    rootDir: fxBusy.repo,
    scanMs: 30,
    settleMs: 60,
    allowShortSettle: true,
    timeoutSec: 0.35,
  });
  await new Promise((r) => setTimeout(r, 40));
  const p2Res = await watchDotBurst({
    manifestPath: fxBusy.staged.manifestPath,
    reportDir: fxBusy.reportDir,
    receiptDir: fxBusy.receiptDir,
    verifiedDir: fxBusy.verifiedDir,
    rootDir: fxBusy.repo,
    scanMs: 30,
    settleMs: 60,
    allowShortSettle: true,
    timeoutSec: 1,
  });
  assert.equal(p2Res.exitCode, 6, JSON.stringify(p2Res));
  assert.equal(p2Res.reason, 'WATCH_BUSY');
  await p1;
  assert.equal(existsSync(path.join(fxBusy.receiptDir, '.watch.lock')), false, '.watch.lock must be released after exit');

  // 2) SB-P2-2: Simulated crash leaving orphan slice-1 + SLICE_READY without committed batch-receipt.json + dead-PID .watch.lock
  // MUST reclaim dead lock and fail closed exit 2 RECONCILE_REQUIRED (never silently adopt uncommitted partial state)!
  const fxCrash = makeFixture('w3-crash-adopt', { slices: 2 });
  const m0 = fxCrash.staged.manifest.files[0];
  const m1 = fxCrash.staged.manifest.files[1];
  const body1 = `checked: ${m0.rel}\nnot checked: none\nSee \`${m0.rel}:1\` (sha256=${m0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const body2 = `checked: ${m1.rel}\nnot checked: none\nSee \`${m1.rel}:1\` (sha256=${m1.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const sha1 = createHash('sha256').update(Buffer.from(body1, 'utf8')).digest('hex');
  const sha2 = createHash('sha256').update(Buffer.from(body2, 'utf8')).digest('hex');

  mkdirSync(fxCrash.receiptDir, { recursive: true });
  mkdirSync(fxCrash.verifiedDir, { recursive: true });
  writeFileSync(path.join(fxCrash.reportDir, 'slice-1.md'), body1, 'utf8');
  writeFileSync(path.join(fxCrash.verifiedDir, 'slice-1.md'), body1, 'utf8');
  writeFileSync(path.join(fxCrash.receiptDir, 'slice-slice-1.md.json'), JSON.stringify({
    attemptId: fxCrash.staged.manifest.attemptId || null,
    burstId: fxCrash.staged.manifest.burstId || null,
    sliceId: 1,
    file: 'slice-1.md',
    manifestSha256: fxCrash.staged.manifestSha256,
    bytes: Buffer.byteLength(body1, 'utf8'),
    sha256: sha1,
    validatorVersion: 'v1',
    contract: 'audit-findings-v2',
    result: 'SLICE_READY',
    verifiedCopyPath: path.join(fxCrash.verifiedDir, 'slice-1.md'),
  }, null, 2), 'utf8');
  // Plant a stale dead-PID .watch.lock from the simulated SIGKILL'd process.
  writeFileSync(path.join(fxCrash.receiptDir, '.watch.lock'), JSON.stringify({ pid: 99999999, token: 'dead-crash', createdAt: new Date().toISOString() }), 'utf8');

  writeFileSync(path.join(fxCrash.reportDir, 'slice-2.md'), body2, 'utf8');
  const orphanRes = await watchDotBurst({
    manifestPath: fxCrash.staged.manifestPath,
    reportDir: fxCrash.reportDir,
    receiptDir: fxCrash.receiptDir,
    verifiedDir: fxCrash.verifiedDir,
    rootDir: fxCrash.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(orphanRes.exitCode, 2, JSON.stringify(orphanRes));
  assert.equal(orphanRes.reason, 'RECONCILE_REQUIRED');
  assert.equal(existsSync(path.join(fxCrash.receiptDir, '.watch.lock')), false, 'Dead lock must be reclaimed and released');

  // 2b) Complete matching committed BATCH_VALID set IS safely re-verified and reused (exit 0)!
  const fxReuse = makeFixture('w4-committed-reuse', { slices: 2 });
  const rm0 = fxReuse.staged.manifest.files[0];
  const rm1 = fxReuse.staged.manifest.files[1];
  const rBody1 = `checked: ${rm0.rel}\nnot checked: none\nSee \`${rm0.rel}:1\` (sha256=${rm0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const rBody2 = `checked: ${rm1.rel}\nnot checked: none\nSee \`${rm1.rel}:1\` (sha256=${rm1.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxReuse.reportDir, 'slice-1.md'), rBody1, 'utf8');
  writeFileSync(path.join(fxReuse.reportDir, 'slice-2.md'), rBody2, 'utf8');
  const firstCommit = await watchDotBurst({
    manifestPath: fxReuse.staged.manifestPath,
    reportDir: fxReuse.reportDir,
    receiptDir: fxReuse.receiptDir,
    verifiedDir: fxReuse.verifiedDir,
    rootDir: fxReuse.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(firstCommit.exitCode, 0, JSON.stringify(firstCommit));
  const reuseRes = await watchDotBurst({
    manifestPath: fxReuse.staged.manifestPath,
    reportDir: fxReuse.reportDir,
    receiptDir: fxReuse.receiptDir,
    verifiedDir: fxReuse.verifiedDir,
    rootDir: fxReuse.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseRes.exitCode, 0, JSON.stringify(reuseRes));
  assert.equal(reuseRes.reusedVerifiedBatch, true);
  assert.equal(sha2.length, 64);

  // 3) Tampered verified copy on restart MUST fail closed exit 2 RECONCILE_REQUIRED without overwriting/deleting the copy!
  const fxMismatch = makeFixture('w3-crash-mismatch', { slices: 2 });
  const mm0 = fxMismatch.staged.manifest.files[0];
  const mBody1 = `checked: ${mm0.rel}\nnot checked: none\nSee \`${mm0.rel}:1\` (sha256=${mm0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const mSha1 = createHash('sha256').update(Buffer.from(mBody1, 'utf8')).digest('hex');
  mkdirSync(fxMismatch.receiptDir, { recursive: true });
  mkdirSync(fxMismatch.verifiedDir, { recursive: true });
  writeFileSync(path.join(fxMismatch.reportDir, 'slice-1.md'), mBody1, 'utf8');
  writeFileSync(path.join(fxMismatch.verifiedDir, 'slice-1.md'), `${mBody1}TAMPERED`, 'utf8');
  writeFileSync(path.join(fxMismatch.receiptDir, 'slice-slice-1.md.json'), JSON.stringify({
    attemptId: fxMismatch.staged.manifest.attemptId || null,
    sliceId: 1,
    file: 'slice-1.md',
    manifestSha256: fxMismatch.staged.manifestSha256,
    bytes: Buffer.byteLength(mBody1, 'utf8'),
    sha256: mSha1,
    validatorVersion: 'v1',
    contract: 'audit-findings-v2',
    result: 'SLICE_READY',
    verifiedCopyPath: path.join(fxMismatch.verifiedDir, 'slice-1.md'),
  }, null, 2), 'utf8');
  const recReqRes = await watchDotBurst({
    manifestPath: fxMismatch.staged.manifestPath,
    reportDir: fxMismatch.reportDir,
    receiptDir: fxMismatch.receiptDir,
    verifiedDir: fxMismatch.verifiedDir,
    rootDir: fxMismatch.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(recReqRes.exitCode, 2, JSON.stringify(recReqRes));
  assert.equal(recReqRes.reason, 'RECONCILE_REQUIRED');
  assert.equal(readFileSync(path.join(fxMismatch.verifiedDir, 'slice-1.md'), 'utf8'), `${mBody1}TAMPERED`, 'RECONCILE_REQUIRED must never delete or overwrite verified copy');
});

test('Wave-4 regressions (A-#11, A-O-07, SB-P2-1, SB-P2-2): stray file in sink fails UNEXPECTED_SINK_ENTRY across wait/--once/timeout, and --verified-dir requires --receipt-dir', async () => {
  // 1) A-#11: Any unexpected file or subdirectory in reportDir fails closed exit 2 (UNEXPECTED_SINK_ENTRY) with published=false!
  const fxStray = makeFixture('w4-stray-sink');
  const m = fxStray.staged.manifest.files[0];
  const validRep = `checked: ${m.rel}\nnot checked: none\nSee \`${m.rel}:1\` (sha256=${m.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxStray.reportDir, 'slice-1.md'), validRep, 'utf8');
  writeFileSync(path.join(fxStray.reportDir, 'stray-note.txt'), 'stray\n', 'utf8');

  const onceStray = await watchDotBurst({
    manifestPath: fxStray.staged.manifestPath,
    reportDir: fxStray.reportDir,
    receiptDir: fxStray.receiptDir,
    verifiedDir: fxStray.verifiedDir,
    rootDir: fxStray.repo,
    once: true,
  });
  assert.equal(onceStray.exitCode, 2, JSON.stringify(onceStray));
  assert.equal(onceStray.reason, 'UNEXPECTED_SINK_ENTRY');
  assert.equal(onceStray.deliveryOk, false);
  assert.equal(onceStray.published, false);

  const fullStray = await watchDotBurst({
    manifestPath: fxStray.staged.manifestPath,
    reportDir: fxStray.reportDir,
    receiptDir: fxStray.receiptDir,
    verifiedDir: fxStray.verifiedDir,
    rootDir: fxStray.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(fullStray.exitCode, 2, JSON.stringify(fullStray));
  assert.equal(fullStray.reason, 'UNEXPECTED_SINK_ENTRY');
  assert.equal(fullStray.published, false);
  assert.equal(existsSync(path.join(fxStray.verifiedDir, 'slice-1.md')), false, 'No verified copy may be published when sink contains stray entries');

  // 2) A-O-07: --verified-dir publish mode without --receipt-dir fails closed exit 2 RECEIPT_DIR_REQUIRED!
  const fxNoRec = makeFixture('w4-no-receipt-dir');
  writeFileSync(path.join(fxNoRec.reportDir, 'slice-1.md'), validRep, 'utf8');
  const noRecRes = await watchDotBurst({
    manifestPath: fxNoRec.staged.manifestPath,
    reportDir: fxNoRec.reportDir,
    verifiedDir: fxNoRec.verifiedDir,
    rootDir: fxNoRec.repo,
    scanMs: 30,
    settleMs: 80,
    allowShortSettle: true,
    timeoutSec: 2,
  });
  assert.equal(noRecRes.exitCode, 2, JSON.stringify(noRecRes));
  assert.equal(noRecRes.reason, 'RECEIPT_DIR_REQUIRED');

  // 3) U-10: Restart reuse MUST check strictSchema, require --verified-dir, AND verify sink has zero unexpected files!
  const fxU10 = makeFixture('w4b-u10-restart-reuse');
  const mU10 = fxU10.staged.manifest.files[0];
  const nonStrictRep = `checked: ${mU10.rel}\nnot checked: none\nSee \`${mU10.rel}:1\` (sha256=${mU10.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxU10.reportDir, 'slice-1.md'), nonStrictRep, 'utf8');
  const u10Init = await watchDotBurst({
    manifestPath: fxU10.staged.manifestPath,
    reportDir: fxU10.reportDir,
    receiptDir: fxU10.receiptDir,
    verifiedDir: fxU10.verifiedDir,
    rootDir: fxU10.repo,
    strictSchema: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(u10Init.exitCode, 0, JSON.stringify(u10Init));
  assert.equal(u10Init.strictSchema, false);

  // 3a) Restarting with strictSchema: true against non-strict committed receipt MUST fail RECONCILE_REQUIRED!
  const u10Strict = await watchDotBurst({
    manifestPath: fxU10.staged.manifestPath,
    reportDir: fxU10.reportDir,
    receiptDir: fxU10.receiptDir,
    verifiedDir: fxU10.verifiedDir,
    rootDir: fxU10.repo,
    strictSchema: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(u10Strict.exitCode, 2, JSON.stringify(u10Strict));
  assert.equal(u10Strict.reason, 'RECONCILE_REQUIRED');

  // 3b) Restarting WITHOUT --verified-dir against committed receipt MUST fail RECONCILE_REQUIRED (no blind reuse)!
  const u10NoVer = await watchDotBurst({
    manifestPath: fxU10.staged.manifestPath,
    reportDir: fxU10.reportDir,
    receiptDir: fxU10.receiptDir,
    rootDir: fxU10.repo,
    strictSchema: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(u10NoVer.exitCode, 2, JSON.stringify(u10NoVer));
  assert.equal(u10NoVer.reason, 'RECONCILE_REQUIRED');

  // 3c) Adding an unexpected stray file to reportDir before restart MUST refuse reuse (exit 2)!
  writeFileSync(path.join(fxU10.reportDir, 'late-stray.txt'), 'stray\n', 'utf8');
  const u10Stray = await watchDotBurst({
    manifestPath: fxU10.staged.manifestPath,
    reportDir: fxU10.reportDir,
    receiptDir: fxU10.receiptDir,
    verifiedDir: fxU10.verifiedDir,
    rootDir: fxU10.repo,
    strictSchema: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(u10Stray.exitCode, 2, JSON.stringify(u10Stray));
  assert.ok(u10Stray.hardFailures.some((h) => h.reason === 'unexpected-sink-entry'), JSON.stringify(u10Stray.hardFailures));
});

test('Restart receipt reuse re-evaluates live --root read-only with cold/restart parity (unchanged, drift, missing, unreadable, unrooted)', async () => {
  const fx = makeFixture('restart-root-parity');
  const aMeta = fx.staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const aPath = path.join(fx.repo, 'src', 'a.mjs');
  const origA = readFileSync(aPath);
  const validRep = `checked: ${aMeta.rel}\nnot checked: none\nSee \`${aMeta.rel}:1\` (sha256=${aMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fx.reportDir, 'slice-1.md'), validRep, 'utf8');

  // 1) Initial fresh rooted commit.
  const coldClean = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldClean.exitCode, 0, JSON.stringify(coldClean));
  assert.equal(coldClean.reason, 'BATCH_VALID');
  assert.equal(coldClean.published, true);

  const receiptPath = path.join(fx.receiptDir, 'batch-receipt.json');
  const verifiedCopyPath = path.join(fx.verifiedDir, 'slice-1.md');
  const historicalReceiptBytes = readFileSync(receiptPath);
  const historicalVerifiedBytes = readFileSync(verifiedCopyPath);
  const historicalVerifiedAt = coldClean.verifiedAt;
  assert.equal(typeof historicalVerifiedAt, 'string');

  const assertHistoricalUntouched = (label) => {
    assert.deepEqual(readFileSync(receiptPath), historicalReceiptBytes, `${label}: historical batch-receipt.json must stay byte-identical`);
    assert.deepEqual(readFileSync(verifiedCopyPath), historicalVerifiedBytes, `${label}: historical verified copy must stay byte-identical`);
  };

  // Helper: cold rooted inspection on the exact same report bytes via separate fresh dirs.
  const runColdRooted = async (tag, { separateDrift = false } = {}) => watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: path.join(fx.base, 'cold-check', tag, 'receipts'),
    verifiedDir: path.join(fx.base, 'cold-check', tag, 'verified'),
    rootDir: fx.repo,
    separateDrift,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });

  // 2) Restart rooted with unchanged live workspace -> matches cold clean (exit 0).
  const restartClean = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(restartClean.exitCode, coldClean.exitCode, JSON.stringify(restartClean));
  assert.equal(restartClean.reason, coldClean.reason);
  assert.equal(restartClean.ok, true);
  assert.equal(restartClean.deliveryOk, true);
  assert.equal(restartClean.reusedVerifiedBatch, true);
  assert.equal(restartClean.verifiedAt, historicalVerifiedAt);
  assertHistoricalUntouched('restart-clean');

  // 3) Pure workspace drift: cold vs restart MUST agree both WITH and WITHOUT --separate-drift!
  writeFileSync(aPath, `${origA.toString('utf8')}export const drifted = 99;\n`, 'utf8');

  const coldDriftSep = await runColdRooted('drift-sep', { separateDrift: true });
  const restartDriftSep = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldDriftSep.exitCode, 3, JSON.stringify(coldDriftSep));
  assert.equal(restartDriftSep.exitCode, coldDriftSep.exitCode, `Restart rooted must detect live drift with --separate-drift: ${JSON.stringify(restartDriftSep)}`);
  assert.equal(restartDriftSep.reason, coldDriftSep.reason);
  assert.equal(restartDriftSep.ok, false);
  assert.equal(restartDriftSep.deliveryOk, false);
  assert.equal(restartDriftSep.reusedVerifiedBatch, true);
  assert.equal(restartDriftSep.verifiedAt, historicalVerifiedAt);
  assert.equal(restartDriftSep.batch?.driftOnly, true);
  assertHistoricalUntouched('restart-drift-sep');

  const coldDriftStrict = await runColdRooted('drift-strict', { separateDrift: false });
  const restartDriftStrict = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldDriftStrict.exitCode, 2, JSON.stringify(coldDriftStrict));
  assert.equal(coldDriftStrict.reason, 'STALE_OR_INCOMPLETE');
  assert.equal(restartDriftStrict.exitCode, coldDriftStrict.exitCode, JSON.stringify(restartDriftStrict));
  assert.equal(restartDriftStrict.reason, coldDriftStrict.reason);
  assert.equal(restartDriftStrict.ok, false);
  assert.equal(restartDriftStrict.reusedVerifiedBatch, true);
  assert.equal(restartDriftStrict.verifiedAt, historicalVerifiedAt);
  assertHistoricalUntouched('restart-drift-strict');

  // 4) Missing anchor file (ENOENT) in live workspace: cold vs restart MUST agree both with and without --separate-drift!
  rmSync(aPath, { force: true });
  const coldMissingSep = await runColdRooted('missing-sep', { separateDrift: true });
  const restartMissingSep = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldMissingSep.exitCode, 3, JSON.stringify(coldMissingSep));
  assert.equal(restartMissingSep.exitCode, coldMissingSep.exitCode, JSON.stringify(restartMissingSep));
  assert.equal(restartMissingSep.reason, coldMissingSep.reason);
  assert.equal(restartMissingSep.batch?.staleOrIncompleteAnchors?.[0]?.reason, 'missing-in-workspace');
  assert.equal(restartMissingSep.verifiedAt, historicalVerifiedAt);
  assertHistoricalUntouched('restart-missing-sep');

  const coldMissingStrict = await runColdRooted('missing-strict', { separateDrift: false });
  const restartMissingStrict = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldMissingStrict.exitCode, 2, JSON.stringify(coldMissingStrict));
  assert.equal(restartMissingStrict.exitCode, coldMissingStrict.exitCode, JSON.stringify(restartMissingStrict));
  assert.equal(restartMissingStrict.reason, coldMissingStrict.reason);
  assertHistoricalUntouched('restart-missing-strict');

  // 5) Unreadable / non-regular anchor in live workspace (directory replacing regular file & invalid UTF-8 bytes):
  // MUST fail exit 2 even with --separate-drift: true on BOTH cold and restart!
  mkdirSync(aPath, { recursive: true });
  const coldDirAnchor = await runColdRooted('dir-anchor', { separateDrift: true });
  const restartDirAnchor = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldDirAnchor.exitCode, 2, JSON.stringify(coldDirAnchor));
  assert.equal(coldDirAnchor.ok, false);
  assert.equal(coldDirAnchor.hardFailures?.some((h) => h.reason === 'workspace-not-regular-file'), true);
  assert.equal(coldDirAnchor.evidenceSummary?.rootEvidence, 'failed');
  assert.equal(restartDirAnchor.exitCode, coldDirAnchor.exitCode, JSON.stringify(restartDirAnchor));
  assert.equal(restartDirAnchor.reason, 'VERIFICATION_FAIL');
  assert.equal(restartDirAnchor.ok, false);
  assert.equal(restartDirAnchor.batch?.unverifiedOrOutOfRange?.some((u) => u.reason === 'workspace-not-regular-file'), true);
  assert.equal(restartDirAnchor.evidenceSummary?.rootEvidence, 'failed');
  assert.equal(restartDirAnchor.verifiedAt, historicalVerifiedAt);
  assertHistoricalUntouched('restart-dir-anchor');

  rmSync(aPath, { recursive: true, force: true });
  writeFileSync(aPath, Buffer.from([0xff, 0xfe, 0x00, 0x80]));
  const coldUnreadable = await runColdRooted('unreadable-anchor', { separateDrift: true });
  const restartUnreadable = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldUnreadable.exitCode, 2, JSON.stringify(coldUnreadable));
  assert.equal(coldUnreadable.ok, false);
  assert.equal(coldUnreadable.hardFailures?.some((h) => h.reason === 'workspace-unreadable'), true);
  assert.equal(coldUnreadable.evidenceSummary?.rootEvidence, 'failed');
  assert.equal(restartUnreadable.exitCode, coldUnreadable.exitCode, JSON.stringify(restartUnreadable));
  assert.equal(restartUnreadable.reason, 'VERIFICATION_FAIL');
  assert.equal(restartUnreadable.batch?.unverifiedOrOutOfRange?.some((u) => u.reason === 'workspace-unreadable'), true);
  assert.equal(restartUnreadable.evidenceSummary?.rootEvidence, 'failed');
  assertHistoricalUntouched('restart-unreadable-anchor');

  // 6) Unrooted restart reuse is explicitly artifact-only (does not evaluate broken live root).
  const restartUnrooted = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(restartUnrooted.exitCode, 0, JSON.stringify(restartUnrooted));
  assert.equal(restartUnrooted.reason, 'BATCH_VALID');
  assert.equal(restartUnrooted.reusedVerifiedBatch, true);
  assert.equal(restartUnrooted.verifiedAt, historicalVerifiedAt);
  assertHistoricalUntouched('restart-unrooted');

  // 7) Mutable sink edit after commit MUST NOT corrupt rooted restart evaluation (evaluates verified copies, not sink!).
  writeFileSync(aPath, origA);
  writeFileSync(path.join(fx.reportDir, 'slice-1.md'), 'TAMPERED SINK COPY WITHOUT SENTINEL\n', 'utf8');
  const restartAgainstVerified = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(restartAgainstVerified.exitCode, 0, JSON.stringify(restartAgainstVerified));
  assert.equal(restartAgainstVerified.reusedVerifiedBatch, true);
  assertHistoricalUntouched('restart-verified-not-sink');
});

test('Compact host-derived evidenceSummary distinguishes fresh rooted, unrooted, inspect-only, zero-anchor, drifted/failed, and reused/legacy states', async () => {
  const fx = makeFixture('evidence-summary-rooted');
  const aMeta = fx.staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const aPath = path.join(fx.repo, 'src', 'a.mjs');
  const origA = readFileSync(aPath);
  const validRep = `checked: ${aMeta.rel}\nnot checked: none\nSee \`${aMeta.rel}:1\` (sha256=${aMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fx.reportDir, 'slice-1.md'), validRep, 'utf8');

  const freshRooted = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(freshRooted.exitCode, 0, JSON.stringify(freshRooted));
  assert.equal(freshRooted.evidenceSummary?.checker, 'local-host');
  assert.equal(freshRooted.evidenceSummary?.artifactBasis, 'settled-verified-copy');
  assert.equal(freshRooted.evidenceSummary?.rootEvidence, 'cited-anchors-checked');
  assert.equal(typeof freshRooted.evidenceSummary?.observedAt, 'string');

  const reuseRootedClean = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseRootedClean.exitCode, 0);
  assert.equal(reuseRootedClean.evidenceSummary?.checker, 'local-host');
  assert.equal(reuseRootedClean.evidenceSummary?.artifactBasis, 'reused-verified-copy');
  assert.equal(reuseRootedClean.evidenceSummary?.rootEvidence, 'cited-anchors-checked');

  const reuseUnrootedFromRooted = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseUnrootedFromRooted.exitCode, 0);
  assert.equal(reuseUnrootedFromRooted.evidenceSummary?.artifactBasis, 'reused-verified-copy');
  assert.equal(reuseUnrootedFromRooted.evidenceSummary?.rootEvidence, 'historical-only');

  writeFileSync(aPath, `${origA.toString('utf8')}// drift\n`, 'utf8');
  const reuseDrifted = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseDrifted.exitCode, 3);
  assert.equal(reuseDrifted.evidenceSummary?.artifactBasis, 'reused-verified-copy');
  assert.equal(reuseDrifted.evidenceSummary?.rootEvidence, 'drifted');

  rmSync(aPath, { force: true });
  mkdirSync(aPath, { recursive: true });
  const reuseFailedRoot = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    rootDir: fx.repo,
    separateDrift: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseFailedRoot.exitCode, 2);
  assert.equal(reuseFailedRoot.evidenceSummary?.artifactBasis, 'reused-verified-copy');
  assert.equal(reuseFailedRoot.evidenceSummary?.rootEvidence, 'failed');

  // Legacy receipt without evidenceSummary -> unrooted restart reports rootEvidence='not-recorded' (never fresh!).
  const receiptPath = path.join(fx.receiptDir, 'batch-receipt.json');
  const legacyObj = JSON.parse(readFileSync(receiptPath, 'utf8'));
  delete legacyObj.evidenceSummary;
  writeFileSync(receiptPath, `${JSON.stringify(legacyObj, null, 2)}\n`, 'utf8');
  const reuseLegacy = await watchDotBurst({
    manifestPath: fx.staged.manifestPath,
    reportDir: fx.reportDir,
    receiptDir: fx.receiptDir,
    verifiedDir: fx.verifiedDir,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseLegacy.exitCode, 0);
  assert.equal(reuseLegacy.evidenceSummary?.artifactBasis, 'reused-verified-copy');
  assert.equal(reuseLegacy.evidenceSummary?.rootEvidence, 'not-recorded');

  // Distinguish inspect-only (--once), fresh unrooted, and 0-anchor design-md rooted ('not-observed').
  const fxDesign = makeFixture('evidence-summary-design', { contract: 'design-md' });
  const designRep = `checked: spec\nnot checked: runtime\n\n# Architecture Note\nNo file anchors cited.\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxDesign.reportDir, 'slice-1.md'), designRep, 'utf8');

  const onceNoRoot = await watchDotBurst({
    manifestPath: fxDesign.staged.manifestPath,
    reportDir: fxDesign.reportDir,
    contract: 'design-md',
    once: true,
  });
  assert.equal(onceNoRoot.exitCode, 0);
  assert.equal(onceNoRoot.evidenceSummary?.artifactBasis, 'inspected-only');
  assert.equal(onceNoRoot.evidenceSummary?.rootEvidence, 'not-requested');

  const onceRootZeroAnchors = await watchDotBurst({
    manifestPath: fxDesign.staged.manifestPath,
    reportDir: fxDesign.reportDir,
    rootDir: fxDesign.repo,
    contract: 'design-md',
    once: true,
  });
  assert.equal(onceRootZeroAnchors.exitCode, 0);
  assert.equal(onceRootZeroAnchors.evidenceSummary?.artifactBasis, 'inspected-only');
  assert.equal(onceRootZeroAnchors.evidenceSummary?.rootEvidence, 'not-observed');

  const freshUnrooted = await watchDotBurst({
    manifestPath: fxDesign.staged.manifestPath,
    reportDir: fxDesign.reportDir,
    receiptDir: fxDesign.receiptDir,
    verifiedDir: fxDesign.verifiedDir,
    contract: 'design-md',
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(freshUnrooted.exitCode, 0);
  assert.equal(freshUnrooted.evidenceSummary?.artifactBasis, 'settled-verified-copy');
  assert.equal(freshUnrooted.evidenceSummary?.rootEvidence, 'not-requested');

  const reuseUnrooted = await watchDotBurst({
    manifestPath: fxDesign.staged.manifestPath,
    reportDir: fxDesign.reportDir,
    receiptDir: fxDesign.receiptDir,
    verifiedDir: fxDesign.verifiedDir,
    contract: 'design-md',
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseUnrooted.exitCode, 0);
  assert.equal(reuseUnrooted.evidenceSummary?.artifactBasis, 'reused-verified-copy');
  assert.equal(reuseUnrooted.evidenceSummary?.rootEvidence, 'not-requested');
});

test('Restart reuse enforces allowCrlf policy parity on unrooted & legacy receipts without mutating batch-receipt.json', async () => {
  // 1) CRLF report published with allowCrlf=true: cold vs unrooted/rooted restart MUST agree under allowCrlf=false and legacy receipt!
  const fxCrlf = makeFixture('restart-allow-crlf');
  const aMeta = fxCrlf.staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const crlfRep = [
    `checked: ${aMeta.rel}`,
    'not checked: none',
    `See \`${aMeta.rel}:1\` (sha256=${aMeta.sha256Short}).`,
    END_OF_REPORT_MARKER,
    '',
  ].join('\r\n');
  writeFileSync(path.join(fxCrlf.reportDir, 'slice-1.md'), crlfRep, 'utf8');

  const firstAllowCrlf = await watchDotBurst({
    manifestPath: fxCrlf.staged.manifestPath,
    reportDir: fxCrlf.reportDir,
    receiptDir: fxCrlf.receiptDir,
    verifiedDir: fxCrlf.verifiedDir,
    rootDir: fxCrlf.repo,
    allowCrlf: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(firstAllowCrlf.exitCode, 0, JSON.stringify(firstAllowCrlf));
  assert.equal(firstAllowCrlf.allowCrlf, true);

  const crlfReceiptPath = path.join(fxCrlf.receiptDir, 'batch-receipt.json');
  const crlfReceiptOrigBytes = readFileSync(crlfReceiptPath);
  const crlfReceiptJson = JSON.parse(crlfReceiptOrigBytes.toString('utf8'));
  assert.equal(crlfReceiptJson.allowCrlf, true, 'batch-receipt.json must record normalized allowCrlf boolean');

  // Cold strict-LF run on same CRLF bytes -> exit 2 HYGIENE_OR_CONTRACT_FAIL (crlf-not-allowed).
  const coldStrictLf = await watchDotBurst({
    manifestPath: fxCrlf.staged.manifestPath,
    reportDir: fxCrlf.reportDir,
    receiptDir: path.join(fxCrlf.base, 'cold-strict', 'receipts'),
    verifiedDir: path.join(fxCrlf.base, 'cold-strict', 'verified'),
    allowCrlf: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(coldStrictLf.exitCode, 2, JSON.stringify(coldStrictLf));
  assert.equal(coldStrictLf.reason, 'HYGIENE_OR_CONTRACT_FAIL');

  // Unrooted restart with allowCrlf=true -> compatible reuse (exit 0).
  const reuseAllowCrlf = await watchDotBurst({
    manifestPath: fxCrlf.staged.manifestPath,
    reportDir: fxCrlf.reportDir,
    receiptDir: fxCrlf.receiptDir,
    verifiedDir: fxCrlf.verifiedDir,
    allowCrlf: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(reuseAllowCrlf.exitCode, 0, JSON.stringify(reuseAllowCrlf));
  assert.equal(reuseAllowCrlf.reusedVerifiedBatch, true);
  assert.deepEqual(readFileSync(crlfReceiptPath), crlfReceiptOrigBytes);

  // Unrooted restart with allowCrlf=false -> MUST re-validate verified copy read-only and reject CRLF identically to cold!
  const unrootedStrictLf = await watchDotBurst({
    manifestPath: fxCrlf.staged.manifestPath,
    reportDir: fxCrlf.reportDir,
    receiptDir: fxCrlf.receiptDir,
    verifiedDir: fxCrlf.verifiedDir,
    allowCrlf: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(unrootedStrictLf.exitCode, coldStrictLf.exitCode, `Unrooted strict-LF restart must match cold: ${JSON.stringify(unrootedStrictLf)}`);
  assert.equal(unrootedStrictLf.reason, 'HYGIENE_OR_CONTRACT_FAIL');
  assert.equal(unrootedStrictLf.ok, false);
  assert.equal(unrootedStrictLf.reusedVerifiedBatch, true);
  assert.equal(unrootedStrictLf.hardFailures?.some((h) => h.reason === 'crlf-not-allowed'), true, JSON.stringify(unrootedStrictLf.hardFailures));
  assert.deepEqual(readFileSync(crlfReceiptPath), crlfReceiptOrigBytes, 'Historical batch-receipt.json must not be mutated on policy re-evaluation');

  // Legacy receipt (allowCrlf omitted) with CRLF verified copy -> unrooted strict-LF restart MUST still reject CRLF!
  const legacyCrlfReceipt = structuredClone(crlfReceiptJson);
  delete legacyCrlfReceipt.allowCrlf;
  const legacyBytes = Buffer.from(`${JSON.stringify(legacyCrlfReceipt, null, 2)}\n`, 'utf8');
  writeFileSync(crlfReceiptPath, legacyBytes);
  const legacyUnrootedStrictLf = await watchDotBurst({
    manifestPath: fxCrlf.staged.manifestPath,
    reportDir: fxCrlf.reportDir,
    receiptDir: fxCrlf.receiptDir,
    verifiedDir: fxCrlf.verifiedDir,
    allowCrlf: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(legacyUnrootedStrictLf.exitCode, 2, JSON.stringify(legacyUnrootedStrictLf));
  assert.equal(legacyUnrootedStrictLf.reason, 'HYGIENE_OR_CONTRACT_FAIL');
  assert.equal(legacyUnrootedStrictLf.hardFailures?.some((h) => h.reason === 'crlf-not-allowed'), true);
  assert.deepEqual(readFileSync(crlfReceiptPath), legacyBytes, 'Legacy batch-receipt.json must stay immutable');

  // LF-only report published with allowCrlf=true: unrooted restart with allowCrlf=false re-validates read-only and PASSES (matches cold)!
  const fxLf = makeFixture('restart-lf-tighten');
  const lfMeta = fxLf.staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const lfRep = `checked: ${lfMeta.rel}\nnot checked: none\nSee \`${lfMeta.rel}:1\` (sha256=${lfMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxLf.reportDir, 'slice-1.md'), lfRep, 'utf8');
  const lfInit = await watchDotBurst({
    manifestPath: fxLf.staged.manifestPath,
    reportDir: fxLf.reportDir,
    receiptDir: fxLf.receiptDir,
    verifiedDir: fxLf.verifiedDir,
    allowCrlf: true,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(lfInit.exitCode, 0, JSON.stringify(lfInit));
  assert.equal(lfInit.allowCrlf, true);
  const lfReceiptPath = path.join(fxLf.receiptDir, 'batch-receipt.json');
  const lfReceiptOrig = readFileSync(lfReceiptPath);

  const lfTightenRestart = await watchDotBurst({
    manifestPath: fxLf.staged.manifestPath,
    reportDir: fxLf.reportDir,
    receiptDir: fxLf.receiptDir,
    verifiedDir: fxLf.verifiedDir,
    allowCrlf: false,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(lfTightenRestart.exitCode, 0, JSON.stringify(lfTightenRestart));
  assert.equal(lfTightenRestart.reason, 'BATCH_VALID');
  assert.equal(lfTightenRestart.reusedVerifiedBatch, true);
  assert.equal(lfTightenRestart.allowCrlf, false);
  assert.deepEqual(readFileSync(lfReceiptPath), lfReceiptOrig);
});

test('Restart reuse enforces exact 1-to-1 sliceDigests keys and rejects extra rogue keys', async () => {
  const fxExtra = makeFixture('restart-extra-slice-digest');
  const exMeta = fxExtra.staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const exRep = `checked: ${exMeta.rel}\nnot checked: none\nSee \`${exMeta.rel}:1\` (sha256=${exMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxExtra.reportDir, 'slice-1.md'), exRep, 'utf8');
  const exInit = await watchDotBurst({
    manifestPath: fxExtra.staged.manifestPath,
    reportDir: fxExtra.reportDir,
    receiptDir: fxExtra.receiptDir,
    verifiedDir: fxExtra.verifiedDir,
    rootDir: fxExtra.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(exInit.exitCode, 0, JSON.stringify(exInit));
  const exReceiptPath = path.join(fxExtra.receiptDir, 'batch-receipt.json');
  const exReceiptObj = JSON.parse(readFileSync(exReceiptPath, 'utf8'));
  const rogueReceiptObj = structuredClone(exReceiptObj);
  rogueReceiptObj.sliceDigests['injected-rogue.md'] = 'f'.repeat(64);
  writeFileSync(exReceiptPath, `${JSON.stringify(rogueReceiptObj, null, 2)}\n`, 'utf8');

  for (const rootOpt of [null, fxExtra.repo]) {
    const rogueRes = await watchDotBurst({
      manifestPath: fxExtra.staged.manifestPath,
      reportDir: fxExtra.reportDir,
      receiptDir: fxExtra.receiptDir,
      verifiedDir: fxExtra.verifiedDir,
      rootDir: rootOpt,
      scanMs: 25,
      settleMs: 50,
      allowShortSettle: true,
      timeoutSec: 5,
    });
    assert.equal(rogueRes.exitCode, 2, `Extra sliceDigests key must fail closed (root=${Boolean(rootOpt)}): ${JSON.stringify(rogueRes)}`);
    assert.equal(rogueRes.reason, 'RECONCILE_REQUIRED');
    assert.equal(rogueRes.hardFailures?.some((h) => h.file === 'injected-rogue.md' && h.reason === 'reconcile-required'), true, JSON.stringify(rogueRes.hardFailures));
  }
});

test('Restart reuse never flattens non-clean historical evidenceSummary into not-requested when unrooted', async () => {
  const fxEv = makeFixture('restart-nonclean-evidence');
  const evMeta = fxEv.staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const evRep = `checked: ${evMeta.rel}\nnot checked: none\nSee \`${evMeta.rel}:1\` (sha256=${evMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxEv.reportDir, 'slice-1.md'), evRep, 'utf8');
  const evInit = await watchDotBurst({
    manifestPath: fxEv.staged.manifestPath,
    reportDir: fxEv.reportDir,
    receiptDir: fxEv.receiptDir,
    verifiedDir: fxEv.verifiedDir,
    rootDir: fxEv.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(evInit.exitCode, 0, JSON.stringify(evInit));
  const evReceiptPath = path.join(fxEv.receiptDir, 'batch-receipt.json');
  const evReceiptObj = JSON.parse(readFileSync(evReceiptPath, 'utf8'));

  for (const priorStatus of ['drifted', 'failed', 'not-observed']) {
    const modEvReceipt = structuredClone(evReceiptObj);
    modEvReceipt.evidenceSummary = {
      checker: 'local-host',
      artifactBasis: 'settled-verified-copy',
      rootEvidence: priorStatus,
      observedAt: new Date().toISOString(),
    };
    const modBytes = Buffer.from(`${JSON.stringify(modEvReceipt, null, 2)}\n`, 'utf8');
    writeFileSync(evReceiptPath, modBytes);
    const unrootedNonClean = await watchDotBurst({
      manifestPath: fxEv.staged.manifestPath,
      reportDir: fxEv.reportDir,
      receiptDir: fxEv.receiptDir,
      verifiedDir: fxEv.verifiedDir,
      rootDir: null,
      scanMs: 25,
      settleMs: 50,
      allowShortSettle: true,
      timeoutSec: 5,
    });
    assert.equal(unrootedNonClean.exitCode, 0, JSON.stringify(unrootedNonClean));
    assert.equal(unrootedNonClean.evidenceSummary?.artifactBasis, 'reused-verified-copy');
    assert.equal(unrootedNonClean.evidenceSummary?.rootEvidence, 'historical-artifact-only', `prior=${priorStatus} must not flatten to not-requested`);
    assert.equal(unrootedNonClean.evidenceSummary?.historicalRootEvidence, priorStatus);
    assert.deepEqual(readFileSync(evReceiptPath), modBytes);
  }
});
