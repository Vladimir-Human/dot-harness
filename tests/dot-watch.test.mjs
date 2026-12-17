// START_MODULE_CONTRACT
// PURPOSE: Automated unit, portability, and adversarial verification suite for scripts/dot-watch.mjs.
// SCOPE: Clean arrival with zero sink sidecars & exclusive verified copy, mutual disjointness of --receipt-dir and --verified-dir, --expected-manifest-sha256 pinning, publish-mode >=3000ms settle guard, non-publishing --once inspection, unified terminal exit 2 revocation on final-batch mutation (valid A -> mutated valid B), portable OS file-lock test (pwsh -> powershell.exe fallback on Win32), hard hygiene rejections (BOM/CR/CRLF/NUL/UTF-8/stray-post-sentinel/hardlink/>cap), --separate-drift (exit 3 vs exit 2), design-md & heal-v2 contracts, and structured JSON errors on all exits.
// DEPENDS: node:test, node:assert/strict, node:child_process, node:fs, node:os, node:path, ../scripts/stage-dot-pack.mjs, ../scripts/triage-dot-output.mjs, ../scripts/dot-watch.mjs.
// LINKS: ../scripts/dot-watch.mjs; ../scripts/triage-dot-output.mjs; ../scripts/stage-dot-pack.mjs.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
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
  writeFileSync(path.join(fx.reportDir, 'stray-note.txt'), 'unexpected stray file\n', 'utf8');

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
  assert.deepEqual(res.unexpectedFiles, ['stray-note.txt']);
  assert.deepEqual(readdirSync(fx.reportDir).sort(), ['slice-1.md', 'stray-note.txt']);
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
  assert.ok(rerunRes.hardFailures.some((h) => h.reason === 'verified-copy-already-exists'));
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

  assert.equal(sawVerifiedBeforeMutate, true, 'Verified copy must exist before final-batch mutation');
  assert.equal(res.exitCode, 2, `Final-batch mutation MUST terminate exit 2 (never reschedule or exit 4), got ${JSON.stringify(res)}`);
  assert.equal(res.reason, 'SLICE_MUTATED_DURING_BATCH');
  assert.equal(existsSync(path.join(fx.verifiedDir, 'slice-1.md')), false, 'Stale verified copy MUST be unlinked');
  const sliceReceipt = JSON.parse(readFileSync(path.join(fx.receiptDir, 'slice-slice-1.md.json'), 'utf8'));
  assert.equal(sliceReceipt.result, 'REVOKED_MUTATED');
  const batchReceipt = JSON.parse(readFileSync(path.join(fx.receiptDir, 'batch-receipt.json'), 'utf8'));
  assert.equal(batchReceipt.exitCode, 2);
  assert.equal(batchReceipt.reason, 'SLICE_MUTATED_DURING_BATCH');

  // Deleting the verified copy externally before final batch commit MUST fail closed exit 2 (VERIFIED_COPY_TAMPERED)!
  const fxDel = makeFixture('verified-copy-deleted');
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
      rmSync(path.join(verifiedDir, 'slice-1.md'), { force: true });
    },
  });
  assert.equal(delRes.exitCode, 2);
  assert.equal(delRes.reason, 'VERIFIED_COPY_TAMPERED');

  // Late terminal batch receipt write failure (injected AFTER verified copy is written!) MUST revoke verified copy (published=false, exitCode=2)!
  const fxBadRec = makeFixture('receipt-write-fail-revokes');
  const bm = fxBadRec.staged.manifest.files[0];
  const badRecBody = `checked: ${bm.rel}\nnot checked: none\nSee \`${bm.rel}:1\` (sha256=${bm.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(fxBadRec.reportDir, 'slice-1.md'), badRecBody, 'utf8');
  let sawVerifiedBeforeReceiptFail = false;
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
      sawVerifiedBeforeReceiptFail = existsSync(vPath) && readFileSync(vPath, 'utf8') === badRecBody;
      mkdirSync(path.join(fxBadRec.receiptDir, 'batch-receipt.json'), { recursive: true });
    },
  });
  assert.equal(sawVerifiedBeforeReceiptFail, true, 'Verified copy must have been published before late terminal receipt write failure');
  assert.equal(badRecRes.exitCode, 2);
  assert.equal(badRecRes.published, false);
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

  // 2b. Transient lock on an ALREADY-PUBLISHED slice (in a 2-slice batch) suspends readiness and resumes cleanly without false REVOKED_MUTATED!
  const fxPubLock = makeFixture('published-slice-transient-lock', { slices: 2 });
  const pm0 = fxPubLock.staged.manifest.files[0];
  const pm1 = fxPubLock.staged.manifest.files[1];
  writeFileSync(path.join(fxPubLock.reportDir, 'slice-1.md'), `checked: ${pm0.rel}\nnot checked: none\nSee \`${pm0.rel}:1\` (sha256=${pm0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`, 'utf8');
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
      if (fileName === 'slice-1.md' && existsSync(path.join(fxPubLock.verifiedDir, 'slice-1.md')) && !slice1LockInjected) {
        slice1LockInjected = true;
        return {
          file: fileName, present: true, complete: false, truncated: true, partial: true,
          transientLock: true, transientWrite: false, lockCode: 'EBUSY',
          malformedReason: 'file-locked', hygieneErrors: [{ file: fileName, reason: 'file-locked', detail: 'Transient EBUSY on published slice' }],
          contractErrors: [], findingsCount: 0, validFindingsCount: 0, unsatBlocks: [], hasUnsatOrConflict: false, evaluated: [],
        };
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
