#!/usr/bin/env node
// START_MODULE_CONTRACT
// PURPOSE: Hybrid fs.watch + periodic timer local arrival watcher and byte-stability verifier for file-based review bursts.
// SCOPE: Strictly read-only on --report-dir (zero sidecars written in sink dir); writes exclusive verified copies and JSON receipts ONLY inside disjoint --verified-dir and --receipt-dir (both disjoint from each other, --report-dir, and --root); enforces open-handle O_NOFOLLOW + nlink===1n, >=3000ms (dev,ino,size,sha256) quiescence in publish mode, terminal exit 2 on any post-ready/final-batch mutation, optional --expected-manifest-sha256 pinning, strict --once inspection, and unified exit codes (0..4).
// DEPENDS: Node.js built-ins; ../lib/paths.mjs; ../lib/node-version.mjs; ./stage-dot-pack.mjs; ./triage-dot-output.mjs.
// LINKS: ../skills/dot-harness/SKILL.md; stage-dot-pack.mjs; triage-dot-output.mjs; dot-queue.mjs.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// validateControlSubdir: Validate control-plane directory via shared lib/paths.mjs (macOS firm-link safe, no symlinks/junctions) and enforce disjointness from all forbidden roots.
// writeExclusiveVerifiedBuffer / atomicWriteJson: Write verified copies exclusively (wx, 0700/0600 on POSIX, refusing silent overwrite) and receipts atomically.
// watchDotBurst: Hybrid fs.watch + periodic timer loop enforcing settle quiescence, terminal revocation on mutation, bounded transient lock retries, stray-file inventory, and structured results.
// parseArgs / runCli: CLI interface (--manifest, --expected-manifest-sha256, --report-dir, --receipt-dir, --verified-dir, --root, --contract, --scan-ms, --settle-ms, --soft-stall-sec, --partial-stall-sec, --timeout-sec, --separate-drift, --once, --json).
// END_MODULE_MAP

import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  watch,
  writeFileSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkNodeVersion } from '../lib/node-version.mjs';
import { inspectNoReparsePath, isWithinRoot, pathKey, realPathNative } from '../lib/paths.mjs';
import { VALID_CONTRACTS, sha256Buf } from './stage-dot-pack.mjs';
import {
  MAX_REPORT_FILE_BYTES,
  buildEvidenceSummary,
  evaluateRootEvidenceFromTriage,
  getAllowedSliceFiles,
  inspectReportDir,
  readBoundedRegularFile,
  readBoundedUtf8RegularFile,
  triageDotReportDir,
  validateExpectedOutputs,
  verifySliceFileHandle,
} from './triage-dot-output.mjs';

export const VALIDATOR_VERSION = 'v1';
export const MIN_PUBLISH_SETTLE_MS = 3000;
const MAX_TIMER_MS = 2_147_483_647;
const DEFAULT_MAX_LOCK_WAIT_MS = 5000;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const O_NOFOLLOW_FLAG = typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
const O_NONBLOCK_FLAG = typeof fsConstants.O_NONBLOCK === 'number' ? fsConstants.O_NONBLOCK : 0;
const clampTimerMs = (ms, minMs = 10) => Math.min(MAX_TIMER_MS, Math.max(minMs, Math.floor(Number.isFinite(ms) ? ms : minMs)));
const IN_PROCESS_WATCH_LOCKS = new Set();

export function classifyBatchDisposition(batch, { separateDrift = false } = {}) {
  if (batch.hasHardFailures) {
    return { exitCode: 2, reason: 'HYGIENE_OR_CONTRACT_FAIL' };
  }
  if (batch.missingOutputs.length > 0 || batch.truncated || batch.unverifiedOrOutOfRange.length > 0) {
    return { exitCode: 2, reason: 'VERIFICATION_FAIL' };
  }
  if (batch.hasUnsatOrConflict) {
    return { exitCode: 2, reason: 'UNSAT_OR_CONFLICT' };
  }
  if (batch.staleOrIncompleteAnchors.length > 0) {
    if (separateDrift && batch.driftOnly) {
      return { exitCode: 3, reason: 'DRIFT_ONLY' };
    }
    return { exitCode: 2, reason: 'STALE_OR_INCOMPLETE' };
  }
  return { exitCode: 0, reason: 'BATCH_VALID' };
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === 'EPERM');
  }
}

function acquireWatchLock(lockDir, { attemptId = null, manifestSha256 = null } = {}) {
  ensurePrivateDir(lockDir);
  const lockPath = path.join(lockDir, '.watch.lock');
  const lockKey = pathKey(lockPath);
  if (IN_PROCESS_WATCH_LOCKS.has(lockKey)) {
    return {
      ok: false,
      reason: 'WATCH_BUSY',
      detail: 'Another active watcher in this process holds .watch.lock in --receipt-dir',
    };
  }
  const token = randomBytes(12).toString('hex');
  const payload = Buffer.from(
    `${JSON.stringify({ pid: process.pid, token, attemptId, manifestSha256, createdAt: new Date().toISOString() })}\n`,
    'utf8',
  );

  for (let attempt = 0; attempt < 2; attempt += 1) {
    let fd = null;
    try {
      fd = openSync(lockPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | O_NOFOLLOW_FLAG, 0o600);
      let offset = 0;
      while (offset < payload.length) {
        const n = writeSync(fd, payload, offset, payload.length - offset);
        if (n <= 0) throw new Error('Short write on .watch.lock');
        offset += n;
      }
      const lockStat = fstatSync(fd, { bigint: true });
      const fdToClose = fd;
      fd = null;
      closeSync(fdToClose);
      IN_PROCESS_WATCH_LOCKS.add(lockKey);
      let released = false;
      return {
        ok: true,
        lockPath,
        release() {
          if (released) return;
          released = true;
          IN_PROCESS_WATCH_LOCKS.delete(lockKey);
          try {
            const curSt = lstatSync(lockPath, { bigint: true });
            if (curSt.dev === lockStat.dev && curSt.ino === lockStat.ino) {
              unlinkSync(lockPath);
            }
          } catch { /* already removed */ }
        },
      };
    } catch (err) {
      if (fd !== null) {
        try { closeSync(fd); } catch { /* ignore */ }
      }
      if (!err || err.code !== 'EEXIST') {
        return {
          ok: false,
          reason: 'WATCH_BUSY',
          detail: `Failed acquiring .watch.lock (${err?.code || err?.message || 'IO_ERROR'})`,
        };
      }
      // Inspect existing .watch.lock safely; reclaim ONLY if owner PID is confirmed dead!
      let reclaimed = false;
      try {
        const lst = lstatSync(lockPath, { bigint: true });
        if (!lst.isSymbolicLink() && lst.isFile() && lst.size <= 16384n) {
          const raw = readBoundedUtf8RegularFile(lockPath, { maxBytes: 16384, label: '.watch.lock', allowSymlink: false }).text;
          const parsed = JSON.parse(raw);
          const ownerPid = Number(parsed?.pid);
          if (Number.isInteger(ownerPid) && ownerPid > 0 && ownerPid !== process.pid && !isPidAlive(ownerPid)) {
            const reSt = lstatSync(lockPath, { bigint: true });
            if (reSt.dev === lst.dev && reSt.ino === lst.ino) {
              unlinkSync(lockPath);
              reclaimed = true;
            }
          }
        }
      } catch {
        reclaimed = false;
      }
      if (!reclaimed) {
        return {
          ok: false,
          reason: 'WATCH_BUSY',
          detail: 'Another active dot-watch process holds .watch.lock in --receipt-dir',
        };
      }
    }
  }
  return {
    ok: false,
    reason: 'WATCH_BUSY',
    detail: 'Unable to acquire exclusive .watch.lock in --receipt-dir',
  };
}

const IMMEDIATE_HARD_REASONS = new Set([
  'reparse-point',
  'hardlink-refused',
  'oversized-report',
  'not-regular-file',
  'utf8-bom',
  'null-byte',
  'bare-cr',
  'crlf-not-allowed',
  'invalid-utf8',
  'toctou-mutated',
  'unreadable-report',
]);

const DEFERRABLE_CONTRACT_REASONS = new Set([
  'missing-sha256',
  'file-not-in-manifest',
  'line-out-of-range',
  'missing-line-number',
  'sha256-mismatch',
  'sha256-invalid-length',
  'conflicting-sha256',
  'out-of-slice-citation',
  'unverified-citation',
  'invalid-finding-schema',
  'malformed-findings-json',
  'missing-findings-payload',
  'missing-structured-findings',
  'missing-checked-header',
  'missing-slices-completed',
  'heal-contract-invalid',
  'duplicate-slice-coverage',
  'slice-coverage-mismatch',
  'stale-or-incomplete-anchor',
]);

// START_BLOCK_CONTROL_DIR_AND_ATOMIC_WRITE
function validateControlSubdir(rawDir, label, forbiddenRoots) {
  const checked = inspectNoReparsePath(rawDir, {
    label,
    allowMissingTail: true,
    allowTilde: false,
    checkPortableSegments: false,
    expectKind: 'dir',
  });
  if (!checked.ok) {
    const reasonMap = {
      'reparse-point': 'reparse-point',
      'not-a-directory': 'not-a-directory',
      'invalid-path': 'invalid-control-dir',
      'unreadable-path': 'invalid-control-dir',
    };
    return { ok: false, reason: reasonMap[checked.reason] || 'invalid-control-dir', detail: checked.detail };
  }
  const canonicalDir = checked.canonicalPath;

  for (const fr of forbiddenRoots) {
    if (!fr) continue;
    if (isWithinRoot(canonicalDir, fr) || isWithinRoot(fr, canonicalDir)) {
      return {
        ok: false,
        reason: 'control-dir-overlap',
        detail: `Refused ${label} overlapping forbidden root (control dirs must be mutually disjoint from sink, repo, and each other)`,
      };
    }
  }

  return { ok: true, canonicalDir };
}

function ensurePrivateDir(dirPath) {
  mkdirSync(dirPath, { recursive: true, mode: 0o700 });
}

function writeExclusiveVerifiedBuffer(destDir, fileName, buf) {
  ensurePrivateDir(destDir);
  const target = path.join(destDir, fileName);
  // Exclusive create (O_CREAT|O_EXCL) guarantees an existing verified copy is never silently overwritten,
  // and cleans up only a newly created file if a partial write or close fails.
  let fd = null;
  let createdByUs = false;
  let createdStat = null;
  try {
    const flags = fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY;
    fd = openSync(target, flags, 0o600);
    createdByUs = true;
    createdStat = fstatSync(fd, { bigint: true });
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) throw new Error('Short write while writing verified copy');
      offset += written;
    }
    createdStat = fstatSync(fd, { bigint: true });
    const fdToClose = fd;
    fd = null;
    closeSync(fdToClose);
    return { target, stat: createdStat };
  } catch (err) {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
    if (createdByUs) {
      try { unlinkSync(target); } catch { /* ignore */ }
    }
    throw err;
  }
}

function atomicWriteBuffer(destDir, fileName, buf) {
  ensurePrivateDir(destDir);
  const target = path.join(destDir, fileName);
  const tmp = path.join(destDir, `.tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
  try {
    writeFileSync(tmp, buf, { flag: 'wx', mode: 0o600 });
    renameSync(tmp, target);
  } catch (err) {
    try { if (existsSync(tmp)) unlinkSync(tmp); } catch { /* ignore cleanup failure */ }
    throw err;
  }
  return target;
}

function mergeUniqueErrors(...lists) {
  const out = [];
  const seen = new Set();
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (!item) continue;
      const key = `${item.file || ''}|${item.reason || ''}|${item.detail || ''}`;
      if (!seen.has(key)) {
        seen.add(key);
        out.push(item);
      }
    }
  }
  return out;
}

function atomicWriteJson(destDir, fileName, obj) {
  return atomicWriteBuffer(destDir, fileName, Buffer.from(`${JSON.stringify(obj, null, 2)}\n`, 'utf8'));
}
// END_BLOCK_CONTROL_DIR_AND_ATOMIC_WRITE

// START_BLOCK_WATCH_ENGINE
export async function watchDotBurst({
  manifestPath,
  expectedManifestSha256 = null,
  reportDir,
  receiptDir = null,
  verifiedDir = null,
  rootDir = null,
  contract = null,
  scanMs = 5000,
  settleMs = 3000,
  softStallSec = 360,
  partialStallSec = 300,
  timeoutSec = 720,
  maxLockWaitMs = DEFAULT_MAX_LOCK_WAIT_MS,
  separateDrift = false,
  allowCrlf = false,
  strictSchema = false,
  waitAll = false,
  once = false,
  allowShortSettle = false,
  maxFileBytes = MAX_REPORT_FILE_BYTES,
  onSoftStall = null,
  onBeforeFinalBatch = null,
  sliceVerifier = verifySliceFileHandle,
}) {
  const manifestRead = readBoundedUtf8RegularFile(manifestPath, {
    maxBytes: MAX_REPORT_FILE_BYTES,
    label: '--manifest',
    allowSymlink: false,
  });
  const manifestInspect = inspectNoReparsePath(manifestPath, {
    label: '--manifest',
    allowMissingTail: false,
    allowTilde: false,
    checkPortableSegments: false,
    expectKind: 'file',
  });
  const canonicalManifestDir = manifestInspect.ok
    ? path.dirname(manifestInspect.canonicalPath)
    : path.dirname(path.resolve(manifestPath));
  const manifestBuf = manifestRead.buf;
  const manifestSha256 = sha256Buf(manifestBuf);

  if (expectedManifestSha256 !== null && expectedManifestSha256 !== undefined) {
    const expectedClean = String(expectedManifestSha256).trim().toLowerCase();
    if (!SHA256_HEX_RE.test(expectedClean)) {
      throw new Error('--expected-manifest-sha256 must be an exact 64-hex SHA-256 digest');
    }
    if (manifestSha256 !== expectedClean) {
      return {
        exitCode: 2,
        ok: false,
        reason: 'MANIFEST_SHA256_MISMATCH',
        validatorVersion: VALIDATOR_VERSION,
        manifestSha256,
        expectedManifestSha256: expectedClean,
        hardFailures: [{
          file: '<manifest>',
          reason: 'manifest-sha256-mismatch',
          detail: `Manifest SHA-256 ${manifestSha256} does not match expected ${expectedClean}`,
        }],
      };
    }
  }

  const manifest = JSON.parse(manifestRead.text);
  const effectiveContract = String(contract || manifest.contract || 'audit-findings-v2').toLowerCase();
  if (!VALID_CONTRACTS.includes(effectiveContract)) {
    throw new Error(`Invalid contract "${effectiveContract}". Allowed: ${VALID_CONTRACTS.join(', ')}`);
  }
  const effectiveAllowCrlf = Boolean(allowCrlf) && effectiveContract !== 'heal-v2';

  // A-O-07: Publishing verified copies REQUIRES --receipt-dir (lease + terminal receipt); no unreceipted publishing!
  if (!once && verifiedDir && !receiptDir) {
    return {
      exitCode: 2,
      ok: false,
      deliveryOk: false,
      reason: 'RECEIPT_DIR_REQUIRED',
      validatorVersion: VALIDATOR_VERSION,
      contract: effectiveContract,
      manifestSha256,
      published: false,
      hardFailures: [{
        file: '--verified-dir',
        reason: 'receipt-dir-required',
        detail: 'Refused: --verified-dir publish mode requires --receipt-dir for exclusive lease and terminal batch receipt',
      }],
    };
  }
  const publishRequested = Boolean(receiptDir);
  const publishEnabled = publishRequested && !once;
  if (publishEnabled && !allowShortSettle && settleMs < MIN_PUBLISH_SETTLE_MS) {
    throw new Error(
      `Publish mode (--receipt-dir / --verified-dir) requires --settle-ms >= ${MIN_PUBLISH_SETTLE_MS} ms (got ${settleMs})`,
    );
  }

  const dirCheck = inspectReportDir(reportDir);
  if (!dirCheck.ok) {
    return {
      exitCode: 2,
      ok: false,
      reason: 'INVALID_REPORT_DIR',
      validatorVersion: VALIDATOR_VERSION,
      contract: effectiveContract,
      manifestSha256,
      hardFailures: [{ file: '<report-dir>', reason: dirCheck.reason, detail: dirCheck.detail }],
    };
  }
  const canonicalReportDir = dirCheck.canonicalDir;

  const { validEntries: expectedOutputs, errors: manifestErrors } = validateExpectedOutputs(manifest.delivery?.expectedOutputs);
  if (manifestErrors.length > 0) {
    return {
      exitCode: 2,
      ok: false,
      reason: 'INVALID_EXPECTED_OUTPUTS',
      validatorVersion: VALIDATOR_VERSION,
      contract: effectiveContract,
      manifestSha256,
      hardFailures: manifestErrors,
    };
  }

  let canonicalRoot = null;
  if (rootDir) {
    const rootCheck = inspectNoReparsePath(rootDir, {
      label: '--root',
      allowMissingTail: false,
      allowTilde: false,
      checkPortableSegments: false,
      expectKind: 'dir',
    });
    if (!rootCheck.ok) {
      return {
        exitCode: 2,
        ok: false,
        reason: 'INVALID_ROOT_DIR',
        validatorVersion: VALIDATOR_VERSION,
        contract: effectiveContract,
        manifestSha256,
        hardFailures: [{ file: '--root', reason: rootCheck.reason, detail: rootCheck.detail }],
      };
    }
    canonicalRoot = rootCheck.canonicalPath;
    if (isWithinRoot(canonicalReportDir, canonicalRoot) || isWithinRoot(canonicalRoot, canonicalReportDir)) {
      return {
        exitCode: 2,
        ok: false,
        reason: 'REPORT_DIR_OVERLAPS_ROOT',
        validatorVersion: VALIDATOR_VERSION,
        contract: effectiveContract,
        manifestSha256,
        hardFailures: [{
          file: '--report-dir',
          reason: 'report-dir-overlaps-root',
          detail: 'Refused: --report-dir sink must be disjoint from --root target repository',
        }],
      };
    }
  }

  if (isWithinRoot(canonicalReportDir, canonicalManifestDir) || isWithinRoot(canonicalManifestDir, canonicalReportDir)) {
    return {
      exitCode: 2,
      ok: false,
      reason: 'MANIFEST_DIR_OVERLAP',
      validatorVersion: VALIDATOR_VERSION,
      contract: effectiveContract,
      manifestSha256,
      hardFailures: [{
        file: '--report-dir',
        reason: 'manifest-dir-overlap',
        detail: 'Refused: --report-dir sink must be disjoint from --manifest directory',
      }],
    };
  }

  const forbiddenControlRoots = [canonicalReportDir, canonicalRoot].filter(Boolean);

  let canonicalReceiptDir = null;
  if (receiptDir) {
    const rc = validateControlSubdir(receiptDir, '--receipt-dir', forbiddenControlRoots);
    if (!rc.ok) {
      return {
        exitCode: 2,
        ok: false,
        reason: 'CONTROL_DIR_CONTAMINATION',
        validatorVersion: VALIDATOR_VERSION,
        contract: effectiveContract,
        manifestSha256,
        hardFailures: [{ file: '--receipt-dir', reason: rc.reason, detail: rc.detail }],
      };
    }
    canonicalReceiptDir = rc.canonicalDir;
    if (isWithinRoot(canonicalReceiptDir, canonicalManifestDir) || isWithinRoot(canonicalManifestDir, canonicalReceiptDir)) {
      return {
        exitCode: 2,
        ok: false,
        reason: 'MANIFEST_DIR_OVERLAP',
        validatorVersion: VALIDATOR_VERSION,
        contract: effectiveContract,
        manifestSha256,
        hardFailures: [{
          file: '--receipt-dir',
          reason: 'manifest-dir-overlap',
          detail: 'Refused: --receipt-dir must be disjoint from --manifest directory',
        }],
      };
    }
  }

  let canonicalVerifiedDir = null;
  if (verifiedDir) {
    // Require --verified-dir to be disjoint from --receipt-dir as well as --report-dir, --root, and --manifest dir!
    const verifiedForbidden = [...forbiddenControlRoots, canonicalReceiptDir].filter(Boolean);
    const vc = validateControlSubdir(verifiedDir, '--verified-dir', verifiedForbidden);
    if (!vc.ok) {
      return {
        exitCode: 2,
        ok: false,
        reason: 'CONTROL_DIR_CONTAMINATION',
        validatorVersion: VALIDATOR_VERSION,
        contract: effectiveContract,
        manifestSha256,
        hardFailures: [{ file: '--verified-dir', reason: vc.reason, detail: vc.detail }],
      };
    }
    canonicalVerifiedDir = vc.canonicalDir;
    if (isWithinRoot(canonicalVerifiedDir, canonicalManifestDir) || isWithinRoot(canonicalManifestDir, canonicalVerifiedDir)) {
      return {
        exitCode: 2,
        ok: false,
        reason: 'MANIFEST_DIR_OVERLAP',
        validatorVersion: VALIDATOR_VERSION,
        contract: effectiveContract,
        manifestSha256,
        hardFailures: [{
          file: '--verified-dir',
          reason: 'manifest-dir-overlap',
          detail: 'Refused: --verified-dir must be disjoint from --manifest directory',
        }],
      };
    }
  }

  const caseInsensitiveFs = process.platform === 'win32' || process.platform === 'darwin';
  const startedAtMono = performance.now();
  let firstArrivalMono = null;
  let softStallEmitted = false;
  let partialStallEmitted = false;

  const publisherEpoch = randomBytes(8).toString('hex');
  // Per-slice observation map: fileName -> { dev, ino, size, sha256, observedEndMono, settled, buf, sliceIdx, drifted }
  const observations = new Map();
  // Per-slice lock retry tracking so permanently locked files fail closed cleanly.
  const lockStartMono = new Map();
  // Owned copies written by THIS publisherEpoch in canonicalVerifiedDir (written ONLY during final batch commit!).
  const publishedSlices = new Map();
  const revocationErrors = [];

  function revokePublishedSlice(fileName, sliceIdx, wallNowMs, revokeResult = 'REVOKED_MUTATED') {
    const pub = publishedSlices.get(fileName);
    if (publishEnabled && canonicalVerifiedDir && pub && pub.verifiedCopyPath) {
      const staleCopy = pub.verifiedCopyPath;
      try {
        const curSt = lstatSync(staleCopy, { bigint: true });
        if (curSt.isSymbolicLink() || !curSt.isFile()) {
          revocationErrors.push({
            file: fileName,
            reason: 'revocation-identity-mismatch',
            detail: `Refused unlinking "${fileName}": target is no longer our owned regular file (REPAIR_REQUIRED)`,
          });
        } else if (
          !pub.verifiedStat
          || curSt.dev.toString() !== pub.verifiedStat.dev
          || curSt.ino.toString() !== pub.verifiedStat.ino
          || Number(curSt.size) !== pub.verifiedStat.size
        ) {
          revocationErrors.push({
            file: fileName,
            reason: 'revocation-identity-mismatch',
            detail: `Refused unlinking "${fileName}": file identity (dev/ino/size) does not match this publisher epoch (REPAIR_REQUIRED)`,
          });
        } else {
          const checkOwned = verifyPublishedCopy(fileName, pub);
          if (!checkOwned.ok) {
            revocationErrors.push({
              file: fileName,
              reason: 'revocation-identity-mismatch',
              detail: `Refused unlinking "${fileName}": ${checkOwned.detail} (REPAIR_REQUIRED)`,
            });
          } else {
            unlinkSync(staleCopy);
          }
        }
      } catch (err) {
        if (!err || err.code !== 'ENOENT') {
          revocationErrors.push({
            file: fileName,
            reason: 'revocation-unlink-failed',
            detail: `Failed unlinking invalidated verified copy for "${fileName}": ${err?.code || err?.message || 'ERR'}`,
          });
        }
      }
    }
    if (publishEnabled && canonicalReceiptDir && pub) {
      try {
        atomicWriteJson(canonicalReceiptDir, `slice-${fileName}.json`, {
          attemptId: manifest.attemptId || null,
          burstId: manifest.burstId || null,
          publisherEpoch,
          sliceId: sliceIdx + 1,
          file: fileName,
          manifestSha256,
          validatorVersion: VALIDATOR_VERSION,
          contract: effectiveContract,
          result: revokeResult,
          verifiedCopyPath: null,
          revokedAt: new Date(wallNowMs).toISOString(),
        });
      } catch (err) {
        revocationErrors.push({
          file: fileName,
          reason: 'revocation-receipt-failed',
          detail: `Failed writing ${revokeResult} receipt for "${fileName}": ${err?.code || err?.message || 'ERR'}`,
        });
      }
    }
    observations.delete(fileName);
    publishedSlices.delete(fileName);
  }

  function revokeAllPublishedSlices(wallNowMs, revokeResult = 'REVOKED_BATCH_FAILED') {
    for (const [fileName, pub] of [...publishedSlices.entries()]) {
      const idx = Number.isInteger(pub.sliceIdx) ? pub.sliceIdx : expectedOutputs.indexOf(fileName);
      revokePublishedSlice(fileName, idx >= 0 ? idx : 0, wallNowMs, revokeResult);
    }
  }

  function verifyPublishedCopy(fileName, pub) {
    if (!pub || !pub.verifiedCopyPath) {
      return { ok: false, detail: `Verified copy for "${fileName}" was not recorded as published` };
    }
    const copyPath = pub.verifiedCopyPath;
    const dirCheckVerified = inspectNoReparsePath(canonicalVerifiedDir, {
      label: '--verified-dir',
      allowMissingTail: false,
      expectKind: 'dir',
    });
    if (!dirCheckVerified.ok) {
      return { ok: false, detail: `Invalid --verified-dir while re-verifying "${fileName}": ${dirCheckVerified.detail}` };
    }
    const effectiveVerifiedDir = dirCheckVerified.canonicalPath;
    let lst;
    try {
      lst = lstatSync(copyPath);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return { ok: false, detail: `Verified copy for "${fileName}" is missing from --verified-dir` };
      }
      return { ok: false, detail: `Failed inspecting verified copy for "${fileName}" (${err?.code || 'IO_ERROR'})` };
    }
    if (lst.isSymbolicLink()) {
      return { ok: false, detail: `Verified copy for "${fileName}" was replaced by a symlink/reparse point` };
    }
    if (!lst.isFile()) {
      return { ok: false, detail: `Verified copy for "${fileName}" is not a regular file` };
    }
    let realCopy;
    try {
      realCopy = realPathNative(copyPath);
    } catch (err) {
      return { ok: false, detail: `Failed canonicalizing verified copy for "${fileName}" (${err?.code || 'IO_ERROR'})` };
    }
    if (pathKey(path.dirname(realCopy)) !== pathKey(effectiveVerifiedDir) || !isWithinRoot(realCopy, effectiveVerifiedDir)) {
      return { ok: false, detail: `Verified copy for "${fileName}" escaped --verified-dir` };
    }

    let fd = null;
    try {
      fd = openSync(copyPath, fsConstants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG);
      const fstPre = fstatSync(fd, { bigint: true });
      if (!fstPre.isFile()) {
        return { ok: false, detail: `Open handle for verified copy "${fileName}" is not a regular file` };
      }
      if (fstPre.nlink !== 1n) {
        return { ok: false, detail: `Verified copy for "${fileName}" has nlink=${fstPre.nlink.toString()} (expected single-link regular file)` };
      }
      if (pub.verifiedStat && (fstPre.dev.toString() !== pub.verifiedStat.dev || fstPre.ino.toString() !== pub.verifiedStat.ino)) {
        return { ok: false, detail: `Verified copy for "${fileName}" identity (dev/ino) changed since publication` };
      }
      if (fstPre.size > BigInt(maxFileBytes) || fstPre.size !== BigInt(pub.size)) {
        return { ok: false, detail: `Verified copy for "${fileName}" size changed (${fstPre.size.toString()} vs expected ${pub.size})` };
      }
      const chunks = [];
      let totalRead = 0;
      const chunkBuf = Buffer.allocUnsafe(65536);
      while (true) {
        const remainingCap = (maxFileBytes + 1) - totalRead;
        const toRead = Math.min(chunkBuf.length, remainingCap);
        const n = readSync(fd, chunkBuf, 0, toRead, null);
        if (n <= 0) break;
        totalRead += n;
        if (totalRead > maxFileBytes) {
          return { ok: false, detail: `Verified copy for "${fileName}" grew past ${maxFileBytes} byte limit` };
        }
        chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
      }
      const fstPost = fstatSync(fd, { bigint: true });
      if (
        fstPost.nlink !== 1n
        || fstPost.dev !== fstPre.dev
        || fstPost.ino !== fstPre.ino
        || fstPost.size !== fstPre.size
        || BigInt(totalRead) !== fstPost.size
      ) {
        return { ok: false, detail: `Verified copy for "${fileName}" mutated during final integrity check` };
      }
      const copySha256 = sha256Buf(Buffer.concat(chunks, totalRead));
      if (copySha256 !== pub.sha256) {
        return { ok: false, detail: `Verified copy for "${fileName}" SHA-256 mismatch (tampered after publication)` };
      }
      return { ok: true };
    } catch (err) {
      return { ok: false, detail: `Failed verifying published copy for "${fileName}" (${err?.code || 'IO_ERROR'})` };
    } finally {
      if (fd !== null) {
        try { closeSync(fd); } catch { /* ignore */ }
      }
    }
  }

  function listUnexpectedFiles() {
    try {
      const entries = readdirSync(canonicalReportDir);
      const remainingExpected = new Set(expectedOutputs);
      const unmatched = [];
      for (const name of entries) {
        if (remainingExpected.has(name)) {
          remainingExpected.delete(name);
        } else {
          unmatched.push(name);
        }
      }
      const unexpected = [];
      if (!caseInsensitiveFs || remainingExpected.size === 0) {
        unexpected.push(...unmatched);
      } else {
        const remainingByLower = new Map();
        for (const exp of remainingExpected) {
          remainingByLower.set(exp.toLowerCase(), exp);
        }
        for (const name of unmatched) {
          const lower = name.toLowerCase();
          const candidateExp = remainingByLower.get(lower);
          if (!candidateExp) {
            unexpected.push(name);
            continue;
          }
          let isCaseAlias = false;
          try {
            const stActual = lstatSync(path.join(canonicalReportDir, name), { bigint: true });
            const stExpected = lstatSync(path.join(canonicalReportDir, candidateExp), { bigint: true });
            isCaseAlias = stActual.dev === stExpected.dev && stActual.ino === stExpected.ino;
          } catch {
            isCaseAlias = false;
          }
          if (isCaseAlias) {
            remainingByLower.delete(lower);
          } else {
            unexpected.push(name);
          }
        }
      }
      unexpected.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return { ok: true, files: unexpected };
    } catch (err) {
      return {
        ok: false,
        files: [],
        error: {
          file: '<report-dir>',
          reason: 'report-dir-list-failed',
          detail: `Failed listing report directory (${err?.code || 'IO_ERROR'})`,
        },
      };
    }
  }

  function writeTerminalBatchReceipt(payload) {
    if (!publishEnabled || !canonicalReceiptDir) return { ok: true, skipped: true };
    try {
      atomicWriteJson(canonicalReceiptDir, 'batch-receipt.json', payload);
      return { ok: true };
    } catch (err) {
      const error = {
        file: 'batch-receipt.json',
        reason: 'batch-receipt-write-failed',
        detail: `Failed writing terminal batch receipt (${err?.code || 'IO_ERROR'})`,
      };
      revocationErrors.push(error);
      return { ok: false, error };
    }
  }

  function applyTerminalBatchReceipt(out, wallNowMs = Date.now()) {
    const receiptWrite = writeTerminalBatchReceipt(out);
    if (!receiptWrite.ok) {
      if (publishedSlices.size > 0) {
        revokeAllPublishedSlices(wallNowMs, 'REVOKED_BATCH_FAILED');
      }
      const mergedHard = mergeUniqueErrors(out.hardFailures, [receiptWrite.error], revocationErrors);
      return {
        ...out,
        validationExitCode: out.exitCode,
        validationReason: out.reason,
        exitCode: 2,
        ok: false,
        ...(Object.hasOwn(out, 'deliveryOk') ? { deliveryOk: false } : {}),
        published: false,
        ...(Array.isArray(out.publishedSlices) ? { publishedSlices: [] } : {}),
        reason: out.exitCode === 2 ? out.reason : 'BATCH_RECEIPT_WRITE_FAILED',
        hardFailures: mergedHard,
        receiptWriteError: receiptWrite.error,
        ...(revocationErrors.length > 0 ? { revocationErrors: [...revocationErrors] } : {}),
      };
    }
    return out;
  }

  function buildMutatedTerminalResult(fin, wallNowMs) {
    const hardFailures = mergeUniqueErrors(
      fin.mutatedFiles.map((f) => ({
        file: f,
        reason: 'slice-mutated-during-batch',
        detail: `${f} mutated during final cross-file verification (attempt revoked; replacement bytes refused)`,
      })),
      revocationErrors,
    );
    const out = {
      exitCode: 2,
      ok: false,
      reason: 'SLICE_MUTATED_DURING_BATCH',
      validatorVersion: VALIDATOR_VERSION,
      attemptId: manifest.attemptId || null,
      burstId: manifest.burstId || null,
      manifestSha256,
      contract: effectiveContract,
      published: false,
      mutatedFiles: fin.mutatedFiles,
      hardFailures,
      ...(revocationErrors.length > 0 ? { revocationErrors: [...revocationErrors] } : {}),
      verifiedAt: new Date(wallNowMs).toISOString(),
    };
    return applyTerminalBatchReceipt(out, wallNowMs);
  }

  function evaluateSnapshot(wallNowMs) {
    const sliceStates = {};
    const hardFailures = [];
    const deferredFailures = [];
    let settledValidCount = 0;
    let settledOrFailedCount = 0;
    let presentCount = 0;
    let nextCheckInMs = null;

    for (let i = 0; i < expectedOutputs.length; i += 1) {
      const fileName = expectedOutputs[i];
      const candidatePath = path.join(canonicalReportDir, fileName);
      const readStartMono = performance.now();
      const allowedSliceFiles = getAllowedSliceFiles(manifest, i);
      const sv = sliceVerifier(candidatePath, canonicalReportDir, fileName, {
        maxBytes: maxFileBytes,
        manifest,
        rootDir: canonicalRoot,
        contract: effectiveContract,
        allowCrlf: effectiveAllowCrlf,
        allowedSliceFiles,
        strictSchema,
      });
      const observedEndMono = performance.now();

      const prevObs = observations.get(fileName);
      const settledPrior = Boolean(prevObs && prevObs.settled);

      if (!sv.present) {
        lockStartMono.delete(fileName);
        if (settledPrior) {
          observations.delete(fileName);
          hardFailures.push({
            file: fileName,
            reason: 'slice-mutated-after-ready',
            detail: `${fileName} disappeared after already settling as SLICE_READY`,
          });
          sliceStates[fileName] = { state: 'FAILED', reason: 'slice-mutated-after-ready' };
          continue;
        }
        observations.delete(fileName);
        sliceStates[fileName] = { state: 'MISSING' };
        continue;
      }

      presentCount += 1;
      if (firstArrivalMono === null) firstArrivalMono = observedEndMono;

      if (sv.transientWrite) {
        // transientWrite indicates openSync succeeded and the file mutated mid-read; clear prior lock timer.
        lockStartMono.delete(fileName);
        if (settledPrior) {
          observations.delete(fileName);
          hardFailures.push({
            file: fileName,
            reason: 'slice-mutated-after-ready',
            detail: `${fileName} was re-opened/mutated after already settling as SLICE_READY`,
          });
          sliceStates[fileName] = { state: 'FAILED', reason: 'slice-mutated-after-ready' };
          continue;
        }
        observations.delete(fileName);
        sliceStates[fileName] = {
          state: 'PARTIAL',
          reason: sv.malformedReason || 'toctou-mutated',
        };
        if (!once) {
          const retryWait = Math.min(Math.max(50, scanMs), 250);
          if (nextCheckInMs === null || retryWait < nextCheckInMs) nextCheckInMs = retryWait;
        }
        continue;
      }

      if (sv.transientLock) {
        const startedLock = lockStartMono.get(fileName) ?? readStartMono;
        lockStartMono.set(fileName, startedLock);
        if (!once && (observedEndMono - startedLock) >= maxLockWaitMs) {
          hardFailures.push({
            file: fileName,
            reason: 'persistent-file-lock',
            detail: `${fileName} remained locked (${sv.lockCode || 'LOCKED'}) beyond ${maxLockWaitMs}ms retry ceiling`,
          });
          sliceStates[fileName] = { state: 'FAILED', reason: 'persistent-file-lock' };
          continue;
        }
        // For an already-settled slice hitting an ordinary sharing violation, suspend readiness
        // without revoking as mutated or clearing its settled observation; identity & digest are re-checked on reopen.
        if (!settledPrior) {
          observations.delete(fileName);
        }
        sliceStates[fileName] = {
          state: 'PARTIAL',
          reason: sv.malformedReason || 'file-locked',
          ...(sv.lockCode ? { lockCode: sv.lockCode } : {}),
          ...(settledPrior ? { suspended: true } : {}),
        };
        if (!once) {
          const retryWait = Math.min(Math.max(50, scanMs), 250);
          if (nextCheckInMs === null || retryWait < nextCheckInMs) nextCheckInMs = retryWait;
        }
        continue;
      }

      lockStartMono.delete(fileName);

      // Once settled as SLICE_READY, refuse any subsequent byte/inode/size mutation (never accept replacement bytes!).
      if (settledPrior && (
        !sv.stat
        || prevObs.dev !== sv.stat.dev
        || prevObs.ino !== sv.stat.ino
        || prevObs.size !== sv.stat.size
        || prevObs.sha256 !== sv.sha256
      )) {
        observations.delete(fileName);
        hardFailures.push({
          file: fileName,
          reason: 'slice-mutated-after-ready',
          detail: `${fileName} mutated after already settling as SLICE_READY (refusing silent replacement)`,
        });
        sliceStates[fileName] = { state: 'FAILED', reason: 'slice-mutated-after-ready' };
        continue;
      }

      const isPartialUtf8 = sv.partialUtf8 === true;
      const effectiveHygieneErrors = isPartialUtf8
        ? (sv.hygieneErrors || []).filter((e) => e.reason !== 'invalid-utf8')
        : (sv.hygieneErrors || []);

      // Immediate hard security / encoding / structural rejections (never wait for settle!).
      const immediateHard = effectiveHygieneErrors.filter((e) => IMMEDIATE_HARD_REASONS.has(e.reason));
      if (immediateHard.length > 0) {
        for (const e of immediateHard) hardFailures.push(e);
        sliceStates[fileName] = { state: 'FAILED', reason: immediateHard[0].reason };
        continue;
      }

      const isPartial = Boolean(sv.partial || isPartialUtf8);

      const sliceCitationErrors = (!isPartial && Array.isArray(sv.evaluated))
        ? sv.evaluated
          .filter((ev) => ev && (ev.bucket === 'unverified' || ev.missingSha === true))
          .map((ev) => ({
            file: fileName,
            reason: ev.record?.reason || (ev.missingSha ? 'missing-sha256' : 'unverified-citation'),
            detail: ev.record?.detail || `${fileName}: unverified or incomplete citation`,
          }))
        : [];

      const nonPartialErrors = [
        ...effectiveHygieneErrors,
        ...(sv.contractErrors || []),
        ...sliceCitationErrors,
        ...(!isPartial && sv.truncated ? [{
          file: fileName,
          reason: sv.malformedReason || 'malformed-report',
          detail: `${fileName}: ${sv.malformedReason || 'malformed report'}`,
        }] : []),
      ];

      if (once && nonPartialErrors.length > 0) {
        for (const e of nonPartialErrors) hardFailures.push(e);
        sliceStates[fileName] = { state: 'FAILED', reason: nonPartialErrors[0].reason };
        continue;
      }

      // Streaming / partial output before sentinel arrives (or incomplete trailing UTF-8 sequence at EOF):
      // stay PARTIAL and reset stability until complete (never publish!).
      if (isPartial) {
        if (sv.stat) {
          observations.set(fileName, {
            dev: sv.stat.dev,
            ino: sv.stat.ino,
            size: sv.stat.size,
            sha256: sv.sha256,
            observedEndMono,
            settled: false,
            receiptWritten: false,
          });
        } else {
          observations.delete(fileName);
        }
        sliceStates[fileName] = {
          state: 'PARTIAL',
          bytes: sv.bytes,
          sha256: sv.sha256,
          ...(isPartialUtf8 ? { reason: sv.malformedReason || 'incomplete-utf8-eof' } : {}),
        };
        continue;
      }

      // Guard missing file metadata (e.g. non-transient directory/stat error such as unreadable-path):
      // surface original hard error cleanly before stability bookkeeping instead of dereferencing sv.stat.dev.
      if (!sv.stat || (publishEnabled && canonicalVerifiedDir && !Buffer.isBuffer(sv.buf))) {
        const missingMetaErrors = effectiveHygieneErrors.length > 0
          ? effectiveHygieneErrors
          : (nonPartialErrors.length > 0
            ? nonPartialErrors
            : [{
              file: fileName,
              reason: sv.malformedReason || 'unreadable-report',
              detail: `${fileName}: ${sv.malformedReason || 'verification failed without file metadata'}`,
            }]);
        for (const e of missingMetaErrors) hardFailures.push(e);
        sliceStates[fileName] = { state: 'FAILED', reason: missingMetaErrors[0].reason };
        continue;
      }

      // Check (dev, ino, size, sha256) stability across >= settleMs using per-slice monotonic timestamps.
      const prev = observations.get(fileName);
      const unchanged = Boolean(
        prev
        && prev.dev === sv.stat.dev
        && prev.ino === sv.stat.ino
        && prev.size === sv.stat.size
        && prev.sha256 === sv.sha256,
      );

      if (!unchanged) {
        observations.set(fileName, {
          dev: sv.stat.dev,
          ino: sv.stat.ino,
          size: sv.stat.size,
          sha256: sv.sha256,
          observedEndMono,
          settled: false,
          receiptWritten: false,
        });
        if (!once) {
          const waitNeeded = clampTimerMs(settleMs + 25, 10);
          if (nextCheckInMs === null || waitNeeded < nextCheckInMs) nextCheckInMs = waitNeeded;
          sliceStates[fileName] = { state: 'SETTLING', bytes: sv.bytes, sha256: sv.sha256 };
          continue;
        }
      }

      const elapsedStable = unchanged ? (readStartMono - prev.observedEndMono) : 0;
      if (!once && !(prev && prev.settled) && elapsedStable < settleMs) {
        const remaining = clampTimerMs((settleMs - elapsedStable) + 25, 10);
        if (nextCheckInMs === null || remaining < nextCheckInMs) nextCheckInMs = remaining;
        sliceStates[fileName] = {
          state: 'SETTLING',
          bytes: sv.bytes,
          sha256: sv.sha256,
          elapsedStableMs: Math.max(0, Math.round(elapsedStable)),
        };
        continue;
      }

      // Settled! If it has non-partial hygiene/sentinel/contract/citation errors, fail closed exit 2 before publishing!
      if (nonPartialErrors.length > 0) {
        settledOrFailedCount += 1;
        if (waitAll && !once) {
          const nonDeferrable = nonPartialErrors.filter((e) => !DEFERRABLE_CONTRACT_REASONS.has(e.reason));
          if (nonDeferrable.length === 0) {
            for (const e of nonPartialErrors) deferredFailures.push(e);
            sliceStates[fileName] = {
              state: 'FAILED_DEFERRED',
              reason: nonPartialErrors[0].reason,
              bytes: sv.bytes,
              sha256: sv.sha256,
            };
            continue;
          }
        }
        for (const e of nonPartialErrors) hardFailures.push(e);
        sliceStates[fileName] = { state: 'FAILED', reason: nonPartialErrors[0].reason };
        continue;
      }

      // SB-P2-2: Settled & valid in memory ONLY — zero early public copy before the entire batch gate passes in finalizeBatch!
      const rec = observations.get(fileName);
      if (rec) {
        rec.settled = true;
        rec.sliceIdx = i;
        rec.drifted = Array.isArray(sv.evaluated) && sv.evaluated.some((ev) => ev.drifted);
        rec.buf = Buffer.isBuffer(sv.buf) ? sv.buf : null;
      }

      settledValidCount += 1;
      settledOrFailedCount += 1;
      sliceStates[fileName] = { state: 'SLICE_READY', bytes: sv.bytes, sha256: sv.sha256 };
    }

    const mergedHard = mergeUniqueErrors(hardFailures, revocationErrors);
    const mergedDeferred = mergeUniqueErrors(deferredFailures);
    return {
      sliceStates,
      hardFailures: mergedHard,
      deferredFailures: mergedDeferred,
      settledValidCount,
      settledOrFailedCount,
      presentCount,
      nextCheckInMs,
    };
  }

  function finalizeBatch(nowMs) {
    if (typeof onBeforeFinalBatch === 'function') {
      onBeforeFinalBatch({ reportDir: canonicalReportDir, verifiedDir: canonicalVerifiedDir, receiptDir: canonicalReceiptDir });
    }
    const unexpectedCheck = listUnexpectedFiles();
    const batch = triageDotReportDir({
      reportDir: canonicalReportDir,
      manifest,
      rootDir: canonicalRoot,
      maxFileBytes,
      contract: effectiveContract,
      allowCrlf: effectiveAllowCrlf,
      strictSchema,
    });

    // Re-verify no slice mutated between settlement and final cross-file batch check!
    const mutatedFiles = [];
    for (let idx = 0; idx < batch.files.length; idx += 1) {
      const f = batch.files[idx];
      const obs = observations.get(f.file);
      if (!obs || !f.present || !f.stat || f.stat.dev !== obs.dev || f.stat.ino !== obs.ino || f.stat.size !== obs.size || f.sha256 !== obs.sha256) {
        mutatedFiles.push(f.file);
      }
    }
    if (mutatedFiles.length > 0) {
      if (publishedSlices.size > 0) {
        revokeAllPublishedSlices(nowMs, 'REVOKED_BATCH_FAILED');
      }
      return { mutatedDuringBatch: true, file: mutatedFiles[0], mutatedFiles };
    }

    let exitCode = 0;
    let reason = 'BATCH_VALID';
    const extraHardFailures = [];
    if (!unexpectedCheck.ok) {
      extraHardFailures.push(unexpectedCheck.error);
      exitCode = 2;
      reason = 'REPORT_DIR_LIST_FAILED';
    } else if (unexpectedCheck.files.length > 0) {
      // A-#11 (A-O-03): ANY extraneous entry in sink fails closed — never publish BATCH_VALID!
      extraHardFailures.push({
        file: '<report-dir>',
        reason: 'unexpected-sink-entry',
        detail: `Refused: sink directory contains unexpected file(s): ${unexpectedCheck.files.join(', ')}`,
      });
      exitCode = 2;
      reason = 'UNEXPECTED_SINK_ENTRY';
    } else {
      const disp = classifyBatchDisposition(batch, { separateDrift });
      exitCode = disp.exitCode;
      reason = disp.reason;
    }

    // SB-P2-2: Publish verified copies + per-slice receipts ONLY AFTER the entire batch gate passed cleanly!
    let batchPublished = false;
    if (exitCode === 0 && publishEnabled) {
      const publishFailures = [];
      for (let i = 0; i < expectedOutputs.length; i += 1) {
        const fileName = expectedOutputs[i];
        const obs = observations.get(fileName);
        const bf = batch.files.find((f) => f.file === fileName);
        let verifiedCopyPath = null;
        let createdVerifiedStat = null;
        if (canonicalVerifiedDir) {
          let copyBuf = obs?.buf || null;
          if (!Buffer.isBuffer(copyBuf)) {
            const reRead = readBoundedRegularFile(path.join(canonicalReportDir, fileName), canonicalReportDir, fileName, maxFileBytes);
            if (!reRead.present || reRead.hardError || !Buffer.isBuffer(reRead.buf) || sha256Buf(reRead.buf) !== bf?.sha256) {
              publishFailures.push({
                file: fileName,
                reason: 'slice-mutated-during-batch',
                detail: `Failed reading immutable verified bytes for "${fileName}" during publish`,
              });
              break;
            }
            copyBuf = reRead.buf;
          }
          try {
            const written = writeExclusiveVerifiedBuffer(canonicalVerifiedDir, fileName, copyBuf);
            verifiedCopyPath = written.target;
            createdVerifiedStat = written.stat;
          } catch (err) {
            const reasonCode = err && err.code === 'EEXIST' ? 'verified-copy-already-exists' : 'verified-copy-write-failed';
            publishFailures.push({
              file: fileName,
              reason: reasonCode,
              detail: err && err.code === 'EEXIST'
                ? `Refused to overwrite pre-existing verified copy for "${fileName}"`
                : `Failed writing verified copy for "${fileName}" (${err?.code || 'IO_ERROR'})`,
            });
            break;
          }
        }
        publishedSlices.set(fileName, {
          sliceIdx: i,
          dev: bf.stat.dev,
          ino: bf.stat.ino,
          size: bf.stat.size,
          sha256: bf.sha256,
          verifiedCopyPath,
          verifiedStat: createdVerifiedStat
            ? {
              dev: createdVerifiedStat.dev.toString(),
              ino: createdVerifiedStat.ino.toString(),
              size: Number(createdVerifiedStat.size),
            }
            : null,
        });
        if (canonicalReceiptDir) {
          try {
            atomicWriteJson(canonicalReceiptDir, `slice-${fileName}.json`, {
              attemptId: manifest.attemptId || null,
              burstId: manifest.burstId || null,
              publisherEpoch,
              sliceId: i + 1,
              file: fileName,
              manifestSha256,
              bytes: bf.bytes,
              sha256: bf.sha256,
              stat: bf.stat,
              validatorVersion: VALIDATOR_VERSION,
              contract: effectiveContract,
              result: canonicalVerifiedDir ? 'SLICE_READY' : 'SLICE_OBSERVED_NO_COPY',
              drift: Boolean(obs?.drifted),
              verifiedCopyPath,
              verifiedAt: new Date(nowMs).toISOString(),
            });
          } catch (receiptErr) {
            publishFailures.push({
              file: fileName,
              reason: 'slice-receipt-write-failed',
              detail: `Failed writing slice receipt for "${fileName}" (${receiptErr?.code || 'IO_ERROR'})`,
            });
            break;
          }
        }
      }

      // Re-verify EVERY written verified copy AND final sink inventory right before committing terminal batch-receipt.json!
      if (publishFailures.length === 0 && canonicalVerifiedDir) {
        for (const fileName of expectedOutputs) {
          const pub = publishedSlices.get(fileName);
          const check = verifyPublishedCopy(fileName, pub);
          if (!check.ok) {
            publishFailures.push({
              file: fileName,
              reason: 'verified-copy-tampered',
              detail: check.detail,
            });
          }
        }
      }
      if (publishFailures.length === 0) {
        const postUnexpected = listUnexpectedFiles();
        if (!postUnexpected.ok) {
          publishFailures.push(postUnexpected.error);
        } else if (postUnexpected.files.length > 0) {
          publishFailures.push({
            file: '<report-dir>',
            reason: 'unexpected-sink-entry',
            detail: `Unexpected sink entry appeared during final publish: ${postUnexpected.files.join(', ')}`,
          });
        }
      }

      if (publishFailures.length > 0) {
        if (publishedSlices.size > 0) {
          revokeAllPublishedSlices(nowMs, 'REVOKED_BATCH_FAILED');
        }
        const failReason = publishFailures[0].reason === 'verified-copy-tampered'
          ? 'VERIFIED_COPY_TAMPERED'
          : (publishFailures[0].reason === 'unexpected-sink-entry' ? 'UNEXPECTED_SINK_ENTRY' : 'PUBLISH_FAILED');
        const hardFailures = mergeUniqueErrors(publishFailures, revocationErrors);
        const observedAtIso = new Date(nowMs).toISOString();
        const out = {
          exitCode: 2,
          ok: false,
          deliveryOk: false,
          taskDisposition: batch.taskDisposition,
          reason: failReason,
          validatorVersion: VALIDATOR_VERSION,
          publisherEpoch,
          attemptId: manifest.attemptId || null,
          burstId: manifest.burstId || null,
          manifestSha256,
          contract: effectiveContract,
          published: false,
          ...(revocationErrors.length > 0 ? { repairRequired: true, revocationErrors: [...revocationErrors] } : {}),
          unexpectedFiles: unexpectedCheck.files,
          hardFailures,
          batch,
          evidenceSummary: buildEvidenceSummary({
            artifactBasis: 'settled-sink-only',
            rootEvidence: evaluateRootEvidenceFromTriage(batch, { rootRequested: Boolean(canonicalRoot) }),
            observedAt: observedAtIso,
          }),
          verifiedAt: observedAtIso,
        };
        return { mutatedDuringBatch: false, result: applyTerminalBatchReceipt(out, nowMs) };
      }

      batchPublished = publishedSlices.size === expectedOutputs.length;
    }

    const combinedHardFailures = mergeUniqueErrors(
      batch.hardFailures,
      extraHardFailures,
      revocationErrors,
    );

    const sliceDigests = Object.fromEntries(
      expectedOutputs.map((fileName) => {
        const pub = publishedSlices.get(fileName);
        const bf = batch.files.find((f) => f.file === fileName);
        return [fileName, pub?.sha256 || bf?.sha256 || null];
      }),
    );

    const verifiedAtIso = new Date(nowMs).toISOString();
    const artifactBasis = once
      ? 'inspected-only'
      : (batchPublished
        ? (canonicalVerifiedDir ? 'settled-verified-copy' : 'settled-receipt-only')
        : 'settled-sink-only');
    const evidenceSummary = buildEvidenceSummary({
      artifactBasis,
      rootEvidence: evaluateRootEvidenceFromTriage(batch, { rootRequested: Boolean(canonicalRoot) }),
      observedAt: verifiedAtIso,
    });

    const out = {
      exitCode,
      ok: exitCode === 0,
      deliveryOk: batch.deliveryOk && unexpectedCheck.ok && unexpectedCheck.files.length === 0,
      taskDisposition: batch.taskDisposition,
      reason,
      validatorVersion: VALIDATOR_VERSION,
      publisherEpoch,
      attemptId: manifest.attemptId || null,
      burstId: manifest.burstId || null,
      manifestSha256,
      contract: effectiveContract,
      strictSchema: Boolean(strictSchema),
      allowCrlf: effectiveAllowCrlf,
      published: batchPublished,
      inspectOnly: Boolean(once),
      sliceDigests,
      unexpectedFiles: unexpectedCheck.files,
      ...(combinedHardFailures.length > 0 ? { hardFailures: combinedHardFailures } : {}),
      ...(revocationErrors.length > 0 ? { repairRequired: true, revocationErrors: [...revocationErrors] } : {}),
      batch,
      evidenceSummary,
      verifiedAt: verifiedAtIso,
    };

    const finalOut = applyTerminalBatchReceipt(out, nowMs);
    return { mutatedDuringBatch: false, result: finalOut };
  }

  // Single-shot inspection mode (--once): never publishes verified copies/receipts on a single un-settled observation!
  if (once) {
    const wallNowMs = Date.now();
    const snap = evaluateSnapshot(wallNowMs);
    const unexpectedCheck = listUnexpectedFiles();
    if (!unexpectedCheck.ok) {
      snap.hardFailures.push(unexpectedCheck.error);
    } else if (unexpectedCheck.files.length > 0) {
      // A-#11: Extraneous sink entry fails closed in --once mode too (even on partial/empty arrivals)!
      snap.hardFailures.push({
        file: '<report-dir>',
        reason: 'unexpected-sink-entry',
        detail: `Refused: sink directory contains unexpected file(s): ${unexpectedCheck.files.join(', ')}`,
      });
    }
    if (snap.hardFailures.length > 0) {
      const onlyListFail = !unexpectedCheck.ok && snap.hardFailures.length === 1;
      const onlyUnexpected = unexpectedCheck.ok && unexpectedCheck.files.length > 0 && snap.hardFailures.every((h) => h.reason === 'unexpected-sink-entry');
      return {
        exitCode: 2,
        ok: false,
        deliveryOk: false,
        reason: onlyListFail ? 'REPORT_DIR_LIST_FAILED' : (onlyUnexpected ? 'UNEXPECTED_SINK_ENTRY' : 'HYGIENE_OR_CONTRACT_FAIL'),
        validatorVersion: VALIDATOR_VERSION,
        manifestSha256,
        contract: effectiveContract,
        published: false,
        inspectOnly: true,
        unexpectedFiles: unexpectedCheck.files,
        sliceStates: snap.sliceStates,
        hardFailures: snap.hardFailures,
        evidenceSummary: buildEvidenceSummary({
          artifactBasis: 'inspected-only',
          rootEvidence: canonicalRoot ? 'not-observed' : 'not-requested',
          observedAt: new Date(wallNowMs).toISOString(),
        }),
      };
    }
    if (snap.settledValidCount === expectedOutputs.length) {
      const fin = finalizeBatch(wallNowMs);
      if (fin.mutatedDuringBatch) {
        return buildMutatedTerminalResult(fin, wallNowMs);
      }
      return fin.result;
    }
    return {
      exitCode: 4,
      ok: false,
      reason: snap.presentCount > 0 ? 'PARTIAL' : 'NONE',
      validatorVersion: VALIDATOR_VERSION,
      manifestSha256,
      contract: effectiveContract,
      published: false,
      inspectOnly: true,
      unexpectedFiles: unexpectedCheck.files,
      sliceStates: snap.sliceStates,
      presentCount: snap.presentCount,
      expectedCount: expectedOutputs.length,
      evidenceSummary: buildEvidenceSummary({
        artifactBasis: 'inspected-only',
        rootEvidence: canonicalRoot ? 'not-observed' : 'not-requested',
        observedAt: new Date(wallNowMs).toISOString(),
      }),
    };
  }

  // W-01 / SB-P2-2: Acquire single-writer lease (.watch.lock) in canonicalReceiptDir and check restart state fail-closed!
  // Orphan copies, partial prior slice receipts, or mismatched batch-receipt.json -> RECONCILE_REQUIRED (ZERO silent adoption!).
  // Only a complete matching committed BATCH_VALID set passes re-verification!
  let watchLock = null;
  if (publishEnabled && canonicalReceiptDir) {
    const lockRes = acquireWatchLock(canonicalReceiptDir, {
      attemptId: manifest.attemptId || null,
      manifestSha256,
    });
    if (!lockRes.ok) {
      return {
        exitCode: 6,
        ok: false,
        reason: 'WATCH_BUSY',
        validatorVersion: VALIDATOR_VERSION,
        attemptId: manifest.attemptId || null,
        burstId: manifest.burstId || null,
        manifestSha256,
        contract: effectiveContract,
        published: false,
        detail: lockRes.detail,
      };
    }
    watchLock = lockRes;

    const reconcileFailures = [];
    const batchReceiptPath = path.join(canonicalReceiptDir, 'batch-receipt.json');
    let committedReuseResult = null;

    if (existsSync(batchReceiptPath)) {
      try {
        const rawBatch = readBoundedUtf8RegularFile(batchReceiptPath, { maxBytes: 1024 * 1024, label: 'batch-receipt.json', allowSymlink: false }).text;
        const priorBatch = JSON.parse(rawBatch);
        const matchesTuple = priorBatch
          && typeof priorBatch === 'object'
          && !Array.isArray(priorBatch)
          && priorBatch.exitCode === 0
          && priorBatch.ok === true
          && priorBatch.reason === 'BATCH_VALID'
          && priorBatch.published === true
          && priorBatch.inspectOnly !== true
          && priorBatch.repairRequired !== true
          && String(priorBatch.manifestSha256 || '').toLowerCase() === manifestSha256
          && priorBatch.validatorVersion === VALIDATOR_VERSION
          && String(priorBatch.contract || '').toLowerCase() === effectiveContract
          && (!strictSchema || priorBatch.strictSchema === true)
          && (priorBatch.attemptId ?? null) === (manifest.attemptId ?? null)
          && priorBatch.sliceDigests
          && typeof priorBatch.sliceDigests === 'object'
          && !Array.isArray(priorBatch.sliceDigests);

        if (matchesTuple) {
          let allCopiesVerified = true;
          // U-10: Require --verified-dir to re-verify copied bytes AND check full sink inventory before reusing prior batch!
          if (!canonicalVerifiedDir) {
            reconcileFailures.push({
              file: '--verified-dir',
              reason: 'reconcile-required',
              detail: 'Cannot reuse committed batch-receipt.json without --verified-dir to verify copied bytes',
            });
            allCopiesVerified = false;
          } else {
            const reuseUnexpected = listUnexpectedFiles();
            if (!reuseUnexpected.ok) {
              reconcileFailures.push(reuseUnexpected.error);
              allCopiesVerified = false;
            } else if (reuseUnexpected.files.length > 0) {
              reconcileFailures.push({
                file: '<report-dir>',
                reason: 'unexpected-sink-entry',
                detail: `Refused restart reuse: sink directory contains unexpected file(s): ${reuseUnexpected.files.join(', ')}`,
              });
              allCopiesVerified = false;
            }
            const existingVerified = existsSync(canonicalVerifiedDir) ? readdirSync(canonicalVerifiedDir) : [];
            const expectedSet = new Set(expectedOutputs);
            for (const f of existingVerified) {
              if (!expectedSet.has(f)) {
                reconcileFailures.push({
                  file: f,
                  reason: 'reconcile-required',
                  detail: `Unexpected orphan file "${f}" present in --verified-dir alongside committed batch-receipt.json`,
                });
                allCopiesVerified = false;
              }
            }
            for (const key of Object.keys(priorBatch.sliceDigests)) {
              if (!expectedSet.has(key)) {
                reconcileFailures.push({
                  file: key,
                  reason: 'reconcile-required',
                  detail: `Committed batch-receipt.json contains unexpected sliceDigests key "${key}"`,
                });
                allCopiesVerified = false;
              }
            }
            for (const fileName of expectedOutputs) {
              const rawDigest = Object.hasOwn(priorBatch.sliceDigests, fileName) ? priorBatch.sliceDigests[fileName] : '';
              const expectedSha = typeof rawDigest === 'string' ? rawDigest.trim().toLowerCase() : '';
              if (!SHA256_HEX_RE.test(expectedSha)) {
                reconcileFailures.push({
                  file: fileName,
                  reason: 'reconcile-required',
                  detail: `Committed batch-receipt.json missing valid SHA-256 for "${fileName}"`,
                });
                allCopiesVerified = false;
                continue;
              }
              const copyPath = path.join(canonicalVerifiedDir, fileName);
              const copyRead = readBoundedRegularFile(copyPath, canonicalVerifiedDir, fileName, maxFileBytes);
              if (!copyRead.present || copyRead.hardError || !Buffer.isBuffer(copyRead.buf) || sha256Buf(copyRead.buf) !== expectedSha) {
                reconcileFailures.push({
                  file: fileName,
                  reason: 'reconcile-required',
                  detail: `Committed verified copy "${fileName}" is missing or digest disagrees with batch-receipt.json`,
                });
                allCopiesVerified = false;
              }
            }
          }
          if (allCopiesVerified && reconcileFailures.length === 0) {
            const reuseObservedAt = new Date().toISOString();
            const historicalVerifiedAt = typeof priorBatch.verifiedAt === 'string' ? priorBatch.verifiedAt : null;

            if (!canonicalRoot) {
              // Unrooted restart reuse is explicitly artifact-only: preserve historical receipt without claiming fresh root validation,
              // never flatten non-clean historical rootEvidence (e.g. 'drifted'/'failed') into 'not-requested',
              // and re-validate committed verified copies read-only whenever recorded/legacy allowCrlf is incompatible with current policy.
              const priorEv = priorBatch.evidenceSummary && typeof priorBatch.evidenceSummary === 'object' && !Array.isArray(priorBatch.evidenceSummary)
                ? priorBatch.evidenceSummary
                : null;
              let unrootedRootEvidence = 'not-recorded';
              let historicalRootEvidence = null;
              if (priorEv && typeof priorEv.rootEvidence === 'string' && priorEv.rootEvidence.trim()) {
                const priorRootEv = priorEv.rootEvidence.trim();
                if (priorRootEv === 'cited-anchors-checked') {
                  unrootedRootEvidence = 'historical-only';
                } else if (priorRootEv === 'not-requested') {
                  unrootedRootEvidence = 'not-requested';
                } else {
                  unrootedRootEvidence = 'historical-artifact-only';
                  historicalRootEvidence = priorRootEv;
                }
              }

              const priorAllowCrlf = typeof priorBatch.allowCrlf === 'boolean' ? priorBatch.allowCrlf : null;
              const allowCrlfCompatible = priorAllowCrlf !== null && (!priorAllowCrlf || effectiveAllowCrlf);

              if (allowCrlfCompatible) {
                committedReuseResult = {
                  ...priorBatch,
                  reusedVerifiedBatch: true,
                  historicalVerifiedAt,
                  observedAt: reuseObservedAt,
                  evidenceSummary: buildEvidenceSummary({
                    artifactBasis: 'reused-verified-copy',
                    rootEvidence: unrootedRootEvidence,
                    observedAt: reuseObservedAt,
                    historicalRootEvidence,
                  }),
                };
              } else {
                let revalBatch = null;
                try {
                  revalBatch = triageDotReportDir({
                    reportDir: canonicalVerifiedDir,
                    manifest,
                    rootDir: null,
                    maxFileBytes,
                    contract: effectiveContract,
                    allowCrlf: effectiveAllowCrlf,
                    strictSchema,
                  });
                } catch (revalErr) {
                  reconcileFailures.push({
                    file: '--verified-dir',
                    reason: 'policy-revalidation-failed',
                    detail: `Failed re-evaluating committed verified copies under current policy (${revalErr?.message || 'ERR'})`,
                  });
                }

                if (revalBatch) {
                  let copiesStillMatch = true;
                  for (const fileName of expectedOutputs) {
                    const expectedSha = String(priorBatch.sliceDigests[fileName] || '').trim().toLowerCase();
                    const revalFile = revalBatch.files.find((f) => f.file === fileName);
                    if (!revalFile || !revalFile.present || revalFile.sha256 !== expectedSha) {
                      reconcileFailures.push({
                        file: fileName,
                        reason: 'reconcile-required',
                        detail: `Committed verified copy "${fileName}" changed during read-only policy re-evaluation`,
                      });
                      copiesStillMatch = false;
                    }
                  }
                  if (copiesStillMatch && reconcileFailures.length === 0) {
                    const disp = classifyBatchDisposition(revalBatch, { separateDrift });
                    const { hardFailures: _dropPriorHard, ...priorBase } = priorBatch;
                    void _dropPriorHard;
                    const revalHardFailures = Array.isArray(revalBatch.hardFailures) ? revalBatch.hardFailures : [];
                    committedReuseResult = {
                      ...priorBase,
                      exitCode: disp.exitCode,
                      ok: disp.exitCode === 0,
                      deliveryOk: revalBatch.deliveryOk,
                      taskDisposition: revalBatch.taskDisposition,
                      reason: disp.reason,
                      published: priorBatch.published === true,
                      strictSchema: Boolean(strictSchema),
                      allowCrlf: effectiveAllowCrlf,
                      reusedVerifiedBatch: true,
                      policyReevaluated: true,
                      historicalVerifiedAt,
                      verifiedAt: historicalVerifiedAt,
                      observedAt: reuseObservedAt,
                      ...(revalHardFailures.length > 0 ? { hardFailures: revalHardFailures } : {}),
                      batch: revalBatch,
                      evidenceSummary: buildEvidenceSummary({
                        artifactBasis: 'reused-verified-copy',
                        rootEvidence: unrootedRootEvidence,
                        observedAt: reuseObservedAt,
                        historicalRootEvidence,
                      }),
                    };
                  }
                }
              }
            } else {
              // Rooted restart reuse: evaluate live --root read-only against committed verified copies + pinned manifest
              // using the exact same pure disposition rules as fresh acceptance, WITHOUT mutating historical batch-receipt.json!
              let liveBatch = null;
              try {
                liveBatch = triageDotReportDir({
                  reportDir: canonicalVerifiedDir,
                  manifest,
                  rootDir: canonicalRoot,
                  maxFileBytes,
                  contract: effectiveContract,
                  allowCrlf: effectiveAllowCrlf,
                  strictSchema,
                });
              } catch (liveErr) {
                reconcileFailures.push({
                  file: '--root',
                  reason: 'live-root-check-failed',
                  detail: `Failed evaluating live --root against committed verified copies (${liveErr?.message || 'ERR'})`,
                });
              }

              if (liveBatch) {
                // Re-verify no committed verified copy mutated during read-only live-root triage.
                let copiesStillMatch = true;
                for (const fileName of expectedOutputs) {
                  const expectedSha = String(priorBatch.sliceDigests[fileName] || '').trim().toLowerCase();
                  const liveFile = liveBatch.files.find((f) => f.file === fileName);
                  if (!liveFile || !liveFile.present || liveFile.sha256 !== expectedSha) {
                    reconcileFailures.push({
                      file: fileName,
                      reason: 'reconcile-required',
                      detail: `Committed verified copy "${fileName}" changed during live --root re-evaluation`,
                    });
                    copiesStillMatch = false;
                  }
                }
                if (copiesStillMatch && reconcileFailures.length === 0) {
                  const disp = classifyBatchDisposition(liveBatch, { separateDrift });
                  const rootEvidence = evaluateRootEvidenceFromTriage(liveBatch, { rootRequested: true });
                  const { hardFailures: _dropPriorHard, ...priorBase } = priorBatch;
                  void _dropPriorHard;
                  const liveHardFailures = Array.isArray(liveBatch.hardFailures) ? liveBatch.hardFailures : [];
                  committedReuseResult = {
                    ...priorBase,
                    exitCode: disp.exitCode,
                    ok: disp.exitCode === 0,
                    deliveryOk: liveBatch.deliveryOk,
                    taskDisposition: liveBatch.taskDisposition,
                    reason: disp.reason,
                    published: priorBatch.published === true,
                    strictSchema: Boolean(strictSchema),
                    allowCrlf: effectiveAllowCrlf,
                    reusedVerifiedBatch: true,
                    historicalVerifiedAt,
                    verifiedAt: historicalVerifiedAt,
                    observedAt: reuseObservedAt,
                    ...(liveHardFailures.length > 0 ? { hardFailures: liveHardFailures } : {}),
                    batch: liveBatch,
                    evidenceSummary: buildEvidenceSummary({
                      artifactBasis: 'reused-verified-copy',
                      rootEvidence,
                      observedAt: reuseObservedAt,
                    }),
                  };
                }
              }
            }
          }
        } else if (priorBatch?.repairRequired === true) {
          reconcileFailures.push({
            file: 'batch-receipt.json',
            reason: 'reconcile-required',
            detail: 'Prior batch-receipt.json is flagged repairRequired=true; explicit operator reconciliation required',
          });
        } else if (priorBatch?.published === true || priorBatch?.reason === 'BATCH_VALID') {
          reconcileFailures.push({
            file: 'batch-receipt.json',
            reason: 'reconcile-required',
            detail: 'Prior committed batch-receipt.json does not match current (manifestSha256, validatorVersion, contract, strictSchema, attemptId)',
          });
        }
      } catch (err) {
        reconcileFailures.push({
          file: 'batch-receipt.json',
          reason: 'reconcile-required',
          detail: `Unreadable or malformed prior batch-receipt.json (${err?.message || 'ERR'})`,
        });
      }
    }

    if (committedReuseResult && reconcileFailures.length === 0) {
      watchLock.release();
      return committedReuseResult;
    }

    // Without a matching committed BATCH_VALID receipt, ANY orphan verified copy or non-revoked prior slice receipt requires reconciliation!
    if (canonicalVerifiedDir && existsSync(canonicalVerifiedDir)) {
      let existingCopies = [];
      try {
        existingCopies = readdirSync(canonicalVerifiedDir);
      } catch (err) {
        reconcileFailures.push({
          file: '--verified-dir',
          reason: 'reconcile-required',
          detail: `Failed listing --verified-dir on restart (${err?.code || 'IO_ERROR'})`,
        });
      }
      for (const orphanName of existingCopies) {
        reconcileFailures.push({
          file: orphanName,
          reason: 'reconcile-required',
          detail: `Orphan verified copy "${orphanName}" exists in --verified-dir without a matching committed batch-receipt.json`,
        });
      }
    }

    for (const fileName of expectedOutputs) {
      const sliceReceiptPath = path.join(canonicalReceiptDir, `slice-${fileName}.json`);
      if (!existsSync(sliceReceiptPath)) continue;
      try {
        const raw = readBoundedUtf8RegularFile(sliceReceiptPath, { maxBytes: 256 * 1024, label: `slice-${fileName}.json`, allowSymlink: false }).text;
        const priorRec = JSON.parse(raw);
        const priorResult = String(priorRec?.result || '');
        if (!priorResult.startsWith('REVOKED_')) {
          reconcileFailures.push({
            file: fileName,
            reason: 'reconcile-required',
            detail: `Uncommitted prior slice receipt (${priorResult || 'unknown'}) exists for "${fileName}" without matching committed batch-receipt.json`,
          });
        }
      } catch (err) {
        reconcileFailures.push({
          file: fileName,
          reason: 'reconcile-required',
          detail: `Unreadable or malformed prior slice receipt for "${fileName}" (${err?.message || 'ERR'})`,
        });
      }
    }

    if (reconcileFailures.length > 0) {
      watchLock.release();
      return {
        exitCode: 2,
        ok: false,
        deliveryOk: false,
        reason: 'RECONCILE_REQUIRED',
        validatorVersion: VALIDATOR_VERSION,
        attemptId: manifest.attemptId || null,
        burstId: manifest.burstId || null,
        manifestSha256,
        contract: effectiveContract,
        published: false,
        hardFailures: reconcileFailures,
      };
    }
  }

  // Hybrid fs.watch + periodic timer loop.
  return new Promise((resolve, reject) => {
    let finished = false;
    let scanning = false;
    let rescanNeeded = false;
    let watcher = null;
    let pollTimer = null;
    let settleTimer = null;
    let deadlineTimer = null;

    function stopSources() {
      if (watcher) { try { watcher.close(); } catch { /* ignore */ } watcher = null; }
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      if (settleTimer) { clearTimeout(settleTimer); settleTimer = null; }
      if (deadlineTimer) { clearTimeout(deadlineTimer); deadlineTimer = null; }
    }

    function releaseLease() {
      if (watchLock) { try { watchLock.release(); } catch { /* ignore */ } watchLock = null; }
    }

    function finish(payload) {
      if (finished) return;
      finished = true;
      stopSources();
      releaseLease();
      resolve(payload);
    }

    function fail(err) {
      if (finished) return;
      finished = true;
      // SB-P2-1: Stop scheduling FIRST, revoke ONLY owned copies & persist failure receipt UNDER STILL-HELD LEASE, release lease LAST!
      stopSources();
      try {
        if (publishedSlices.size > 0) {
          try {
            revokeAllPublishedSlices(Date.now(), 'REVOKED_BATCH_FAILED');
          } catch (cleanupErr) {
            revocationErrors.push({
              file: '<watch>',
              reason: 'unexpected-cleanup-failed',
              detail: `Failed revoking published slices during error cleanup: ${cleanupErr?.code || cleanupErr?.message || 'ERR'}`,
            });
          }
        }
        if (publishEnabled && canonicalReceiptDir) {
          writeTerminalBatchReceipt({
            exitCode: 2,
            ok: false,
            deliveryOk: false,
            reason: 'WATCH_INTERNAL_ERROR',
            validatorVersion: VALIDATOR_VERSION,
            publisherEpoch,
            attemptId: manifest.attemptId || null,
            burstId: manifest.burstId || null,
            manifestSha256,
            contract: effectiveContract,
            published: false,
            ...(revocationErrors.length > 0 ? { repairRequired: true, revocationErrors: [...revocationErrors] } : {}),
            verifiedAt: new Date().toISOString(),
          });
        }
      } finally {
        releaseLease();
      }
      if (revocationErrors.length > 0 && err && typeof err === 'object') {
        try {
          err.revocationErrors = [...revocationErrors];
        } catch { /* non-extensible error object */ }
      }
      reject(err);
    }

    function scheduleSettle(delayMs) {
      if (finished) return;
      if (settleTimer) clearTimeout(settleTimer);
      settleTimer = setTimeout(() => {
        settleTimer = null;
        runScan();
      }, clampTimerMs(delayMs, 10));
    }

    function checkStalls(nowMono, presentCount, settledValidCount) {
      const elapsedSec = (nowMono - startedAtMono) / 1000;
      if (!softStallEmitted && presentCount === 0 && softStallSec > 0 && elapsedSec >= softStallSec) {
        softStallEmitted = true;
        const ev = { event: 'SOFT_STALL', kind: 'no-files', elapsedSec: Math.round(elapsedSec), attemptId: manifest.attemptId || null };
        if (typeof onSoftStall === 'function') onSoftStall(ev);
      }
      if (!partialStallEmitted && firstArrivalMono !== null && presentCount > 0 && settledValidCount < expectedOutputs.length && partialStallSec > 0) {
        const sinceFirstSec = (nowMono - firstArrivalMono) / 1000;
        if (sinceFirstSec >= partialStallSec) {
          partialStallEmitted = true;
          const ev = { event: 'SOFT_STALL', kind: 'partial-stall', sinceFirstSec: Math.round(sinceFirstSec), presentCount, settledValidCount, expectedCount: expectedOutputs.length, attemptId: manifest.attemptId || null };
          if (typeof onSoftStall === 'function') onSoftStall(ev);
        }
      }
    }

    function runScan() {
      if (finished) return;
      if (scanning) {
        rescanNeeded = true;
        return;
      }
      scanning = true;
      try {
        do {
          rescanNeeded = false;
          const wallNowMs = Date.now();
          const snap = evaluateSnapshot(wallNowMs);
          const nowMono = performance.now();
          const hasTerminalFailure = snap.hardFailures.length > 0
            || (snap.deferredFailures.length > 0 && (!waitAll || snap.settledOrFailedCount >= expectedOutputs.length));
          if (hasTerminalFailure) {
            if (publishedSlices.size > 0) {
              revokeAllPublishedSlices(wallNowMs, 'REVOKED_BATCH_FAILED');
            }
            const unexpectedCheck = listUnexpectedFiles();
            const allHard = mergeUniqueErrors(
              snap.hardFailures,
              snap.deferredFailures,
              unexpectedCheck.ok ? [] : [unexpectedCheck.error],
              revocationErrors,
            );
            const wallIso = new Date(wallNowMs).toISOString();
            const hasWsFailure = allHard.some((h) => (
              h && (
                h.reason === 'workspace-not-regular-file'
                || h.reason === 'workspace-unreadable'
                || h.reason === 'escapes-workspace-root'
                || h.reason === 'unsafe-relative-path'
                || h.reason === 'redaction-check-failed'
              )
            ));
            const out = {
              exitCode: 2,
              ok: false,
              reason: 'HYGIENE_OR_CONTRACT_FAIL',
              validatorVersion: VALIDATOR_VERSION,
              manifestSha256,
              contract: effectiveContract,
              published: false,
              ...(waitAll && snap.deferredFailures.length > 0 ? { waitedForAllSlices: snap.settledOrFailedCount >= expectedOutputs.length } : {}),
              unexpectedFiles: unexpectedCheck.files,
              sliceStates: snap.sliceStates,
              hardFailures: allHard,
              ...(revocationErrors.length > 0 ? { revocationErrors: [...revocationErrors] } : {}),
              evidenceSummary: buildEvidenceSummary({
                artifactBasis: 'settled-sink-only',
                rootEvidence: canonicalRoot ? (hasWsFailure ? 'failed' : 'not-observed') : 'not-requested',
                observedAt: wallIso,
              }),
              verifiedAt: wallIso,
            };
            finish(applyTerminalBatchReceipt(out, wallNowMs));
            return;
          }
          if (snap.settledValidCount === expectedOutputs.length) {
            const fin = finalizeBatch(wallNowMs);
            if (fin.mutatedDuringBatch) {
              // Unified terminal exit 2 revocation path: NEVER accept replacement bytes in the same attempt!
              finish(buildMutatedTerminalResult(fin, wallNowMs));
              return;
            }
            finish(fin.result);
            return;
          }
          checkStalls(nowMono, snap.presentCount, snap.settledValidCount);
          if (snap.nextCheckInMs !== null) {
            scheduleSettle(snap.nextCheckInMs);
          }
        } while (rescanNeeded && !finished);
      } catch (err) {
        fail(err);
      } finally {
        scanning = false;
      }
    }

    try {
      watcher = watch(canonicalReportDir, () => {
        runScan();
      });
      watcher.on('error', () => { /* periodic poll timer continues safely */ });
    } catch {
      // Fall back gracefully to periodic timer if OS watch handle unavailable.
    }

    pollTimer = setInterval(() => runScan(), clampTimerMs(scanMs, 50));
    deadlineTimer = setTimeout(() => {
      try {
        const wallNowMs = Date.now();
        const snap = evaluateSnapshot(wallNowMs);
        const nowMono = performance.now();
        const unexpectedCheck = listUnexpectedFiles();
        if (!unexpectedCheck.ok) {
          snap.hardFailures.push(unexpectedCheck.error);
        } else if (unexpectedCheck.files.length > 0) {
          snap.hardFailures.push({
            file: '<report-dir>',
            reason: 'unexpected-sink-entry',
            detail: `Refused: sink directory contains unexpected file(s): ${unexpectedCheck.files.join(', ')}`,
          });
        }
        if (snap.hardFailures.length > 0 || snap.deferredFailures.length > 0) {
          if (publishedSlices.size > 0) {
            revokeAllPublishedSlices(wallNowMs, 'REVOKED_BATCH_FAILED');
          }
          const allHard = mergeUniqueErrors(snap.hardFailures, snap.deferredFailures, revocationErrors);
          const onlyUnexpected = unexpectedCheck.ok
            && unexpectedCheck.files.length > 0
            && snap.deferredFailures.length === 0
            && snap.hardFailures.every((h) => h.reason === 'unexpected-sink-entry');
          const out = {
            exitCode: 2,
            ok: false,
            deliveryOk: false,
            reason: !unexpectedCheck.ok && snap.hardFailures.length === 1 && snap.deferredFailures.length === 0
              ? 'REPORT_DIR_LIST_FAILED'
              : (onlyUnexpected ? 'UNEXPECTED_SINK_ENTRY' : 'HYGIENE_OR_CONTRACT_FAIL'),
            validatorVersion: VALIDATOR_VERSION,
            manifestSha256,
            contract: effectiveContract,
            published: false,
            unexpectedFiles: unexpectedCheck.files,
            sliceStates: snap.sliceStates,
            hardFailures: allHard,
            ...(revocationErrors.length > 0 ? { revocationErrors: [...revocationErrors] } : {}),
            presentCount: snap.presentCount,
            expectedCount: expectedOutputs.length,
            elapsedMs: Math.round(nowMono - startedAtMono),
            verifiedAt: new Date(wallNowMs).toISOString(),
          };
          finish(applyTerminalBatchReceipt(out, wallNowMs));
          return;
        }
        if (snap.settledValidCount === expectedOutputs.length) {
          const fin = finalizeBatch(wallNowMs);
          if (fin.mutatedDuringBatch) {
            finish(buildMutatedTerminalResult(fin, wallNowMs));
            return;
          }
          finish(fin.result);
          return;
        }
        const revokedPartialSlices = [...publishedSlices.keys()];
        if (publishedSlices.size > 0) {
          revokeAllPublishedSlices(wallNowMs, 'REVOKED_WATCHDOG_TIMEOUT');
        }
        const allHard = mergeUniqueErrors(snap.hardFailures, revocationErrors);
        const out = {
          exitCode: revocationErrors.length > 0 ? 2 : 4,
          ok: false,
          reason: revocationErrors.length > 0 ? 'WATCHDOG_TIMEOUT_REVOCATION_FAILED' : 'WATCHDOG_TIMEOUT',
          validatorVersion: VALIDATOR_VERSION,
          manifestSha256,
          contract: effectiveContract,
          published: false,
          publishedSlices: [],
          ...(revokedPartialSlices.length > 0 ? { revokedSlices: revokedPartialSlices } : {}),
          unexpectedFiles: unexpectedCheck.files,
          sliceStates: snap.sliceStates,
          hardFailures: allHard,
          ...(revocationErrors.length > 0 ? { revocationErrors: [...revocationErrors] } : {}),
          presentCount: snap.presentCount,
          expectedCount: expectedOutputs.length,
          elapsedMs: Math.round(nowMono - startedAtMono),
          verifiedAt: new Date(wallNowMs).toISOString(),
        };
        finish(applyTerminalBatchReceipt(out, wallNowMs));
      } catch (err) {
        fail(err);
      }
    }, clampTimerMs(timeoutSec * 1000, 50));

    // Immediate initial scan.
    runScan();
  });
}
// END_BLOCK_WATCH_ENGINE

// START_BLOCK_CLI
export function parseArgs(argv) {
  const opts = {
    manifest: null,
    expectedManifestSha256: null,
    reportDir: null,
    receiptDir: null,
    verifiedDir: null,
    root: null,
    contract: null,
    scanMs: 5000,
    settleMs: 3000,
    softStallSec: 360,
    partialStallSec: 300,
    timeoutSec: 720,
    separateDrift: false,
    allowCrlf: false,
    strictSchema: false,
    waitAll: false,
    once: false,
    json: false,
    help: false,
  };
  let i = 0;
  const needVal = (flag) => {
    if (i + 1 >= argv.length) throw new Error(`${flag} requires a value`);
    const v = argv[++i];
    if (typeof v !== 'string' || !v.trim() || v.startsWith('--')) {
      throw new Error(`${flag} requires a non-flag value (got "${String(v)}")`);
    }
    return v;
  };
  for (; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') { opts.help = true; continue; }
    if (arg === '--json') { opts.json = true; continue; }
    if (arg === '--once') { opts.once = true; continue; }
    if (arg === '--separate-drift') { opts.separateDrift = true; continue; }
    if (arg === '--allow-crlf') { opts.allowCrlf = true; continue; }
    if (arg === '--strict-schema') { opts.strictSchema = true; continue; }
    if (arg === '--wait-all') { opts.waitAll = true; continue; }
    if (arg === '--manifest') { opts.manifest = needVal('--manifest'); continue; }
    if (arg === '--expected-manifest-sha256') { opts.expectedManifestSha256 = needVal('--expected-manifest-sha256'); continue; }
    if (arg === '--report-dir') { opts.reportDir = needVal('--report-dir'); continue; }
    if (arg === '--receipt-dir') { opts.receiptDir = needVal('--receipt-dir'); continue; }
    if (arg === '--verified-dir') { opts.verifiedDir = needVal('--verified-dir'); continue; }
    if (arg === '--root') { opts.root = needVal('--root'); continue; }
    if (arg === '--contract') { opts.contract = needVal('--contract'); continue; }
    if (arg === '--scan-ms') { opts.scanMs = Number(needVal('--scan-ms')); continue; }
    if (arg === '--settle-ms') { opts.settleMs = Number(needVal('--settle-ms')); continue; }
    if (arg === '--soft-stall-sec') { opts.softStallSec = Number(needVal('--soft-stall-sec')); continue; }
    if (arg === '--partial-stall-sec') { opts.partialStallSec = Number(needVal('--partial-stall-sec')); continue; }
    if (arg === '--timeout-sec') { opts.timeoutSec = Number(needVal('--timeout-sec')); continue; }
    throw new Error(`Unknown argument: ${arg}`);
  }
  for (const [k, v, maxVal] of [
    ['--scan-ms', opts.scanMs, MAX_TIMER_MS],
    ['--settle-ms', opts.settleMs, MAX_TIMER_MS - 1000],
    ['--soft-stall-sec', opts.softStallSec, Math.floor(MAX_TIMER_MS / 1000)],
    ['--partial-stall-sec', opts.partialStallSec, Math.floor(MAX_TIMER_MS / 1000)],
    ['--timeout-sec', opts.timeoutSec, Math.floor(MAX_TIMER_MS / 1000)],
  ]) {
    if (!Number.isFinite(v) || v < 0 || v > maxVal) throw new Error(`Invalid numeric value for ${k} (must be 0..${maxVal})`);
  }
  return opts;
}

function usageText() {
  return [
    'Usage: dot-watch --manifest <manifest.json> --report-dir <attempt-sink-dir> [options]',
    '',
    'Options:',
    '  --manifest <file>                  Staged manifest.json (required; bounded 16 MiB strict UTF-8)',
    '  --expected-manifest-sha256 <hex>   Optional 64-hex SHA-256 pin for --manifest (exit 2 on mismatch)',
    '  --report-dir <dir>                 Attempt sink directory (strictly read-only; zero sidecars written)',
    '  --receipt-dir <dir>                Trusted control-plane dir for per-slice and batch JSON receipts (must be disjoint from --verified-dir, --report-dir, --root)',
    '  --verified-dir <dir>               Trusted control-plane dir for exclusive write-once, SHA-256-verified copies (must be disjoint from --receipt-dir, --report-dir, --root)',
    '  --root <dir>                       Optional live workspace root for drift checks',
    '  --contract <kind>                  audit-findings-v2 | design-md | heal-v2 (defaults to manifest.contract, fallback audit-findings-v2)',
    '  --scan-ms <ms>                     Periodic fallback scan interval (default: 5000)',
    '  --settle-ms <ms>                   (dev,ino,size,sha256) quiescence window (default: 3000; >= 3000 required in publish mode)',
    '  --soft-stall-sec <sec>             Soft stall warning with 0 files (default: 360)',
    '  --partial-stall-sec <sec>          Soft stall warning after first file arrives (default: 300)',
    '  --timeout-sec <sec>                Soft deadline returning exit 4 (default: 720)',
    '  --separate-drift                   Return exit 3 (DRIFT_ONLY) strictly on pure workspace drift (requires --root)',
    '  --allow-crlf                       Allow CRLF line endings (default: strict LF-only)',
    '  --strict-schema                    Enforce full audit-findings-v2 schema (headers, fenced JSON findings, multi-slice coverage)',
    '  --wait-all                         Defer non-security citation/contract slice failures until remaining slices arrive or timeout (still fails closed exit 2)',
    '  --once                             Single non-publishing inspection pass (exit 0/2/3/4)',
    '  --json                             Emit structured JSON output on every exit code (except -h/--help)',
  ].join('\n');
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    const rp = realpathSync.native || realpathSync;
    return pathKey(rp(process.argv[1])) === pathKey(rp(fileURLToPath(import.meta.url)));
  } catch {
    return pathKey(process.argv[1]) === pathKey(fileURLToPath(import.meta.url));
  }
}

export async function runCli(argv = process.argv.slice(2)) {
  const wantsJson = Array.isArray(argv) && argv.includes('--json');
  try {
    const opts = parseArgs(argv);
    if (opts.help) {
      process.stdout.write(`${usageText()}\n`);
      return 0;
    }
    checkNodeVersion();
    if (!opts.manifest || !opts.reportDir) {
      throw new Error('Both --manifest <file> and --report-dir <dir> are required');
    }
    if (!existsSync(opts.manifest)) throw new Error(`Manifest file not found: ${opts.manifest}`);
    const res = await watchDotBurst({
      manifestPath: opts.manifest,
      expectedManifestSha256: opts.expectedManifestSha256,
      reportDir: opts.reportDir,
      receiptDir: opts.receiptDir,
      verifiedDir: opts.verifiedDir,
      rootDir: opts.root,
      contract: opts.contract,
      scanMs: opts.scanMs,
      settleMs: opts.settleMs,
      softStallSec: opts.softStallSec,
      partialStallSec: opts.partialStallSec,
      timeoutSec: opts.timeoutSec,
      separateDrift: opts.separateDrift,
      allowCrlf: opts.allowCrlf,
      strictSchema: opts.strictSchema,
      waitAll: opts.waitAll,
      once: opts.once,
      allowShortSettle: false,
      onSoftStall: (ev) => {
        process.stderr.write(`${JSON.stringify(ev)}\n`);
      },
    });
    const finalCode = Number.isInteger(res?.exitCode) ? res.exitCode : 1;
    if (opts.json) {
      process.stdout.write(`${JSON.stringify({ ...res, exitCode: finalCode }, null, 2)}\n`);
    } else {
      process.stdout.write(`[dot-watch] reason=${res.reason} exit=${finalCode} contract=${res.contract}\n`);
    }
    return finalCode;
  } catch (err) {
    const msg = err?.message || String(err);
    if (wantsJson) {
      process.stdout.write(`${JSON.stringify({
        exitCode: 1,
        ok: false,
        reason: 'CLI_ERROR',
        validatorVersion: VALIDATOR_VERSION,
        error: msg,
      }, null, 2)}\n`);
    } else {
      process.stderr.write(`Error: ${msg}\n`);
    }
    return 1;
  }
}

if (isMainModule()) {
  process.exitCode = await runCli(process.argv.slice(2));
}
// END_BLOCK_CLI
