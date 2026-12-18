#!/usr/bin/env node
// START_MODULE_CONTRACT
// PURPOSE: Single-writer zero-dependency SQLite WAL job queue, capacity ledger, and decision store for file-based review bursts.
// SCOPE: Strictly split trusted control plane separate from source repo and untrusted --local-out sink; atomic BEGIN IMMEDIATE transactions with monotonic busy deadline, read-only DB opener for inspect/dry-run commands, manifest-bound Witness Firewall Layer 3 receipts, per-slice output digest verification, consumer-owned ack, rev CAS, SEND_INTENT -> UNKNOWN_DELIVERY (exit 5, zero auto-retry), backpressure, and monotonic event cursor seq.
// DEPENDS: Node.js built-ins (lazy node:sqlite via ../lib/node-version.mjs); ../lib/paths.mjs; ./stage-dot-pack.mjs.
// LINKS: ../skills/dot-harness/SKILL.md; stage-dot-pack.mjs; dot-watch.mjs; triage-dot-output.mjs.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// rejectDuplicateJsonKeys: Strict RFC-8259 raw JSON scanner with nesting bound rejecting duplicate object keys before JSON.parse.
// canonicalizeNoReparseAncestors / validateControlDir / defaultControlDirForRepo: Validate trusted control-plane paths (macOS firm-link aware, native segments, OneDrive & overlap refusal, XDG/macOS/Windows defaults).
// openQueueDb / withImmediateTx / withDeferredReadTx: Lazy node:sqlite opener separating read-only existing DBs from versioned initialization/migration, with monotonic busy deadline.
// loadPolicy: Verify policy.json schemaVersion, policySha256 integrity, controlDir binding, and repo/localOut disjointness.
// computeDedupKey: Deterministic SHA-256 over canonical job semantics (including consumer, isolation, output, width, files, base, contract).
// initQueue / enqueueJob / popBurst / stageAttempt / permitAttempt / recordReceipt / ackAttempt / getStatus / setPaused / cancelJob / planGc: Queue lifecycle operations with exit codes 0..6.
// parseArgs / runCli: Command-scoped CLI parser with missing-value checks and zero DB mutation on invalid usage.
// END_MODULE_MAP

import { randomBytes } from 'node:crypto';
import { closeSync, constants as fsConstants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, realpathSync, renameSync, rmdirSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkNodeVersion, loadNodeSqlite } from '../lib/node-version.mjs';
import { inspectNoReparsePath, isValidFlatMdFilename, isWithinRoot, pathKey, realPathNative, splitNativeSegments } from '../lib/paths.mjs';
import {
  GateRefusalError,
  MAX_COMPACT_PROMPT_BYTES,
  MAX_PACK_TOKENS,
  MAX_SLICES,
  UsageError,
  VALID_CONTRACTS,
  VALID_MODES,
  buildCompactPrompt,
  classifyForbiddenPath,
  computeNeedleFileDigests,
  computeWitnessPolicyBinding,
  detectSecret,
  sha256Buf,
  sha256Hex,
  stageDotPack,
  validateLocalOutDir,
} from './stage-dot-pack.mjs';

export const QUEUE_SCHEMA_VERSION = 1;
const DB_USER_VERSION = 3;
const MAX_VERIFIED_COPY_BYTES = 16 * 1024 * 1024;
const O_NOFOLLOW_FLAG = typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
const VALID_EXECUTORS = Object.freeze(['dot', 'codex']);
const VALID_DURATIONS = Object.freeze(['standard', 'heavy']);
const VALID_EFFORTS = Object.freeze(['low', 'medium', 'high', 'max']);
const SINGLE_CONTEXT_MODES = Object.freeze(new Set(['direct', 'light', 'deep', 'persistent']));

function isExplicitSingleContextMode(jobPayload) {
  return Boolean(jobPayload?.modeExplicit && SINGLE_CONTEXT_MODES.has(String(jobPayload.mode || '').trim().toLowerCase()));
}

function requiresWitnessFirewall(contract) {
  return String(contract || '').trim().toLowerCase() === 'heal-v2';
}

function normalizeOutputKey(name) {
  return String(name || '').normalize('NFC').toLowerCase();
}

function resolveBurstMode(jobPayloads) {
  if (!Array.isArray(jobPayloads) || jobPayloads.length === 0) return 'deep';
  if (jobPayloads.length === 1) return String(jobPayloads[0]?.mode || 'deep').trim().toLowerCase();
  const explicitModes = new Set(
    jobPayloads
      .filter((j) => j?.modeExplicit && typeof j.mode === 'string')
      .map((j) => j.mode.trim().toLowerCase()),
  );
  if (explicitModes.has('ultra')) return 'ultra';
  return 'sharded';
}

function fitsCompactPromptBudget(jobPayloads, policy, { safetyMarginBytes = 0 } = {}) {
  if (!Array.isArray(jobPayloads) || jobPayloads.length === 0) return true;
  const first = jobPayloads[0];
  const resolvedMode = resolveBurstMode(jobPayloads);
  const effectiveEffort = first.effort ? String(first.effort).trim().toLowerCase() : null;
  const rawModel = typeof first.model === 'string' ? first.model.trim() : '';
  const requestedModel = rawModel && rawModel.toLowerCase() !== 'default' ? rawModel : null;
  const expectedOutputs = jobPayloads.map((j, i) => j.expectedOutput || `slice-${i + 1}.md`);
  const sampleBurstId = 'b-000000000000';
  const sampleAttemptId = 'att-0000000000000000';
  const sampleNonce = '0'.repeat(32);
  const sampleSinkDir = path.join(policy.localOutDir, 'runs', sampleAttemptId);
  const sampleStageDir = path.join(policy.controlDir || policy.localOutDir, 'staged', `${sampleAttemptId}-000000000000`);
  const packs = jobPayloads.map((_, i) => ({ file: `${sampleBurstId}-pack-${i + 1}.txt` }));
  const slices = jobPayloads.map((_, i) => ({ sliceId: i + 1, packFiles: [`${sampleBurstId}-pack-${i + 1}.txt`] }));
  const combinedTask = jobPayloads.map((j, i) => `Slice ${i + 1}: ${j.task}`).join(' | ');
  try {
    const promptText = buildCompactPrompt({
      mode: resolvedMode,
      effort: effectiveEffort,
      ...(requestedModel ? { requestedModel } : {}),
      task: combinedTask,
      exitCriterion: first.exitCriterion || '',
      contract: first.contract || 'audit-findings-v2',
      delivery: 'local-disk',
      localOut: sampleSinkDir,
      stageOutDir: sampleStageDir,
      expectedOutputs,
      burstId: sampleBurstId,
      attemptId: sampleAttemptId,
      nonce: sampleNonce,
      hostChecks: first.hostChecks || '',
      qualityBar: first.qualityBar || '',
      manifestFile: `${sampleBurstId}-manifest.json`,
      manifestSha256: '0'.repeat(64),
      packs,
      slices,
    });
    return Buffer.byteLength(promptText, 'utf8') + safetyMarginBytes <= MAX_COMPACT_PROMPT_BYTES;
  } catch {
    return false;
  }
}
const VALID_ISOLATIONS = Object.freeze(['BLIND', 'SCOPED_ONLY']);
const VALID_RECEIPT_EVENTS = Object.freeze(['accepted', 'unknown_delivery', 'slice_ready', 'batch_valid', 'finished', 'blocked']);
const STALE_INIT_LOCK_MIN_AGE_MS = 1_000;
const MAX_INIT_LOCK_BYTES = 4096;
const CONTROL_BLOCKED_SEGMENTS = new Set([
  `.${'gemini'}`,
  '.codex',
  `.${'claude'}`,
  `.${'agents'}`,
  '.ssh',
  '.git',
]);
const ALLOWED_JOB_KEYS = new Set([
  'projectId',
  'scopeId',
  'task',
  'files',
  'gitTree',
  'base',
  'paths',
  'allowWholeRepo',
  'contract',
  'tier',
  'duration',
  'allowedExecutor',
  'isolation',
  'consumer',
  'model',
  'effort',
  'mode',
  'requiredWidth',
  'estInputTokens',
  'ttlSec',
  'expectedOutput',
  'hostChecks',
  'qualityBar',
  'exitCriterion',
  'witness_firewall_verified',
  'witnessFirewallReceipt',
  'strictModelProof',
]);
const ALLOWED_FILE_OBJ_KEYS = new Set(['rel', 'sha256', 'hashDomain']);
const ALLOWED_RECEIPT_KEYS = new Set([
  'schemaVersion',
  'manifestSha256',
  'policyBindingSha256',
  'coveragePhases',
  'needleCount',
  'needleFileCount',
  'scannedArtifactsSha256',
  'verified',
]);
const REQUIRED_WITNESS_COVERAGE_PHASES = Object.freeze(['raw-input', 'normalized-input', 'final-emitted']);
const DEFAULT_T1_COALESCE_MS = 15_000;
const DEFAULT_MAX_UNTRIAGED_BATCHES = 2;
const DEFAULT_TTL_T0_T1_SEC = 4 * 3600;
const DEFAULT_TTL_T2_T4_SEC = 12 * 3600;
const MAX_TTL_SEC = 30 * 24 * 3600;
const DEFAULT_MAX_NORMAL_TOKENS = 100_000;
const MAX_JSON_FILE_BYTES = 4 * 1024 * 1024;
const MAX_JSON_DEPTH = 32;
const DEFAULT_BUSY_DEADLINE_MS = 5_000;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const SHA256_PIN_RE = /^(?:[0-9a-f]{12}|[0-9a-f]{64})$/i;
const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });

// START_BLOCK_RAW_JSON_AND_CONTAINMENT
export function rejectDuplicateJsonKeys(raw) {
  const s = String(raw || '');
  let i = 0;
  const n = s.length;
  function skipWs() {
    while (i < n && (s[i] === ' ' || s[i] === '\t' || s[i] === '\r' || s[i] === '\n')) i += 1;
  }
  function parseStr() {
    if (s[i] !== '"') throw new GateRefusalError('invalid-json', '<json>', 'Expected JSON string');
    const start = i;
    i += 1;
    while (i < n) {
      const ch = s[i];
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') {
        i += 1;
        try {
          return JSON.parse(s.slice(start, i));
        } catch {
          throw new GateRefusalError('invalid-json', '<json>', 'Invalid JSON string literal');
        }
      }
      i += 1;
    }
    throw new GateRefusalError('invalid-json', '<json>', 'Unterminated JSON string');
  }
  function parseVal(depth) {
    if (depth > MAX_JSON_DEPTH) {
      throw new GateRefusalError('invalid-json', '<json>', `JSON nesting exceeds maximum depth (${MAX_JSON_DEPTH})`);
    }
    skipWs();
    if (i >= n) throw new GateRefusalError('invalid-json', '<json>', 'Unexpected end of JSON');
    const ch = s[i];
    if (ch === '"') { parseStr(); return; }
    if (ch === '{') {
      i += 1;
      skipWs();
      const keys = new Set();
      if (s[i] === '}') { i += 1; return; }
      while (i < n) {
        skipWs();
        const k = parseStr();
        if (keys.has(k)) {
          throw new GateRefusalError('duplicate-json-key', '<json>', 'Refused duplicate JSON object key');
        }
        keys.add(k);
        skipWs();
        if (s[i] !== ':') throw new GateRefusalError('invalid-json', '<json>', 'Expected ":" in JSON object');
        i += 1;
        parseVal(depth + 1);
        skipWs();
        if (s[i] === ',') { i += 1; continue; }
        if (s[i] === '}') { i += 1; return; }
        throw new GateRefusalError('invalid-json', '<json>', 'Expected "," or "}" in JSON object');
      }
      throw new GateRefusalError('invalid-json', '<json>', 'Unterminated JSON object');
    }
    if (ch === '[') {
      i += 1;
      skipWs();
      if (s[i] === ']') { i += 1; return; }
      while (i < n) {
        parseVal(depth + 1);
        skipWs();
        if (s[i] === ',') { i += 1; continue; }
        if (s[i] === ']') { i += 1; return; }
        throw new GateRefusalError('invalid-json', '<json>', 'Expected "," or "]" in JSON array');
      }
      throw new GateRefusalError('invalid-json', '<json>', 'Unterminated JSON array');
    }
    while (i < n && !/[\s,\]}]/.test(s[i])) i += 1;
  }
  parseVal(0);
  skipWs();
  if (i !== n) throw new GateRefusalError('invalid-json', '<json>', 'Trailing tokens after JSON value');
}

function readBoundedJsonText(filePath, label = '--job', maxBytes = MAX_JSON_FILE_BYTES) {
  let fd = null;
  try {
    const flags = fsConstants.O_RDONLY
      | (typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0)
      | (typeof fsConstants.O_NONBLOCK === 'number' ? fsConstants.O_NONBLOCK : 0);
    fd = openSync(filePath, flags);
    const fst = fstatSync(fd, { bigint: true });
    if (!fst.isFile()) throw new UsageError(`${label} must be a regular file`);
    if (fst.size > BigInt(maxBytes)) throw new UsageError(`${label} exceeds ${maxBytes} byte cap`);
    const chunks = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const rem = (maxBytes + 1) - total;
      const n = readSync(fd, buf, 0, Math.min(buf.length, rem), null);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) throw new UsageError(`${label} grew past ${maxBytes} byte cap`);
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return UTF8_FATAL.decode(Buffer.concat(chunks, total));
  } catch (err) {
    if (err instanceof UsageError || err instanceof GateRefusalError) throw err;
    if (err && err.code === 'ENOENT') throw new UsageError(`File not found for ${label}`);
    if (err && err.code === 'ELOOP') throw new GateRefusalError('reparse-point', label, `Refused symlink for ${label}`);
    throw new UsageError(`Cannot read ${label}: ${err?.message || String(err)}`);
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function getCloudSyncRoots() {
  const roots = [];
  for (const k of ['OneDrive', 'OneDriveCommercial', 'OneDriveConsumer']) {
    const v = process.env[k];
    if (v && v.trim()) {
      try { roots.push(realPathNative(path.resolve(v.trim()))); } catch { roots.push(path.resolve(v.trim())); }
    }
  }
  return roots;
}

function getOsDirs(cand, { allowRootHomeSubdir = false } = {}) {
  const dirs = [];
  if (process.platform === 'win32') {
    for (const k of ['SystemRoot', 'WINDIR', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData']) {
      if (process.env[k]) dirs.push(process.env[k]);
    }
    const root = path.parse(cand).root || 'C:\\';
    for (const top of ['Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'System Volume Information', '$Recycle.Bin']) {
      dirs.push(path.join(root, top));
    }
  } else {
    dirs.push('/etc', '/private/etc', '/private/var/run', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/boot', '/dev', '/proc', '/sys', '/System', '/Library', '/Applications');
    if (!allowRootHomeSubdir) dirs.push('/root');
  }
  return dirs;
}

export function canonicalizeNoReparseAncestors(rawPath, label) {
  const inspected = inspectNoReparsePath(rawPath, {
    label,
    allowMissingTail: true,
    allowTilde: true,
    checkPortableSegments: true,
    expectKind: 'dir',
  });
  if (!inspected.ok) {
    throw new GateRefusalError(inspected.reason, label, inspected.detail);
  }
  return inspected.canonicalPath;
}

export function validateControlDir(rawControlDir, { forbiddenRoots = [] } = {}) {
  const canonical = canonicalizeNoReparseAncestors(rawControlDir, '--control-dir');
  const forbidden = classifyForbiddenPath(canonical);
  if (forbidden) {
    throw new GateRefusalError('blocked-filename', '--control-dir', `Refused --control-dir blocked path (${forbidden})`, { policyRule: forbidden });
  }

  const parsed = path.parse(canonical);
  if (pathKey(canonical) === pathKey(parsed.root)) {
    throw new GateRefusalError('control-dir-root', '--control-dir', 'Refused --control-dir at filesystem root');
  }
  let realHome = path.resolve(os.homedir());
  try { realHome = realPathNative(realHome); } catch { /* fallback */ }
  if (pathKey(canonical) === pathKey(realHome) || pathKey(canonical) === pathKey(os.homedir())) {
    throw new GateRefusalError('control-dir-home', '--control-dir', 'Refused --control-dir at user home root');
  }

  const segs = splitNativeSegments(canonical, parsed.root);
  for (const seg of segs) {
    if (CONTROL_BLOCKED_SEGMENTS.has(seg.toLowerCase())) {
      throw new GateRefusalError('control-dir-protected-dot', '--control-dir', `Refused --control-dir inside protected dot-directory (${seg})`);
    }
  }
  // Allow root-owned Linux containers to place state in a subdirectory under /root (while still refusing /root itself above).
  const isRootContainerUser = process.platform !== 'win32'
    && typeof process.getuid === 'function'
    && process.getuid() === 0
    && pathKey(realHome) === pathKey('/root');
  for (const osDir of getOsDirs(canonical, { allowRootHomeSubdir: isRootContainerUser })) {
    if (isWithinRoot(canonical, osDir)) {
      throw new GateRefusalError('control-dir-os-dir', '--control-dir', 'Refused --control-dir inside OS directory');
    }
  }
  for (const cloudRoot of getCloudSyncRoots()) {
    if (isWithinRoot(canonical, cloudRoot)) {
      throw new GateRefusalError(
        'control-dir-cloud-synced',
        '--control-dir',
        'Refused --control-dir inside cloud-synced OneDrive directory. Choose a local non-synced path such as C:\\dev\\dot-harness-state or %LOCALAPPDATA%\\dot-harness.',
      );
    }
  }
  for (const fr of forbiddenRoots) {
    if (!fr) continue;
    if (isWithinRoot(canonical, fr) || isWithinRoot(fr, canonical)) {
      throw new GateRefusalError('control-dir-overlap', '--control-dir', 'Refused --control-dir overlapping repo or --local-out');
    }
  }
  return canonical;
}

export function defaultControlDirForRepo(canonicalRepo, {
  platform = process.platform,
  env = process.env,
  homedir = os.homedir(),
  namespace = 'dot-harness',
} = {}) {
  const pathImpl = platform === 'win32' ? path.win32 : (platform === process.platform ? path : path.posix);
  const slug = pathImpl.basename(canonicalRepo).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 24) || 'repo';
  const hash8 = sha256Hex(pathKey(canonicalRepo, platform)).slice(0, 8);
  let base;
  if (platform === 'win32') {
    base = (env.LOCALAPPDATA && env.LOCALAPPDATA.trim())
      ? env.LOCALAPPDATA.trim()
      : pathImpl.join(homedir, 'AppData', 'Local');
  } else if (platform === 'darwin') {
    const xdg = env.XDG_STATE_HOME && env.XDG_STATE_HOME.trim();
    base = (xdg && pathImpl.isAbsolute(xdg))
      ? xdg
      : pathImpl.join(homedir, 'Library', 'Application Support');
  } else {
    const xdg = env.XDG_STATE_HOME && env.XDG_STATE_HOME.trim();
    base = (xdg && pathImpl.isAbsolute(xdg))
      ? xdg
      : pathImpl.join(homedir, '.local', 'state');
  }
  return pathImpl.join(base, namespace, `${slug}-${hash8}`);
}

export function atomicWriteJson(destPath, obj) {
  const dir = path.dirname(destPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.tmp-${process.pid}-${randomBytes(6).toString('hex')}`);
  try {
    writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    renameSync(tmp, destPath);
  } catch (err) {
    try { if (existsSync(tmp)) unlinkSync(tmp); } catch { /* ignore */ }
    throw err;
  }
}

function validateSafeFlatMdName(name) {
  return isValidFlatMdFilename(name);
}

function isSqliteBusyOrLockedError(err) {
  if (!err || err instanceof GateRefusalError || err instanceof UsageError) return false;
  if (err.errcode === 5 || err.errcode === 6) return true;
  if (/^SQLITE_(?:BUSY|LOCKED)/i.test(String(err.errstr || ''))) return true;
  return /^(?:database is locked|database table is locked|database schema is locked)/i.test(String(err.message || '').trim());
}
// END_BLOCK_RAW_JSON_AND_CONTAINMENT

// START_BLOCK_SQLITE_LEDGER
const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  paused INTEGER NOT NULL DEFAULT 0,
  pause_reason TEXT,
  rev INTEGER NOT NULL DEFAULT 1,
  consecutive_stalls INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO meta (id, paused, pause_reason, rev, consecutive_stalls) VALUES (1, 0, NULL, 1, 0);

CREATE TABLE IF NOT EXISTS policy_binding (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  control_dir TEXT NOT NULL,
  repo_dir TEXT NOT NULL,
  local_out_dir TEXT NOT NULL,
  policy_sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
  job_id TEXT PRIMARY KEY,
  dedup_key TEXT NOT NULL,
  tier INTEGER NOT NULL,
  contract TEXT NOT NULL,
  duration TEXT NOT NULL,
  allowed_executor TEXT NOT NULL,
  isolation TEXT NOT NULL,
  consumer TEXT NOT NULL,
  model TEXT NOT NULL,
  effort TEXT NOT NULL,
  required_width INTEGER NOT NULL,
  est_input_tokens INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL,
  rev INTEGER NOT NULL DEFAULT 1,
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_active_dedup
  ON jobs(dedup_key)
  WHERE state NOT IN ('CONSUMED', 'CANCELLED', 'EXPIRED', 'FAILED');

CREATE TABLE IF NOT EXISTS attempts (
  attempt_id TEXT PRIMARY KEY,
  burst_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  executor TEXT NOT NULL,
  contract TEXT NOT NULL,
  duration TEXT NOT NULL,
  state TEXT NOT NULL,
  result_state TEXT NOT NULL,
  manifest_sha256 TEXT,
  manifest_path TEXT,
  prompt_path TEXT,
  prompt_sha256 TEXT,
  prompt_bytes INTEGER,
  batch_sha256 TEXT,
  witness_receipt_json TEXT,
  sink_dir TEXT NOT NULL,
  rev INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS attempt_slices (
  attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id) ON DELETE CASCADE,
  slice_id INTEGER NOT NULL,
  expected_output TEXT NOT NULL,
  expected_output_lower TEXT NOT NULL,
  job_id TEXT NOT NULL REFERENCES jobs(job_id),
  pack_sha256 TEXT,
  output_sha256 TEXT,
  consumed_by TEXT,
  consumed_at INTEGER,
  PRIMARY KEY (attempt_id, slice_id),
  UNIQUE (attempt_id, expected_output_lower)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
  request_id TEXT PRIMARY KEY,
  op TEXT NOT NULL,
  request_sha256 TEXT NOT NULL,
  response_json TEXT NOT NULL,
  exit_code INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  job_id TEXT,
  attempt_id TEXT,
  kind TEXT NOT NULL,
  reason TEXT,
  sha256 TEXT
);
`;

const REQUIRED_TABLES = Object.freeze(['meta', 'policy_binding', 'jobs', 'attempts', 'attempt_slices', 'idempotency_keys', 'events']);

function sleepSyncMs(ms) {
  const sab = new SharedArrayBuffer(4);
  const ia = new Int32Array(sab);
  Atomics.wait(ia, 0, 0, Math.max(1, ms));
}

function execWithDeadline(db, sql, deadlineMono) {
  while (true) {
    try {
      db.exec(sql);
      return;
    } catch (err) {
      if (isSqliteBusyOrLockedError(err) && performance.now() < deadlineMono) {
        sleepSyncMs(Math.min(25, Math.max(5, Math.floor(deadlineMono - performance.now()))));
        continue;
      }
      throw err;
    }
  }
}

export function openQueueDb(controlDir, { initialize = false, readonly = false } = {}) {
  const { DatabaseSync } = loadNodeSqlite();
  const dbPath = path.join(controlDir, 'queue.sqlite');

  if (!initialize && !existsSync(dbPath)) {
    throw new GateRefusalError(
      'queue-not-initialized',
      '--queue',
      `Queue database not found (${path.basename(controlDir)}/queue.sqlite); run init first`,
    );
  }

  const db = new DatabaseSync(dbPath, {
    timeout: DEFAULT_BUSY_DEADLINE_MS,
    ...(readonly ? { readOnly: true } : {}),
  });

  try {
    const deadlineMono = performance.now() + DEFAULT_BUSY_DEADLINE_MS;
    execWithDeadline(db, `PRAGMA busy_timeout = ${DEFAULT_BUSY_DEADLINE_MS};`, deadlineMono);
    execWithDeadline(db, 'PRAGMA foreign_keys = ON;', deadlineMono);

    const verRow = db.prepare('PRAGMA user_version;').get();
    const curVer = Number(verRow?.user_version || 0);
    if (curVer > DB_USER_VERSION) {
      throw new GateRefusalError(
        'unsupported-schema-version',
        '--queue',
        `Queue DB schema version ${curVer} is newer than supported version ${DB_USER_VERSION}`,
      );
    }

    if (initialize) {
      const jm = db.prepare('PRAGMA journal_mode = WAL;').get();
      const modeVal = String(jm?.journal_mode || '').toLowerCase();
      if (modeVal !== 'wal') {
        throw new GateRefusalError('sqlite-wal-unavailable', '--control-dir', `SQLite failed to enable WAL mode (got "${modeVal || 'unknown'}")`);
      }
      execWithDeadline(db, 'PRAGMA synchronous = FULL;', deadlineMono);
      withImmediateTx(db, () => {
        const recheck = Number(db.prepare('PRAGMA user_version;').get()?.user_version || 0);
        if (recheck > DB_USER_VERSION) {
          throw new GateRefusalError(
            'unsupported-schema-version',
            '--queue',
            `Queue DB schema version ${recheck} is newer than supported version ${DB_USER_VERSION}`,
          );
        }
        db.exec(SCHEMA_SQL);
        const cols = db.prepare('PRAGMA table_info(attempts)').all();
        if (!cols.some((c) => c.name === 'batch_sha256')) db.exec('ALTER TABLE attempts ADD COLUMN batch_sha256 TEXT;');
        if (!cols.some((c) => c.name === 'witness_receipt_json')) db.exec('ALTER TABLE attempts ADD COLUMN witness_receipt_json TEXT;');
        if (!cols.some((c) => c.name === 'prompt_sha256')) db.exec('ALTER TABLE attempts ADD COLUMN prompt_sha256 TEXT;');
        if (!cols.some((c) => c.name === 'prompt_bytes')) db.exec('ALTER TABLE attempts ADD COLUMN prompt_bytes INTEGER;');
        db.exec(`PRAGMA user_version = ${DB_USER_VERSION};`);
      });
      return db;
    }

    const existingTables = new Set(
      db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((r) => r.name),
    );
    if (!REQUIRED_TABLES.every((t) => existingTables.has(t))) {
      throw new GateRefusalError(
        'queue-not-initialized',
        '--queue',
        readonly
          ? 'Queue database schema is incomplete or uninitialized'
          : 'Queue database schema is incomplete or uninitialized; run init first',
      );
    }

    const jmRow = db.prepare('PRAGMA journal_mode;').get();
    const modeVal = String(jmRow?.journal_mode || '').toLowerCase();
    if (modeVal !== 'wal') {
      throw new GateRefusalError(
        'invalid-journal-mode',
        '--queue',
        `Queue database journal_mode must be "wal" (got "${modeVal || 'unknown'}")`,
      );
    }

    const policy = loadPolicy(controlDir);
    const pb = db.prepare('SELECT control_dir, repo_dir, local_out_dir, policy_sha256 FROM policy_binding WHERE id = 1').get();
    if (!pb) {
      throw new GateRefusalError(
        'partial-queue-state',
        '--queue',
        'Queue database policy_binding row is missing; recover original queue state or reinitialize',
      );
    }
    const bindingMatches = pathKey(pb.control_dir) === pathKey(policy.controlDir)
      && pathKey(pb.repo_dir) === pathKey(policy.repoDir)
      && pathKey(pb.local_out_dir) === pathKey(policy.localOutDir)
      && String(pb.policy_sha256 || '').toLowerCase() === String(policy.policySha256 || '').toLowerCase();
    if (!bindingMatches) {
      throw new GateRefusalError(
        'policy-binding-mismatch',
        '--queue',
        'Queue database policy_binding disagrees with policy.json',
      );
    }

    if (readonly) {
      return db;
    }

    execWithDeadline(db, 'PRAGMA synchronous = FULL;', deadlineMono);
    if (curVer < DB_USER_VERSION) {
      withImmediateTx(db, () => {
        const recheck = Number(db.prepare('PRAGMA user_version;').get()?.user_version || 0);
        if (recheck > DB_USER_VERSION) {
          throw new GateRefusalError(
            'unsupported-schema-version',
            '--queue',
            `Queue DB schema version ${recheck} is newer than supported version ${DB_USER_VERSION}`,
          );
        }
        if (recheck < DB_USER_VERSION) {
          const cols = db.prepare('PRAGMA table_info(attempts)').all();
          if (!cols.some((c) => c.name === 'batch_sha256')) db.exec('ALTER TABLE attempts ADD COLUMN batch_sha256 TEXT;');
          if (!cols.some((c) => c.name === 'witness_receipt_json')) db.exec('ALTER TABLE attempts ADD COLUMN witness_receipt_json TEXT;');
          if (!cols.some((c) => c.name === 'prompt_sha256')) db.exec('ALTER TABLE attempts ADD COLUMN prompt_sha256 TEXT;');
          if (!cols.some((c) => c.name === 'prompt_bytes')) db.exec('ALTER TABLE attempts ADD COLUMN prompt_bytes INTEGER;');
          db.exec(`PRAGMA user_version = ${DB_USER_VERSION};`);
        }
      });
    }
    return db;
  } catch (err) {
    try { db.close(); } catch { /* ignore */ }
    throw err;
  }
}

export function withImmediateTx(db, fn, { maxWaitMs = DEFAULT_BUSY_DEADLINE_MS } = {}) {
  const budgetMs = Math.max(50, maxWaitMs);
  const deadlineMono = performance.now() + budgetMs;
  let originalBusyTimeout = DEFAULT_BUSY_DEADLINE_MS;
  try {
    const row = db.prepare('PRAGMA busy_timeout;').get();
    if (row && Number.isFinite(Number(row.timeout))) {
      originalBusyTimeout = Number(row.timeout);
    }
  } catch { /* keep default */ }

  try {
    while (true) {
      const remainingBefore = deadlineMono - performance.now();
      const nativeTimeout = Math.max(50, Math.min(5000, Math.ceil(remainingBefore)));
      try {
        db.exec(`PRAGMA busy_timeout = ${nativeTimeout};`);
      } catch { /* best-effort clamp */ }

      try {
        db.exec('BEGIN IMMEDIATE;');
      } catch (err) {
        if (isSqliteBusyOrLockedError(err) && performance.now() < deadlineMono) {
          const remaining = deadlineMono - performance.now();
          sleepSyncMs(Math.min(30, Math.max(5, Math.floor(remaining))));
          continue;
        }
        throw err;
      }

      if (performance.now() > deadlineMono) {
        try { db.exec('ROLLBACK;'); } catch { /* ignore */ }
        const timeoutErr = new Error(`SQLite busy deadline exceeded (${budgetMs}ms)`);
        timeoutErr.errcode = 5;
        timeoutErr.errstr = 'SQLITE_BUSY';
        throw timeoutErr;
      }

      try {
        const res = fn(db);
        db.exec('COMMIT;');
        return res;
      } catch (err) {
        try { db.exec('ROLLBACK;'); } catch { /* ignore */ }
        if (isSqliteBusyOrLockedError(err) && performance.now() < deadlineMono) {
          const remaining = deadlineMono - performance.now();
          sleepSyncMs(Math.min(30, Math.max(5, Math.floor(remaining))));
          continue;
        }
        throw err;
      }
    }
  } finally {
    try {
      db.exec(`PRAGMA busy_timeout = ${originalBusyTimeout};`);
    } catch { /* ignore */ }
  }
}

function withDeferredReadTx(db, fn) {
  db.exec('BEGIN DEFERRED;');
  try {
    const res = fn(db);
    db.exec('COMMIT;');
    return res;
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch { /* ignore */ }
    throw err;
  }
}

function appendEvent(db, { jobId = null, attemptId = null, kind, reason = null, sha256 = null, at = Date.now() }) {
  const stmt = db.prepare('INSERT INTO events (at, job_id, attempt_id, kind, reason, sha256) VALUES (?, ?, ?, ?, ?, ?)');
  const info = stmt.run(at, jobId, attemptId, kind, reason, sha256);
  return Number(info.lastInsertRowid);
}

function checkIdempotency(db, requestId, op, requestSha256) {
  if (!requestId) return null;
  const row = db.prepare('SELECT op, request_sha256, response_json, exit_code FROM idempotency_keys WHERE request_id = ?').get(requestId);
  if (!row) return null;
  if (row.op !== op || row.request_sha256 !== requestSha256) {
    throw new GateRefusalError('idempotency-conflict', requestId, `Refused conflicting replay for --request-id "${requestId}"`);
  }
  return { replayed: true, exitCode: Number(row.exit_code), payload: JSON.parse(row.response_json) };
}

function saveIdempotency(db, requestId, op, requestSha256, payload, exitCode = 0) {
  if (!requestId) return;
  db.prepare('INSERT INTO idempotency_keys (request_id, op, request_sha256, response_json, exit_code, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(requestId, op, requestSha256, JSON.stringify(payload), exitCode, Date.now());
}

export function loadPolicy(controlDir) {
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  const p = path.join(canonicalControl, 'policy.json');
  if (!existsSync(p)) {
    throw new GateRefusalError('queue-not-initialized', '--queue', `Queue not initialized (missing policy.json in ${path.basename(canonicalControl)})`);
  }
  const raw = readBoundedJsonText(p, 'policy.json');
  rejectDuplicateJsonKeys(raw);
  let policy;
  try {
    policy = JSON.parse(raw);
  } catch {
    throw new GateRefusalError('invalid-policy', 'policy.json', 'Malformed policy.json');
  }
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new GateRefusalError('invalid-policy', 'policy.json', 'policy.json must be a JSON object');
  }
  if (policy.schemaVersion !== QUEUE_SCHEMA_VERSION) {
    throw new GateRefusalError('invalid-policy', 'policy.json', `Unsupported policy schemaVersion (${policy.schemaVersion})`);
  }
  if (typeof policy.policySha256 !== 'string' || !SHA256_HEX_RE.test(policy.policySha256)) {
    throw new GateRefusalError('invalid-policy', 'policy.json', 'Missing or invalid policySha256 in policy.json');
  }
  const { policySha256, ...body } = policy;
  const computed = sha256Hex(JSON.stringify(body));
  if (computed !== policySha256.toLowerCase()) {
    throw new GateRefusalError('policy-hash-mismatch', 'policy.json', 'policy.json policySha256 verification failed');
  }
  if (typeof policy.controlDir !== 'string' || pathKey(policy.controlDir) !== pathKey(canonicalControl)) {
    throw new GateRefusalError('policy-binding-mismatch', 'policy.json', 'policy.json controlDir does not match queue directory');
  }
  if (typeof policy.repoDir !== 'string' || !policy.repoDir || typeof policy.localOutDir !== 'string' || !policy.localOutDir) {
    throw new GateRefusalError('invalid-policy', 'policy.json', 'policy.json missing repoDir or localOutDir binding');
  }
  if (
    isWithinRoot(policy.controlDir, policy.repoDir)
    || isWithinRoot(policy.repoDir, policy.controlDir)
    || isWithinRoot(policy.controlDir, policy.localOutDir)
    || isWithinRoot(policy.localOutDir, policy.controlDir)
    || isWithinRoot(policy.localOutDir, policy.repoDir)
    || isWithinRoot(policy.repoDir, policy.localOutDir)
  ) {
    throw new GateRefusalError('policy-binding-overlap', 'policy.json', 'policy.json paths overlap across trust zones');
  }
  return policy;
}
// END_BLOCK_SQLITE_LEDGER

// START_BLOCK_QUEUE_OPERATIONS
export function cleanupOwnedStageArtifacts(stageOutDir, ownedStageDirStat, createdArtifactIdentities = []) {
  // U-11 / A-#12: Verify parent stageOutDir (dev, ino) ownership FIRST before touching ANY child,
  // and skip unlink whenever item.dev or item.ino is missing or mismatched (fail closed, ZERO rmSync!).
  if (!stageOutDir || !ownedStageDirStat || !existsSync(stageOutDir)) return { unlinked: 0, removedDir: false };
  let dirSt;
  try {
    dirSt = lstatSync(stageOutDir, { bigint: true });
  } catch {
    return { unlinked: 0, removedDir: false };
  }
  if (
    dirSt.isSymbolicLink()
    || !dirSt.isDirectory()
    || dirSt.dev !== ownedStageDirStat.dev
    || dirSt.ino !== ownedStageDirStat.ino
  ) {
    return { unlinked: 0, removedDir: false };
  }
  let unlinked = 0;
  for (const item of createdArtifactIdentities || []) {
    if (!item || !item.path || !item.dev || !item.ino || !existsSync(item.path)) continue;
    try {
      const curSt = lstatSync(item.path, { bigint: true });
      if (curSt.isSymbolicLink() || !curSt.isFile()) continue;
      if (curSt.dev.toString() !== String(item.dev) || curSt.ino.toString() !== String(item.ino)) continue;
      unlinkSync(item.path);
      unlinked += 1;
    } catch { /* ignore individual file cleanup error */ }
  }
  let removedDir = false;
  try {
    const postDirSt = lstatSync(stageOutDir, { bigint: true });
    if (
      !postDirSt.isSymbolicLink()
      && postDirSt.isDirectory()
      && postDirSt.dev === ownedStageDirStat.dev
      && postDirSt.ino === ownedStageDirStat.ino
      && readdirSync(stageOutDir).length === 0
    ) {
      rmdirSync(stageOutDir);
      removedDir = true;
    }
  } catch { /* best-effort empty-dir rmdir */ }
  return { unlinked, removedDir };
}

function validateWitnessReceipt(rawReceipt, expectedPolicyBindingSha256 = null) {
  if (!rawReceipt || typeof rawReceipt !== 'object' || Array.isArray(rawReceipt)) {
    return { ok: false, detail: 'witnessFirewallReceipt must be a JSON object' };
  }
  for (const k of Object.keys(rawReceipt)) {
    if (!ALLOWED_RECEIPT_KEYS.has(k)) {
      return { ok: false, detail: 'witnessFirewallReceipt contains unsupported field' };
    }
  }
  if (rawReceipt.schemaVersion !== 2) {
    return { ok: false, detail: `witnessFirewallReceipt.schemaVersion must be 2 (got ${String(rawReceipt.schemaVersion ?? 'missing')}); re-stage with current dot-stage` };
  }
  if (rawReceipt.verified !== true) {
    return { ok: false, detail: 'witnessFirewallReceipt.verified must be true' };
  }
  if (typeof rawReceipt.manifestSha256 !== 'string' || !SHA256_HEX_RE.test(rawReceipt.manifestSha256.trim())) {
    return { ok: false, detail: 'witnessFirewallReceipt.manifestSha256 must be a 64-hex SHA-256' };
  }
  if (typeof rawReceipt.policyBindingSha256 !== 'string' || !SHA256_HEX_RE.test(rawReceipt.policyBindingSha256.trim())) {
    return { ok: false, detail: 'witnessFirewallReceipt.policyBindingSha256 must be a 64-hex SHA-256' };
  }
  if (expectedPolicyBindingSha256 && rawReceipt.policyBindingSha256.trim().toLowerCase() !== String(expectedPolicyBindingSha256).trim().toLowerCase()) {
    return { ok: false, detail: 'witnessFirewallReceipt.policyBindingSha256 does not match active witness policy digest' };
  }
  if (!Array.isArray(rawReceipt.coveragePhases)) {
    return { ok: false, detail: 'witnessFirewallReceipt.coveragePhases must be an array' };
  }
  const phaseSet = new Set(rawReceipt.coveragePhases.map((p) => String(p || '').trim()));
  for (const reqPhase of REQUIRED_WITNESS_COVERAGE_PHASES) {
    if (!phaseSet.has(reqPhase)) {
      return { ok: false, detail: `witnessFirewallReceipt.coveragePhases missing required phase "${reqPhase}"` };
    }
  }
  if (typeof rawReceipt.scannedArtifactsSha256 !== 'string' || !SHA256_HEX_RE.test(rawReceipt.scannedArtifactsSha256.trim())) {
    return { ok: false, detail: 'witnessFirewallReceipt.scannedArtifactsSha256 must be a 64-hex SHA-256' };
  }
  if (!Number.isInteger(rawReceipt.needleCount) || rawReceipt.needleCount < 1) {
    return { ok: false, detail: 'witnessFirewallReceipt.needleCount must be a positive integer >= 1' };
  }
  return {
    ok: true,
    receipt: {
      schemaVersion: 2,
      manifestSha256: rawReceipt.manifestSha256.trim().toLowerCase(),
      policyBindingSha256: rawReceipt.policyBindingSha256.trim().toLowerCase(),
      coveragePhases: [...REQUIRED_WITNESS_COVERAGE_PHASES],
      needleCount: rawReceipt.needleCount,
      ...(Number.isInteger(rawReceipt.needleFileCount) && rawReceipt.needleFileCount >= 1 ? { needleFileCount: rawReceipt.needleFileCount } : {}),
      scannedArtifactsSha256: rawReceipt.scannedArtifactsSha256.trim().toLowerCase(),
      verified: true,
    },
  };
}

/**
 * A-#13 (A-O-08): Atomically sweep strictly pre-send RESERVED/SEALED attempts whose linked job(s)
 * expired (effectiveNow >= expires_at). NEVER touches SEND_INTENT, ACCEPTED, or UNKNOWN_DELIVERY!
 * Surviving non-expired RESERVED sibling jobs return to QUEUED with original expires_at preserved.
 */
function sweepPreSendExpiry(db, effectiveNow, { targetAttemptId = null } = {}) {
  const expiredAttempts = [];
  const expiredJobs = [];
  const requeuedSiblings = [];

  if (!targetAttemptId) {
    db.prepare("UPDATE jobs SET state = 'EXPIRED', rev = rev + 1 WHERE state = 'QUEUED' AND expires_at <= ?").run(effectiveNow);
  }

  const candidateAttempts = targetAttemptId
    ? db.prepare(`
        SELECT DISTINCT a.attempt_id, a.state, a.rev
        FROM attempts a
        JOIN attempt_slices s ON s.attempt_id = a.attempt_id
        JOIN jobs j ON j.job_id = s.job_id
        WHERE a.attempt_id = ?
          AND a.state IN ('RESERVED', 'SEALED')
          AND COALESCE(a.result_state, 'NONE') = 'NONE'
          AND j.expires_at <= ?
      `).all(targetAttemptId, effectiveNow)
    : db.prepare(`
        SELECT DISTINCT a.attempt_id, a.state, a.rev
        FROM attempts a
        JOIN attempt_slices s ON s.attempt_id = a.attempt_id
        JOIN jobs j ON j.job_id = s.job_id
        WHERE a.state IN ('RESERVED', 'SEALED')
          AND COALESCE(a.result_state, 'NONE') = 'NONE'
          AND j.expires_at <= ?
        ORDER BY a.created_at ASC, a.attempt_id ASC
      `).all(effectiveNow);

  for (const att of candidateAttempts) {
    const nextRev = Number(att.rev) + 1;
    const attUpd = db.prepare(`
      UPDATE attempts SET state = 'CANCELLED', rev = ?, updated_at = ?
      WHERE attempt_id = ? AND state IN ('RESERVED', 'SEALED') AND COALESCE(result_state, 'NONE') = 'NONE' AND rev = ?
    `).run(nextRev, effectiveNow, att.attempt_id, Number(att.rev));
    if (attUpd.changes !== 1) continue;

    const linkedJobs = db.prepare(`
      SELECT DISTINCT s.job_id, j.state, j.rev, j.expires_at
      FROM attempt_slices s
      JOIN jobs j ON j.job_id = s.job_id
      WHERE s.attempt_id = ?
      ORDER BY s.slice_id ASC
    `).all(att.attempt_id);

    const attExpiredJobs = [];
    const attRequeued = [];
    for (const lj of linkedJobs) {
      if (lj.state !== 'RESERVED') continue;
      if (Number(lj.expires_at) <= effectiveNow) {
        const u = db.prepare("UPDATE jobs SET state = 'EXPIRED', rev = rev + 1 WHERE job_id = ? AND state = 'RESERVED' AND rev = ?")
          .run(lj.job_id, Number(lj.rev));
        if (u.changes === 1) {
          attExpiredJobs.push(lj.job_id);
          expiredJobs.push(lj.job_id);
        }
      } else {
        const u = db.prepare("UPDATE jobs SET state = 'QUEUED', rev = rev + 1 WHERE job_id = ? AND state = 'RESERVED' AND rev = ?")
          .run(lj.job_id, Number(lj.rev));
        if (u.changes === 1) {
          attRequeued.push(lj.job_id);
          requeuedSiblings.push(lj.job_id);
        }
      }
    }

    appendEvent(db, {
      attemptId: att.attempt_id,
      jobId: attExpiredJobs[0] || null,
      kind: 'ATTEMPT_EXPIRED',
      reason: `expired=${attExpiredJobs.length},requeued=${attRequeued.length}`,
      at: effectiveNow,
    });
    expiredAttempts.push({
      attemptId: att.attempt_id,
      previousState: att.state,
      rev: nextRev,
      expiredJobs: attExpiredJobs,
      requeuedSiblings: attRequeued,
    });
  }

  return { expiredAttempts, expiredJobs, requeuedSiblings };
}

export function computeDedupKey(job) {
  const filesNorm = Array.isArray(job.files)
    ? job.files.map((f) => (typeof f === 'string'
      ? `${f}::`
      : `${String(f.rel || '')}:${String(f.sha256 || '').toLowerCase()}:${String(f.hashDomain || '').trim().toLowerCase()}`)).sort()
    : [];
  const pathsNorm = Array.isArray(job.paths) ? [...job.paths].map(String).sort() : [];
  const requiredWidth = Number(job.requiredWidth ?? 1);
  const modeNorm = String(job.mode || (requiredWidth > 1 ? 'sharded' : 'deep')).trim().toLowerCase();
  const durationNorm = String(job.duration || 'standard').trim().toLowerCase();
  const effortNorm = String(job.effort || 'max').trim().toLowerCase();
  const strictModelProofNorm = job.strictModelProof === true;
  const canonical = [
    'v3',
    String(job.projectId || ''),
    String(job.scopeId || ''),
    sha256Hex(String(job.task || '')),
    filesNorm,
    String(job.gitTree || ''),
    String(job.base || ''),
    pathsNorm,
    String(job.contract || 'audit-findings-v2'),
    String(job.consumer || ''),
    String(job.isolation || 'SCOPED_ONLY'),
    String(job.expectedOutput || ''),
    requiredWidth,
    String(job.model || 'default'),
    effortNorm,
    modeNorm,
    durationNorm,
    String(job.allowedExecutor || 'dot'),
    strictModelProofNorm,
    String(job.hostChecks || ''),
    String(job.qualityBar || ''),
    String(job.exitCriterion || ''),
    'local-disk',
  ];
  return sha256Hex(JSON.stringify(canonical));
}

function validateNeedleFilePolicyPath(rawPath, localOutDir) {
  const inspected = inspectNoReparsePath(rawPath, {
    label: '--needle-file',
    allowMissingTail: false,
    allowTilde: false,
    checkPortableSegments: false,
    expectKind: 'file',
  });
  if (!inspected.ok) {
    throw new GateRefusalError('invalid-needle-file', '--needle-file', inspected.detail);
  }
  if (localOutDir && isWithinRoot(inspected.canonicalPath, localOutDir)) {
    throw new GateRefusalError('needle-file-in-local-out', '--needle-file', 'Refused --needle-file inside writable --local-out directory');
  }
  return inspected.canonicalPath;
}

function normalizeRelativeInputKey(raw) {
  const slashed = String(raw || '').trim().replace(/\\/g, '/');
  if (!slashed) return '';
  const norm = path.posix.normalize(slashed).replace(/\/+$/, '');
  if (!norm) return '';
  const cleaned = norm === '.' ? '.' : norm.replace(/^(?:\.\/)+/, '');
  if (!cleaned) return '';
  return process.platform === 'win32' ? cleaned.toLowerCase() : cleaned;
}

function normalizeJobInputKeys(jobPayload) {
  const keys = new Set();
  for (const f of jobPayload.files || []) {
    const rel = normalizeRelativeInputKey(typeof f === 'string' ? f : String(f?.rel || ''));
    if (rel) keys.add(rel);
  }
  for (const p of jobPayload.paths || []) {
    const rel = normalizeRelativeInputKey(String(p || ''));
    if (rel) keys.add(rel);
  }
  return keys;
}

function inputPathsOverlap(a, b) {
  if (!a || !b) return false;
  if (a === '.' || b === '.') return true;
  return a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`);
}

function unlinkInitLockWithRetry(lockPath, ownStat = null) {
  for (let attempt = 0; attempt <= 5; attempt += 1) {
    try {
      if (ownStat) {
        let st;
        try {
          st = lstatSync(lockPath, { bigint: true });
        } catch (stErr) {
          if (stErr && stErr.code === 'ENOENT') return;
          throw stErr;
        }
        if (!st.isFile() || st.dev !== ownStat.dev || st.ino !== ownStat.ino) {
          return;
        }
      }
      unlinkSync(lockPath);
      return;
    } catch (err) {
      if (err && err.code === 'ENOENT') return;
      const isWinTransient = process.platform === 'win32'
        && (err?.code === 'EPERM' || err?.code === 'EACCES' || err?.code === 'EBUSY');
      if (isWinTransient && attempt < 5) {
        sleepSyncMs(20);
        continue;
      }
      return;
    }
  }
}

function tryReapStaleInitLock(lockPath) {
  let lstInitial;
  try {
    lstInitial = lstatSync(lockPath, { bigint: true });
  } catch {
    return false;
  }
  if (!lstInitial.isFile() || lstInitial.size > BigInt(MAX_INIT_LOCK_BYTES)) {
    return false;
  }
  let fd = null;
  let stBefore = null;
  let rawText = '';
  try {
    const flags = fsConstants.O_RDONLY
      | (typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0)
      | (typeof fsConstants.O_NONBLOCK === 'number' ? fsConstants.O_NONBLOCK : 0);
    fd = openSync(lockPath, flags);
    stBefore = fstatSync(fd, { bigint: true });
    if (!stBefore.isFile() || stBefore.dev !== lstInitial.dev || stBefore.ino !== lstInitial.ino || stBefore.size > BigInt(MAX_INIT_LOCK_BYTES)) {
      return false;
    }
    const buf = Buffer.allocUnsafe(MAX_INIT_LOCK_BYTES + 1);
    let total = 0;
    while (total <= MAX_INIT_LOCK_BYTES) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n <= 0) break;
      total += n;
    }
    if (total === 0 || total > MAX_INIT_LOCK_BYTES) {
      return false;
    }
    rawText = UTF8_FATAL.decode(buf.subarray(0, total)).trim();
  } catch {
    return false;
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }

  if (!rawText) return false;
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return false;
  }

  let pid = null;
  let createdAt = null;
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    pid = parsed.pid;
    createdAt = parsed.createdAt;
  } else if (typeof parsed === 'number') {
    pid = parsed;
  }
  if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) {
    return false;
  }

  const now = Date.now();
  const hasValidCreatedAt = typeof createdAt === 'number' && Number.isFinite(createdAt);
  const ageByCreatedAt = hasValidCreatedAt ? (now - createdAt) : -1;
  const ageByMtime = now - Number(stBefore.mtimeMs);
  const isStaleAge = (hasValidCreatedAt && ageByCreatedAt >= STALE_INIT_LOCK_MIN_AGE_MS)
    || ageByMtime >= STALE_INIT_LOCK_MIN_AGE_MS;
  if (!isStaleAge) {
    return false;
  }

  // Probe PID liveness: reap ONLY on definitive ESRCH (never on EPERM or live PID!).
  let definitelyDead = false;
  try {
    process.kill(pid, 0);
  } catch (killErr) {
    if (killErr && killErr.code === 'ESRCH') {
      definitelyDead = true;
    }
  }
  if (!definitelyDead) {
    return false;
  }

  // Verify (dev, ino) did not change before unlinking the stale dead-PID lock file.
  try {
    const stNow = lstatSync(lockPath, { bigint: true });
    if (!stNow.isFile() || stNow.dev !== stBefore.dev || stNow.ino !== stBefore.ino) {
      return false;
    }
    unlinkSync(lockPath);
    return true;
  } catch {
    return false;
  }
}

function acquireInitLock(canonicalControl) {
  mkdirSync(canonicalControl, { recursive: true, mode: 0o700 });
  const lockPath = path.join(canonicalControl, '.init.lock');
  const deadline = performance.now() + DEFAULT_BUSY_DEADLINE_MS;
  let reapRetries = 0;
  while (true) {
    let fd = null;
    let openedByUs = false;
    let ownStat = null;
    try {
      fd = openSync(lockPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
      openedByUs = true;
      writeFileSync(fd, `${JSON.stringify({ pid: process.pid, createdAt: Date.now() })}\n`, 'utf8');
      ownStat = fstatSync(fd, { bigint: true });
      const fdToClose = fd;
      fd = null;
      closeSync(fdToClose);
      return () => {
        unlinkInitLockWithRetry(lockPath, ownStat);
      };
    } catch (err) {
      if (fd !== null) {
        try { closeSync(fd); } catch { /* ignore */ }
      }
      if (openedByUs) {
        unlinkInitLockWithRetry(lockPath, ownStat);
        throw err;
      }
      if (err && err.code === 'EEXIST' && reapRetries < 3 && tryReapStaleInitLock(lockPath)) {
        reapRetries += 1;
        continue;
      }
      const isWinTransientLockRace = process.platform === 'win32'
        && (err?.code === 'EPERM' || err?.code === 'EACCES' || err?.code === 'EBUSY');
      if (err && (err.code === 'EEXIST' || isWinTransientLockRace)) {
        if (performance.now() < deadline) {
          sleepSyncMs(20);
          continue;
        }
        if (err.code === 'EEXIST') {
          throw new GateRefusalError('init-lock-busy', '--control-dir', 'Another init process is initializing this control directory');
        }
        throw err;
      }
      throw err;
    }
  }
}

export function initQueue({ controlDir, repoDir, localOutDir, denyGlobs = [], needleFiles = [] }) {
  if (!repoDir || !localOutDir) {
    throw new UsageError('init requires --repo <dir> and --local-out <dir>');
  }
  const canonicalRepo = canonicalizeNoReparseAncestors(repoDir, '--repo');
  if (!existsSync(canonicalRepo) || !statSync(canonicalRepo).isDirectory()) {
    throw new GateRefusalError('invalid-repo', '--repo', 'Refused non-existent or non-directory --repo');
  }
  const canonicalLocalOut = validateLocalOutDir(localOutDir, { targetRoots: [canonicalRepo] });

  const rawControl = controlDir || defaultControlDirForRepo(canonicalRepo);
  const canonicalControl = validateControlDir(rawControl, { forbiddenRoots: [canonicalRepo, canonicalLocalOut] });
  const canonicalNeedleFiles = [...new Set((needleFiles || []).map((nf) => validateNeedleFilePolicyPath(nf, canonicalLocalOut)))];

  const releaseLock = acquireInitLock(canonicalControl);
  try {
    const policyPath = path.join(canonicalControl, 'policy.json');
    const dbPath = path.join(canonicalControl, 'queue.sqlite');
    if (existsSync(policyPath)) {
      const existing = loadPolicy(canonicalControl);
      const desiredGlobs = [...new Set((denyGlobs || []).map((g) => String(g).trim()).filter(Boolean))].sort();
      const existingGlobs = [...(existing.forbiddenGlobs || [])].sort();
      const desiredNeedles = [...canonicalNeedleFiles].map((n) => pathKey(n)).sort();
      const existingNeedles = [...(existing.needleFiles || [])].map((n) => pathKey(n)).sort();
      const sameBindings = pathKey(existing.repoDir || '') === pathKey(canonicalRepo)
        && pathKey(existing.localOutDir || '') === pathKey(canonicalLocalOut)
        && JSON.stringify(existingGlobs) === JSON.stringify(desiredGlobs)
        && JSON.stringify(existingNeedles) === JSON.stringify(desiredNeedles);
      if (!sameBindings) {
        throw new GateRefusalError(
          'queue-reinit-conflict',
          '--control-dir',
          'Refused conflicting init on an already-initialized queue directory (repo, local-out, deny-globs, or needle-files differ)',
        );
      }
      // Verify committed SQLite DB exists, is healthy, and matches persisted policy_binding before reporting alreadyInitialized!
      if (!existsSync(dbPath)) {
        throw new GateRefusalError('queue-corrupt-partial-init', '--control-dir', 'policy.json exists without queue.sqlite; recover or remove incomplete control dir');
      }
      const roDb = openQueueDb(canonicalControl, { readonly: true });
      try {
        const hasBindingTable = Boolean(
          roDb.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'policy_binding'").get(),
        );
        if (hasBindingTable) {
          const pb = roDb.prepare('SELECT control_dir, repo_dir, local_out_dir, policy_sha256 FROM policy_binding WHERE id = 1').get();
          if (!pb) {
            throw new GateRefusalError(
              'partial-queue-state',
              '--control-dir',
              'Refused init: queue.sqlite policy_binding row is missing; recover original queue state or choose a fresh --control-dir',
            );
          }
          const bindingMatches = pathKey(pb.control_dir) === pathKey(existing.controlDir)
            && pathKey(pb.repo_dir) === pathKey(existing.repoDir)
            && pathKey(pb.local_out_dir) === pathKey(existing.localOutDir)
            && String(pb.policy_sha256 || '').toLowerCase() === String(existing.policySha256 || '').toLowerCase();
          if (!bindingMatches) {
            throw new GateRefusalError(
              'policy-binding-mismatch',
              '--control-dir',
              'Refused init: queue.sqlite policy_binding disagrees with policy.json',
            );
          }
        }
      } finally {
        roDb.close();
      }
      return {
        exitCode: 0,
        payload: {
          ok: true,
          op: 'init',
          alreadyInitialized: true,
          controlDir: canonicalControl,
          repoDir: existing.repoDir,
          localOutDir: existing.localOutDir,
          policySha256: existing.policySha256,
        },
      };
    }

    if (existsSync(dbPath)) {
      throw new GateRefusalError(
        'partial-queue-state',
        '--control-dir',
        'Refused init: queue.sqlite already exists without policy.json; recover original policy.json or choose a fresh --control-dir',
      );
    }

    mkdirSync(path.join(canonicalControl, 'receipts'), { recursive: true, mode: 0o700 });
    mkdirSync(path.join(canonicalControl, 'verified-copies'), { recursive: true, mode: 0o700 });
    mkdirSync(path.join(canonicalControl, 'staged'), { recursive: true, mode: 0o700 });

    const policyBody = {
      schemaVersion: QUEUE_SCHEMA_VERSION,
      controlDir: canonicalControl,
      repoDir: canonicalRepo,
      localOutDir: canonicalLocalOut,
      forbiddenGlobs: [...new Set((denyGlobs || []).map((g) => String(g).trim()).filter(Boolean))],
      needleFiles: canonicalNeedleFiles,
      maxUntriagedBatches: DEFAULT_MAX_UNTRIAGED_BATCHES,
      t1CoalesceMs: DEFAULT_T1_COALESCE_MS,
      defaultWidth: 3,
      maxWidth: MAX_SLICES,
      blindAirgapVerified: false,
      localCodexEnabled: false,
      createdAt: new Date().toISOString(),
    };
    const policySha256 = sha256Hex(JSON.stringify(policyBody));
    const policy = { ...policyBody, policySha256 };

    // Commit SQLite DB authority & policy_binding FIRST, then atomically publish policy.json readiness file LAST.
    const db = openQueueDb(canonicalControl, { initialize: true });
    try {
      withImmediateTx(db, () => {
        db.prepare(`
          INSERT INTO policy_binding (id, control_dir, repo_dir, local_out_dir, policy_sha256)
          VALUES (1, ?, ?, ?, ?)
        `).run(canonicalControl, canonicalRepo, canonicalLocalOut, policySha256);
        appendEvent(db, { kind: 'INIT', reason: 'queue-initialized', sha256: policySha256 });
      });
    } finally {
      db.close();
    }

    atomicWriteJson(policyPath, policy);
    return {
      exitCode: 0,
      payload: {
        ok: true,
        op: 'init',
        controlDir: canonicalControl,
        repoDir: canonicalRepo,
        localOutDir: canonicalLocalOut,
        policySha256,
      },
    };
  } finally {
    releaseLock();
  }
}

export function enqueueJob({ controlDir, jobRawText, requestId, allowHeavy = false, nowMs = null }) {
  if (!requestId || !String(requestId).trim()) {
    throw new UsageError('enqueue requires --request-id <key>');
  }
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  const policy = loadPolicy(canonicalControl);

  rejectDuplicateJsonKeys(jobRawText);
  let job;
  try {
    job = JSON.parse(jobRawText);
  } catch {
    throw new GateRefusalError('invalid-json', '--job', 'Refused invalid JSON in --job');
  }
  if (!job || typeof job !== 'object' || Array.isArray(job)) {
    throw new GateRefusalError('invalid-job', '--job', 'Job payload must be a JSON object');
  }
  for (const k of Object.keys(job)) {
    if (!ALLOWED_JOB_KEYS.has(k)) {
      // Do not echo untrusted unknown key text.
      throw new GateRefusalError('unknown-job-field', '<job>', 'Refused unknown job field');
    }
  }

  const consumer = typeof job.consumer === 'string' ? job.consumer.trim() : '';
  if (!consumer) {
    throw new GateRefusalError('missing-consumer', 'consumer', 'Refused job without non-empty named consumer');
  }
  const task = typeof job.task === 'string' ? job.task.trim() : '';
  if (!task) {
    throw new GateRefusalError('missing-task', 'task', 'Refused job without non-empty task');
  }

  const tier = job.tier ?? 1;
  if (!Number.isInteger(tier) || tier < 0 || tier > 4) {
    throw new GateRefusalError('invalid-tier', 'tier', 'Job tier must be an integer 0..4');
  }
  const contract = String(job.contract || 'audit-findings-v2').toLowerCase();
  if (!VALID_CONTRACTS.includes(contract)) {
    throw new GateRefusalError('invalid-contract', 'contract', `Unsupported contract "${contract}"`);
  }
  const duration = String(job.duration || 'standard').toLowerCase();
  if (!VALID_DURATIONS.includes(duration)) {
    throw new GateRefusalError('invalid-duration', 'duration', `Unsupported duration "${duration}"`);
  }
  const allowedExecutor = String(job.allowedExecutor || 'dot').toLowerCase();
  if (!VALID_EXECUTORS.includes(allowedExecutor)) {
    throw new GateRefusalError('invalid-executor', 'allowedExecutor', `Unsupported executor "${allowedExecutor}"`);
  }
  const isolation = String(job.isolation || 'SCOPED_ONLY').toUpperCase();
  if (!VALID_ISOLATIONS.includes(isolation)) {
    throw new GateRefusalError('invalid-isolation', 'isolation', `Unsupported isolation "${isolation}"`);
  }
  const requiredWidth = job.requiredWidth ?? 1;
  if (!Number.isInteger(requiredWidth) || requiredWidth < 1 || requiredWidth > MAX_SLICES) {
    throw new GateRefusalError('invalid-required-width', 'requiredWidth', 'requiredWidth must be an integer 1..4');
  }
  if (allowedExecutor === 'codex' && requiredWidth > 1) {
    throw new GateRefusalError(
      'invalid-required-width',
      'requiredWidth',
      'Refused requiredWidth > 1 for single-slice executor "codex" (unschedulable)',
    );
  }
  if (tier === 0 && isolation === 'BLIND' && requiredWidth > 1) {
    throw new GateRefusalError(
      'invalid-required-width',
      'requiredWidth',
      'Refused requiredWidth > 1 for Tier 0 BLIND isolation (single-slice only, unschedulable)',
    );
  }
  if (job.strictModelProof !== undefined && typeof job.strictModelProof !== 'boolean') {
    throw new GateRefusalError('invalid-strict-model-proof', 'strictModelProof', 'strictModelProof must be a boolean');
  }
  const strictModelProof = job.strictModelProof === true;
  if (strictModelProof && allowedExecutor !== 'codex') {
    throw new GateRefusalError(
      'invalid-strict-model-proof',
      'strictModelProof',
      `strictModelProof is only supported when allowedExecutor is "codex" (got "${allowedExecutor}")`,
    );
  }
  const estInputTokens = job.estInputTokens ?? 10_000;
  if (!Number.isInteger(estInputTokens) || estInputTokens < 1) {
    throw new GateRefusalError('invalid-tokens', 'estInputTokens', 'estInputTokens must be a positive integer');
  }
  const tokenCap = allowHeavy ? MAX_PACK_TOKENS : DEFAULT_MAX_NORMAL_TOKENS;
  if (estInputTokens > tokenCap) {
    throw new GateRefusalError('oversized-slice-tokens', 'estInputTokens', `estInputTokens (${estInputTokens}) exceeds ${tokenCap} ceiling`);
  }
  if (job.ttlSec !== undefined) {
    if (!Number.isInteger(job.ttlSec) || job.ttlSec < 1 || job.ttlSec > MAX_TTL_SEC) {
      throw new GateRefusalError('invalid-ttl', 'ttlSec', `ttlSec must be an integer 1..${MAX_TTL_SEC}`);
    }
  }
  if (job.expectedOutput !== undefined && !validateSafeFlatMdName(job.expectedOutput)) {
    throw new GateRefusalError('invalid-expected-output', '<expectedOutput>', 'expectedOutput must be a safe flat .md filename');
  }

  // Strictly validate and project nested files[] and paths[] fields (reject unknown nested keys).
  const projectedFiles = [];
  if (job.files !== undefined) {
    if (!Array.isArray(job.files)) {
      throw new GateRefusalError('invalid-files', 'files', 'files must be an array');
    }
    for (const item of job.files) {
      if (typeof item === 'string') {
        const s = item.trim();
        if (!s) throw new GateRefusalError('invalid-files', 'files', 'files[] entries must be non-empty');
        projectedFiles.push(s);
      } else if (item && typeof item === 'object' && !Array.isArray(item)) {
        for (const fk of Object.keys(item)) {
          if (!ALLOWED_FILE_OBJ_KEYS.has(fk)) {
            throw new GateRefusalError('unknown-file-field', 'files', 'Refused unknown nested field in files[] entry');
          }
        }
        const rel = typeof item.rel === 'string' ? item.rel.trim() : '';
        if (!rel) throw new GateRefusalError('invalid-files', 'files', 'files[] object requires non-empty string rel');
        const outItem = { rel };
        if (item.sha256 !== undefined) {
          if (typeof item.sha256 !== 'string' || !SHA256_PIN_RE.test(item.sha256.trim())) {
            throw new GateRefusalError('invalid-files', 'files', 'files[].sha256 must be exact 12-hex or 64-hex');
          }
          outItem.sha256 = item.sha256.trim().toLowerCase();
        }
        if (item.hashDomain !== undefined) {
          const hd = String(item.hashDomain).trim().toLowerCase();
          if (hd !== 'raw' && hd !== 'packed') {
            throw new GateRefusalError('invalid-files', 'files', 'files[].hashDomain must be "raw" or "packed"');
          }
          outItem.hashDomain = hd;
        }
        projectedFiles.push(outItem);
      } else {
        throw new GateRefusalError('invalid-files', 'files', 'files[] entries must be strings or { rel, sha256? } objects');
      }
    }
  }

  const projectedPaths = [];
  if (job.paths !== undefined) {
    if (!Array.isArray(job.paths)) {
      throw new GateRefusalError('invalid-paths', 'paths', 'paths must be an array');
    }
    for (const p of job.paths) {
      if (typeof p !== 'string' || !p.trim()) {
        throw new GateRefusalError('invalid-paths', 'paths', 'paths[] entries must be non-empty strings');
      }
      projectedPaths.push(p.trim());
    }
  }

  const gitTree = job.gitTree ? String(job.gitTree).trim() : null;
  const allowWholeRepo = job.allowWholeRepo === true;
  if (projectedPaths.length > 0 && !gitTree) {
    throw new GateRefusalError('invalid-input-scope', 'paths', 'Refused paths[] without gitTree (use files[] for workspace inputs)');
  }
  if (projectedFiles.length > 0 && gitTree) {
    throw new GateRefusalError('invalid-input-scope', 'files', 'Refused combining files[] with gitTree (use paths[] with gitTree)');
  }
  if (projectedFiles.length === 0 && !gitTree && !allowWholeRepo) {
    throw new GateRefusalError('missing-input-scope', 'files', 'Job must specify files[], gitTree, or explicit allowWholeRepo: true');
  }
  if (requiredWidth > 1 && projectedFiles.length === 0 && projectedPaths.length === 0) {
    throw new GateRefusalError(
      'invalid-required-width',
      'requiredWidth',
      'Refused requiredWidth > 1 for unpartitioned whole-repo/whole-tree job (specify files[] or gitTree + paths[], or use requiredWidth: 1)',
    );
  }
  const baseRef = job.base ? String(job.base).trim() : null;
  if (gitTree && baseRef && requiredWidth > 1) {
    throw new GateRefusalError(
      'invalid-required-width',
      'requiredWidth',
      'Refused requiredWidth > 1 for gitTree + base comparison job (single-slice only, unschedulable)',
    );
  }

  if (job.effort !== undefined && typeof job.effort !== 'string') {
    throw new GateRefusalError('invalid-effort', 'effort', `effort must be a string (${VALID_EFFORTS.join(', ')})`);
  }
  const effort = job.effort !== undefined ? job.effort.trim().toLowerCase() : 'max';
  if (!VALID_EFFORTS.includes(effort)) {
    throw new GateRefusalError('invalid-effort', 'effort', `Unsupported effort "${effort}". Allowed: ${VALID_EFFORTS.join(', ')}`);
  }

  if (job.mode !== undefined && typeof job.mode !== 'string') {
    throw new GateRefusalError('invalid-mode', 'mode', `mode must be a string (${VALID_MODES.join(', ')})`);
  }
  const modeExplicit = job.mode !== undefined;
  const mode = modeExplicit ? job.mode.trim().toLowerCase() : (requiredWidth > 1 ? 'sharded' : 'deep');
  if (!VALID_MODES.includes(mode)) {
    throw new GateRefusalError('invalid-mode', 'mode', `Unsupported mode "${mode}". Allowed: ${VALID_MODES.join(', ')}`);
  }
  if (modeExplicit && SINGLE_CONTEXT_MODES.has(mode) && requiredWidth > 1) {
    throw new GateRefusalError(
      'invalid-required-width',
      'requiredWidth',
      `Refused requiredWidth > 1 for explicit single-context mode "${mode}" (use mode "sharded"/"ultra" or requiredWidth: 1)`,
    );
  }

  const hostChecks = typeof job.hostChecks === 'string' ? job.hostChecks : '';
  const qualityBar = typeof job.qualityBar === 'string' ? job.qualityBar : '';
  const exitCriterion = typeof job.exitCriterion === 'string' ? job.exitCriterion : '';
  const promptFieldsBytes = Buffer.byteLength(task, 'utf8')
    + Buffer.byteLength(hostChecks, 'utf8')
    + Buffer.byteLength(qualityBar, 'utf8')
    + Buffer.byteLength(exitCriterion, 'utf8');
  if (promptFieldsBytes > MAX_COMPACT_PROMPT_BYTES) {
    throw new GateRefusalError(
      'oversized-prompt-fields',
      'task',
      `Combined task/hostChecks/qualityBar/exitCriterion (${promptFieldsBytes} UTF-8 bytes) exceeds compact prompt ceiling (${MAX_COMPACT_PROMPT_BYTES} bytes)`,
    );
  }

  // Witness Firewall Layer 3: Tier 0 heal-v2 requires a manifest-bound witnessFirewallReceipt (never a bare self-asserted boolean!).
  let validatedWitnessReceipt = null;
  if (job.witnessFirewallReceipt !== undefined && job.witnessFirewallReceipt !== null) {
    const wr = validateWitnessReceipt(job.witnessFirewallReceipt);
    if (!wr.ok) {
      throw new GateRefusalError('invalid-witness-firewall-receipt', 'witnessFirewallReceipt', wr.detail);
    }
    validatedWitnessReceipt = wr.receipt;
  }
  if (requiresWitnessFirewall(contract) && !validatedWitnessReceipt) {
    const hint = job.witness_firewall_verified === true
      ? 'Bare witness_firewall_verified: true boolean is not accepted; supply a manifest-bound witnessFirewallReceipt produced by dot-stage --needle-file'
      : 'Refused heal-v2 job without manifest-bound witnessFirewallReceipt';
    throw new GateRefusalError('missing-witness-firewall-receipt', 'witnessFirewallReceipt', hint);
  }
  if (requiresWitnessFirewall(contract) && (!Array.isArray(policy.needleFiles) || policy.needleFiles.length === 0)) {
    throw new GateRefusalError(
      'missing-policy-needle-files',
      'needleFiles',
      'Refused enqueueing heal-v2 job without policy --needle-file configured at init',
    );
  }

  const normalizedJob = {
    projectId: String(job.projectId || 'default'),
    scopeId: String(job.scopeId || 'default'),
    task,
    files: projectedFiles,
    gitTree,
    base: baseRef,
    paths: projectedPaths,
    allowWholeRepo,
    contract,
    tier,
    duration,
    allowedExecutor,
    isolation,
    consumer,
    model: String(job.model || 'default'),
    effort,
    mode,
    modeExplicit,
    requiredWidth,
    estInputTokens,
    expectedOutput: job.expectedOutput ? String(job.expectedOutput) : null,
    hostChecks,
    qualityBar,
    exitCriterion,
    witness_firewall_verified: Boolean(validatedWitnessReceipt),
    witnessFirewallReceipt: validatedWitnessReceipt,
    strictModelProof,
  };

  if (!fitsCompactPromptBudget([normalizedJob], policy)) {
    throw new GateRefusalError(
      'oversized-prompt-fields',
      'task',
      `Serialized compact prompt for this job exceeds ${MAX_COMPACT_PROMPT_BYTES} UTF-8 bytes; shorten task/hostChecks/qualityBar/exitCriterion`,
    );
  }

  // Screen the ENTIRE serialized persisted JSON payload BEFORE inserting into SQLite (zero raw secret storage!).
  const payloadJson = JSON.stringify(normalizedJob);
  if (detectSecret(payloadJson)) {
    throw new GateRefusalError('secret-detected', '--job', 'Refused: literal secret detected in persisted job payload (zero echo)');
  }

  const dedupKey = computeDedupKey(normalizedJob);
  const ttlSec = job.ttlSec ?? (tier <= 1 ? DEFAULT_TTL_T0_T1_SEC : DEFAULT_TTL_T2_T4_SEC);
  const requestSha256 = sha256Hex(jobRawText);

  const db = openQueueDb(canonicalControl);
  try {
    return withImmediateTx(db, () => {
      const effectiveNow = nowMs ?? Date.now();
      const expiresAt = effectiveNow + ttlSec * 1000;
      if (!Number.isSafeInteger(expiresAt) || expiresAt <= effectiveNow) {
        throw new GateRefusalError('invalid-ttl', 'ttlSec', 'Computed expiration timestamp exceeds safe integer bounds');
      }
      const replay = checkIdempotency(db, requestId, 'enqueue', requestSha256);
      if (replay) return { exitCode: replay.exitCode, payload: { ...replay.payload, replayed: true } };

      // Expire stale QUEUED jobs before dedup check so expired jobs never block re-enqueue.
      db.prepare("UPDATE jobs SET state = 'EXPIRED', rev = rev + 1 WHERE state = 'QUEUED' AND expires_at <= ?").run(effectiveNow);

      const existing = db.prepare(
        "SELECT job_id, state FROM jobs WHERE dedup_key = ? AND state NOT IN ('CONSUMED','CANCELLED','EXPIRED','FAILED')",
      ).get(dedupKey);
      if (existing) {
        throw new GateRefusalError('duplicate-dedup-key', existing.job_id, `Duplicate active job matches dedupKey (existing job_id=${existing.job_id})`);
      }

      const jobId = `job-${randomBytes(8).toString('hex')}`;
      db.prepare(`
        INSERT INTO jobs (
          job_id, dedup_key, tier, contract, duration, allowed_executor, isolation, consumer,
          model, effort, required_width, est_input_tokens, expires_at, state, rev, payload_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', 1, ?, ?)
      `).run(
        jobId, dedupKey, tier, contract, duration, allowedExecutor, isolation, consumer,
        normalizedJob.model, normalizedJob.effort, requiredWidth, estInputTokens, expiresAt,
        payloadJson, effectiveNow,
      );
      const seq = appendEvent(db, { jobId, kind: 'ENQUEUED', reason: `tier=${tier}`, sha256: dedupKey, at: effectiveNow });
      const payload = { ok: true, op: 'enqueue', jobId, dedupKey, tier, contract, allowedExecutor, isolation, rev: 1, seq };
      saveIdempotency(db, requestId, 'enqueue', requestSha256, payload, 0);
      return { exitCode: 0, payload };
    });
  } finally {
    db.close();
  }
}

export function popBurst({ controlDir, maxSlots = 3, executor = 'dot', dryRun = false, nowMs = null }) {
  const execNorm = String(executor || 'dot').toLowerCase();
  if (!VALID_EXECUTORS.includes(execNorm)) throw new UsageError(`Invalid --executor "${execNorm}"`);
  if (!Number.isInteger(maxSlots) || maxSlots < 1 || maxSlots > MAX_SLICES) {
    throw new UsageError('--max-slots must be an integer 1..4');
  }
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  const policy = loadPolicy(canonicalControl);

  const db = openQueueDb(canonicalControl, { readonly: Boolean(dryRun) });
  let txResult;
  let sinkDirToProvision = null;
  let provisionedAttempt = null;
  try {
    const runTx = dryRun ? withDeferredReadTx : withImmediateTx;
    txResult = runTx(db, () => {
      sinkDirToProvision = null;
      provisionedAttempt = null;
      const effectiveNow = nowMs ?? Date.now();
      let sweptPreSend = { expiredAttempts: [], expiredJobs: [], requeuedSiblings: [] };
      if (!dryRun) {
        sweptPreSend = sweepPreSendExpiry(db, effectiveNow);
      }

      const meta = db.prepare('SELECT paused, pause_reason, rev FROM meta WHERE id = 1').get();
      if (meta.paused) {
        return { exitCode: 6, payload: { ok: false, op: 'pop-burst', reason: 'QUEUE_PAUSED', detail: meta.pause_reason || 'paused', rev: meta.rev } };
      }

      const capLimit = Math.min(maxSlots, policy.maxWidth || MAX_SLICES);
      let active = 0;
      let unknownDelivery = 0;
      let reservedNotStarted = 0;
      let remainingCap = 0;

      // For dryRun, project pre-send expiry without mutating DB so projected capacity matches committed sweep.
      const preSendNotExpiredClause = dryRun
        ? `AND NOT (a.state IN ('RESERVED','SEALED') AND COALESCE(a.result_state, 'NONE') = 'NONE' AND EXISTS (
             SELECT 1 FROM attempt_slices sx JOIN jobs jx ON jx.job_id = sx.job_id
             WHERE sx.attempt_id = a.attempt_id AND jx.expires_at <= ${Math.floor(effectiveNow)}
           ))`
        : '';

      if (execNorm === 'dot') {
        const capRows = db.prepare(`
          SELECT a.state, COUNT(*) AS cnt
          FROM attempts a
          WHERE a.executor = 'dot' AND a.state IN ('RESERVED','SEALED','SEND_INTENT','ACCEPTED','UNKNOWN_DELIVERY')
          ${preSendNotExpiredClause}
          GROUP BY a.state
        `).all();
        for (const r of capRows) {
          const cnt = Number(r.cnt);
          if (r.state === 'SEND_INTENT' || r.state === 'ACCEPTED') active += cnt;
          else if (r.state === 'UNKNOWN_DELIVERY') unknownDelivery += cnt;
          else if (r.state === 'RESERVED' || r.state === 'SEALED') reservedNotStarted += cnt;
        }
        const inFlightDotAttempts = active + unknownDelivery + reservedNotStarted;
        remainingCap = inFlightDotAttempts > 0 ? 0 : capLimit;
      } else {
        const capRows = db.prepare(`
          SELECT a.state, COUNT(s.slice_id) AS cnt
          FROM attempts a
          JOIN attempt_slices s ON s.attempt_id = a.attempt_id
          WHERE a.executor = 'codex' AND a.state IN ('RESERVED','SEALED','SEND_INTENT','ACCEPTED','UNKNOWN_DELIVERY')
          ${preSendNotExpiredClause}
          GROUP BY a.state
        `).all();
        for (const r of capRows) {
          const cnt = Number(r.cnt);
          if (r.state === 'SEND_INTENT' || r.state === 'ACCEPTED') active += cnt;
          else if (r.state === 'UNKNOWN_DELIVERY') unknownDelivery += cnt;
          else if (r.state === 'RESERVED' || r.state === 'SEALED') reservedNotStarted += cnt;
        }
        remainingCap = Math.max(0, capLimit - active - unknownDelivery - reservedNotStarted);
      }
      void sweptPreSend;

      if (remainingCap <= 0) {
        return {
          exitCode: 6,
          payload: {
            ok: false,
            op: 'pop-burst',
            reason: unknownDelivery > 0
              ? 'UNKNOWN_DELIVERY_OCCUPIED'
              : (execNorm === 'dot' ? 'DOT_ROOM_BUSY' : 'NO_CAPACITY'),
            executor: execNorm,
            active,
            unknownDelivery,
            reservedNotStarted,
            remainingCap: 0,
          },
        };
      }

      const bpRow = db.prepare("SELECT COUNT(*) AS cnt FROM attempts WHERE result_state = 'BATCH_VALID'").get();
      const unconsumedBatches = Number(bpRow?.cnt || 0);
      const backpressureActive = unconsumedBatches >= (policy.maxUntriagedBatches ?? DEFAULT_MAX_UNTRIAGED_BATCHES);

      const queued = dryRun
        ? db.prepare(
          "SELECT * FROM jobs WHERE state = 'QUEUED' AND allowed_executor = ? AND expires_at > ? ORDER BY tier ASC, created_at ASC, job_id ASC",
        ).all(execNorm, effectiveNow)
        : db.prepare(
          "SELECT * FROM jobs WHERE state = 'QUEUED' AND allowed_executor = ? ORDER BY tier ASC, created_at ASC, job_id ASC",
        ).all(execNorm);

      const eligible = backpressureActive ? queued.filter((j) => Number(j.tier) === 0) : queued;
      if (eligible.length === 0) {
        return {
          exitCode: 6,
          payload: {
            ok: false,
            op: 'pop-burst',
            reason: backpressureActive && queued.length > 0 ? 'BACKPRESSURE_UNCONSUMED_BATCHES' : 'QUEUE_EMPTY',
            executor: execNorm,
            unconsumedBatches,
            remainingCap,
          },
        };
      }

      const parsedPayloads = eligible.map((j) => JSON.parse(j.payload_json));
      const parsedInputs = parsedPayloads.map((jp) => normalizeJobInputKeys(jp));

      let seed = null;
      let seedIsT0 = false;
      let effectiveLimit = 0;
      let chosen = null;
      let firstFailure = null;

      for (let s = 0; s < eligible.length; s += 1) {
        const candSeed = eligible[s];
        const candSeedPayload = parsedPayloads[s];
        const candSeedInputs = parsedInputs[s];
        const candSeedIsT0 = Number(candSeed.tier) === 0;
        const seedGitTree = String(candSeedPayload.gitTree || '');
        const seedBase = String(candSeedPayload.base || '');
        const seedHasGitBase = Boolean(seedGitTree && seedBase);
        const seedSingleContext = isExplicitSingleContextMode(candSeedPayload);
        const seedLimit = (execNorm === 'codex' || (candSeedIsT0 && candSeed.isolation === 'BLIND') || seedHasGitBase || seedSingleContext)
          ? 1
          : remainingCap;
        const seedReq = Number(candSeed.required_width);

        if (execNorm === 'codex' && seedReq > 1) {
          if (!firstFailure) {
            firstFailure = {
              exitCode: 6,
              payload: {
                ok: false,
                op: 'pop-burst',
                reason: 'CODEX_SINGLE_SLICE_ONLY',
                requiredWidth: seedReq,
                remainingCap,
              },
            };
          }
          continue;
        }

        if (seedReq > seedLimit) {
          if (!firstFailure) {
            firstFailure = {
              exitCode: 6,
              payload: {
                ok: false,
                op: 'pop-burst',
                reason: 'REQUIRED_WIDTH_UNMET',
                requiredWidth: seedReq,
                remainingCap: seedLimit,
              },
            };
          }
          continue;
        }

        const seedOut = candSeedPayload.expectedOutput || 'slice-1.md';
        const seedHostChecks = String(candSeedPayload.hostChecks || '');
        const seedQualityBar = String(candSeedPayload.qualityBar || '');
        const seedExitCriterion = String(candSeedPayload.exitCriterion || '');

        let bestChosen = null;
        let lastFailedChosenCount = 1;
        let lastFailedMaxRequired = seedReq;

        if (seedLimit === 1 || candSeedInputs.size === 0 || seedHasGitBase || seedSingleContext) {
          if (1 >= seedReq) {
            bestChosen = [candSeed];
          }
        } else {
          let widthCap = seedLimit;
          while (widthCap >= seedReq) {
            const group = [candSeed];
            const groupPayloads = [candSeedPayload];
            const usedOutputsLower = new Set([normalizeOutputKey(seedOut)]);
            const usedInputs = new Set(candSeedInputs);
            let maxRequired = seedReq;
            const seedExplicitMode = candSeedPayload.modeExplicit ? String(candSeedPayload.mode || '').trim().toLowerCase() : null;

            for (let i = 0; i < eligible.length && group.length < seedLimit; i += 1) {
              if (i === s) continue;
              const cand = eligible[i];
              if (candSeedIsT0 && Number(cand.tier) !== 0) break;
              if (!candSeedIsT0 && Number(cand.tier) === 0) continue;
              const candReq = Number(cand.required_width);
              if (candReq > widthCap) continue;
              if (cand.contract !== candSeed.contract || cand.duration !== candSeed.duration) continue;
              if (cand.isolation !== candSeed.isolation) continue;
              if (cand.consumer !== candSeed.consumer) continue;
              if (cand.model !== candSeed.model || cand.effort !== candSeed.effort) continue;
              const candPayload = parsedPayloads[i];
              if (isExplicitSingleContextMode(candPayload)) continue;
              const candExplicitMode = candPayload.modeExplicit ? String(candPayload.mode || '').trim().toLowerCase() : null;
              if (seedExplicitMode !== candExplicitMode && (seedExplicitMode === 'ultra' || candExplicitMode === 'ultra')) continue;
              if (seedExplicitMode && candExplicitMode && seedExplicitMode !== candExplicitMode) continue;
              if (String(candPayload.gitTree || '') !== seedGitTree || String(candPayload.base || '') !== seedBase) continue;
              if (String(candPayload.hostChecks || '') !== seedHostChecks
                || String(candPayload.qualityBar || '') !== seedQualityBar
                || String(candPayload.exitCriterion || '') !== seedExitCriterion) {
                continue;
              }
              const candInputs = parsedInputs[i];
              if (candInputs.size === 0) continue;
              let overlaps = false;
              for (const k of candInputs) {
                for (const u of usedInputs) {
                  if (inputPathsOverlap(k, u)) {
                    overlaps = true;
                    break;
                  }
                }
                if (overlaps) break;
              }
              if (overlaps) continue;
              const candOut = candPayload.expectedOutput || `slice-${group.length + 1}.md`;
              const candOutKey = normalizeOutputKey(candOut);
              if (usedOutputsLower.has(candOutKey)) continue;
              if (!fitsCompactPromptBudget([...groupPayloads, candPayload], policy, { safetyMarginBytes: 128 })) continue;
              usedOutputsLower.add(candOutKey);
              for (const k of candInputs) usedInputs.add(k);
              group.push(cand);
              groupPayloads.push(candPayload);
              maxRequired = Math.max(maxRequired, candReq);
            }

            if (group.length >= maxRequired) {
              bestChosen = group;
              break;
            }
            lastFailedChosenCount = group.length;
            lastFailedMaxRequired = maxRequired;
            const nextCap = Math.min(widthCap - 1, maxRequired - 1);
            if (nextCap < seedReq) break;
            widthCap = nextCap;
          }
        }

        if (bestChosen) {
          seed = candSeed;
          seedIsT0 = candSeedIsT0;
          effectiveLimit = seedLimit;
          chosen = bestChosen;
          break;
        }
        if (!firstFailure) {
          firstFailure = {
            exitCode: 6,
            payload: {
              ok: false,
              op: 'pop-burst',
              reason: 'REQUIRED_WIDTH_UNMET',
              requiredWidth: lastFailedMaxRequired,
              chosenCount: lastFailedChosenCount,
              remainingCap: seedLimit,
            },
          };
        }
      }

      // Enforce requiredWidth against ACTUAL chosen slice count BEFORE any reservation side effects!
      if (!chosen || !seed) {
        return firstFailure || {
          exitCode: 6,
          payload: {
            ok: false,
            op: 'pop-burst',
            reason: 'REQUIRED_WIDTH_UNMET',
            remainingCap,
          },
        };
      }

      const hasHealV2 = chosen.some((j) => requiresWitnessFirewall(j.contract));
      if (hasHealV2 && (!Array.isArray(policy.needleFiles) || policy.needleFiles.length === 0)) {
        throw new GateRefusalError(
          'missing-policy-needle-files',
          seed.job_id,
          'Refused popping heal-v2 job without policy --needle-file configured at init',
        );
      }

      const coalesceAgeMs = effectiveNow - Number(seed.created_at);
      const coalesceWaitMs = (!seedIsT0 && Number(seed.tier) === 1 && chosen.length < effectiveLimit && coalesceAgeMs < (policy.t1CoalesceMs ?? DEFAULT_T1_COALESCE_MS))
        ? ((policy.t1CoalesceMs ?? DEFAULT_T1_COALESCE_MS) - coalesceAgeMs)
        : 0;

      if (dryRun) {
        return {
          exitCode: 0,
          payload: {
            ok: true,
            op: 'pop-burst',
            dryRun: true,
            executor: execNorm,
            remainingCap: effectiveLimit,
            unconsumedBatches,
            coalesceWaitMs,
            jobs: chosen.map((j) => ({ jobId: j.job_id, tier: j.tier, contract: j.contract, duration: j.duration })),
          },
        };
      }

      const attemptId = `att-${randomBytes(8).toString('hex')}`;
      const burstId = `b-${randomBytes(6).toString('hex')}`;
      const nonce = randomBytes(16).toString('hex');
      const runsDir = path.join(policy.localOutDir, 'runs');
      const sinkDir = path.join(runsDir, attemptId);

      // Validate sinkDir path cleanly before committing; actual mkdirSync happens OUTSIDE the retriable TX!
      const checkedSink = validateLocalOutDir(sinkDir, { targetRoots: [policy.repoDir, canonicalControl] });
      if (existsSync(checkedSink)) {
        const existingEntries = readdirSync(checkedSink);
        if (existingEntries.length > 0) {
          throw new GateRefusalError('non-empty-sink-dir', attemptId, 'Refused non-empty attempt sink directory');
        }
      }

      db.prepare(`
        INSERT INTO attempts (
          attempt_id, burst_id, nonce, executor, contract, duration, state, result_state,
          manifest_sha256, manifest_path, prompt_path, sink_dir, rev, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'RESERVED', 'NONE', NULL, NULL, NULL, ?, 1, ?, ?)
      `).run(attemptId, burstId, nonce, execNorm, seed.contract, seed.duration, checkedSink, effectiveNow, effectiveNow);

      const slicesOut = [];
      const reservedJobs = [];
      for (let idx = 0; idx < chosen.length; idx += 1) {
        const j = chosen[idx];
        const jp = JSON.parse(j.payload_json);
        const sliceId = idx + 1;
        const expectedOutput = jp.expectedOutput || `slice-${sliceId}.md`;
        db.prepare(`
          INSERT INTO attempt_slices (attempt_id, slice_id, expected_output, expected_output_lower, job_id)
          VALUES (?, ?, ?, ?, ?)
        `).run(attemptId, sliceId, expectedOutput, normalizeOutputKey(expectedOutput), j.job_id);
        const upd = db.prepare("UPDATE jobs SET state = 'RESERVED', rev = rev + 1 WHERE job_id = ? AND state = 'QUEUED' AND rev = ?").run(j.job_id, j.rev);
        if (upd.changes !== 1) {
          throw new GateRefusalError('rev-mismatch', j.job_id, `Job ${j.job_id} changed state concurrently during pop-burst`);
        }
        reservedJobs.push({ jobId: j.job_id, reservedRev: Number(j.rev) + 1 });
        slicesOut.push({ sliceId, jobId: j.job_id, expectedOutput });
      }
      db.prepare('UPDATE meta SET rev = rev + 1 WHERE id = 1').run();
      const seq = appendEvent(db, { attemptId, kind: 'RESERVED', reason: `slices=${chosen.length}`, at: effectiveNow });

      sinkDirToProvision = checkedSink;
      provisionedAttempt = { attemptId, jobs: reservedJobs };
      return {
        exitCode: 0,
        payload: {
          ok: true,
          op: 'pop-burst',
          attemptId,
          burstId,
          nonce,
          executor: execNorm,
          contract: seed.contract,
          duration: seed.duration,
          sinkDir: checkedSink,
          rev: 1,
          coalesceWaitMs,
          slices: slicesOut,
          seq,
        },
      };
    });
  } finally {
    db.close();
  }

  // Provision sink directory OUTSIDE the retriable SQLite transaction so a rolled-back TX never orphans directories.
  if (sinkDirToProvision) {
    try {
      mkdirSync(sinkDirToProvision, { recursive: true, mode: 0o700 });
    } catch (mkdirErr) {
      if (provisionedAttempt) {
        let compDb = null;
        try {
          compDb = openQueueDb(canonicalControl);
          withImmediateTx(compDb, () => {
            const compNow = nowMs ?? Date.now();
            const attUpd = compDb.prepare(
              "UPDATE attempts SET state = 'CANCELLED', rev = rev + 1, updated_at = ? WHERE attempt_id = ? AND state = 'RESERVED' AND rev = 1",
            ).run(compNow, provisionedAttempt.attemptId);
            if (attUpd.changes === 1) {
              let requeuedCount = 0;
              for (const pj of provisionedAttempt.jobs) {
                const jUpd = compDb.prepare(
                  "UPDATE jobs SET state = 'QUEUED', rev = rev + 1 WHERE job_id = ? AND state = 'RESERVED' AND rev = ?",
                ).run(pj.jobId, pj.reservedRev);
                if (jUpd.changes === 1) requeuedCount += 1;
              }
              compDb.prepare('UPDATE meta SET rev = rev + 1 WHERE id = 1').run();
              appendEvent(compDb, {
                attemptId: provisionedAttempt.attemptId,
                kind: 'ATTEMPT_CANCELLED_PROVISION_FAILED',
                reason: `mkdir=${mkdirErr?.code || 'IO_ERROR'};requeued=${requeuedCount}`,
                at: compNow,
              });
            }
          });
        } catch (compErr) {
          const combined = new Error(
            `Failed to provision sink directory for attempt ${provisionedAttempt.attemptId}: ${mkdirErr?.message || String(mkdirErr)}; compensation rollback failed (attempt ${provisionedAttempt.attemptId} may remain RESERVED): ${compErr?.message || String(compErr)}`,
            { cause: mkdirErr },
          );
          combined.attemptId = provisionedAttempt.attemptId;
          combined.mkdirError = mkdirErr;
          combined.compensationError = compErr;
          if (mkdirErr?.code) combined.code = mkdirErr.code;
          throw combined;
        } finally {
          if (compDb) {
            try { compDb.close(); } catch { /* ignore */ }
          }
        }
      }
      throw mkdirErr;
    }
  }
  return txResult;
}

export function stageAttempt({ controlDir, attemptId, rev, stageDir = null, nowMs = null }) {
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  const policy = loadPolicy(canonicalControl);
  const db = openQueueDb(canonicalControl, { readonly: true });

  let attemptRow;
  let sliceRows;
  try {
    attemptRow = db.prepare('SELECT * FROM attempts WHERE attempt_id = ?').get(attemptId);
    if (!attemptRow) throw new UsageError(`Attempt not found: ${attemptId}`);
    if (attemptRow.state !== 'RESERVED') {
      throw new GateRefusalError('invalid-attempt-state', attemptId, `Attempt ${attemptId} must be RESERVED to stage (got ${attemptRow.state})`);
    }
    if (Number(attemptRow.rev) !== Number(rev)) {
      throw new GateRefusalError('rev-mismatch', attemptId, `CAS rev mismatch for ${attemptId}: expected ${attemptRow.rev}, got ${rev}`);
    }
    sliceRows = db.prepare(`
      SELECT s.slice_id, s.expected_output, j.job_id, j.tier, j.contract, j.consumer, j.payload_json
      FROM attempt_slices s JOIN jobs j ON j.job_id = s.job_id
      WHERE s.attempt_id = ? ORDER BY s.slice_id ASC
    `).all(attemptId);
  } finally {
    db.close();
  }

  if (sliceRows.length === 0) {
    throw new GateRefusalError('empty-attempt', attemptId, `Attempt ${attemptId} has no slices`);
  }

  const firstJob = JSON.parse(sliceRows[0].payload_json);
  const refConsumer = String(sliceRows[0].consumer || '');
  const refGitTree = String(firstJob.gitTree || '');
  const refBase = String(firstJob.base || '');
  const refModel = String(firstJob.model || '');
  const refEffort = String(firstJob.effort || '');
  const refHostChecks = String(firstJob.hostChecks || '');
  const refQualityBar = String(firstJob.qualityBar || '');
  const refExitCriterion = String(firstJob.exitCriterion || '');
  const allFileRels = [];
  const allPaths = [];
  const callerFileHashes = [];
  const sliceFileAssignments = [];
  let isHealV2 = requiresWitnessFirewall(attemptRow.contract);

  for (const sr of sliceRows) {
    if (requiresWitnessFirewall(sr.contract)) isHealV2 = true;
    const jp = JSON.parse(sr.payload_json);
    if (String(sr.consumer || '') !== refConsumer || (jp.consumer !== undefined && String(jp.consumer) !== refConsumer)) {
      throw new GateRefusalError('consumer-mismatch', attemptId, `Refused multi-owner attempt ${attemptId}: all slices must share one consumer`);
    }
    if (String(jp.gitTree || '') !== refGitTree || String(jp.base || '') !== refBase
      || String(jp.model || '') !== refModel || String(jp.effort || '') !== refEffort
      || String(jp.hostChecks || '') !== refHostChecks
      || String(jp.qualityBar || '') !== refQualityBar
      || String(jp.exitCriterion || '') !== refExitCriterion) {
      throw new GateRefusalError(
        'heterogeneous-attempt-slices',
        attemptId,
        `Refused heterogeneous slices in attempt ${attemptId} (gitTree/base/model/effort/criteria mismatch)`,
      );
    }

    const sliceOwned = [];
    const jpFiles = Array.isArray(jp.files) ? jp.files : [];
    const jpPaths = Array.isArray(jp.paths) ? jp.paths : [];
    if (jpPaths.length > 0 && !refGitTree) {
      throw new GateRefusalError('invalid-input-scope', sr.job_id, 'Refused paths[] without gitTree during stage');
    }
    if (jpFiles.length > 0 && refGitTree) {
      throw new GateRefusalError('invalid-input-scope', sr.job_id, 'Refused files[] with gitTree during stage');
    }
    if (jpFiles.length === 0 && !refGitTree && jp.allowWholeRepo !== true) {
      throw new GateRefusalError('missing-input-scope', sr.job_id, 'Refused empty input scope without explicit allowWholeRepo: true');
    }

    for (const f of jpFiles) {
      const rel = (typeof f === 'string' ? f : String(f?.rel || '')).replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').replace(/\/+$/, '');
      if (rel) {
        allFileRels.push(rel);
        sliceOwned.push(rel);
      }
      if (f && typeof f === 'object' && typeof f.sha256 === 'string' && f.sha256.trim()) {
        callerFileHashes.push({
          rel,
          sha256: f.sha256.trim().toLowerCase(),
          hashDomain: f.hashDomain || null,
        });
      }
    }
    for (const p of jpPaths) {
      const normP = String(p || '').replace(/\\/g, '/').replace(/^(?:\.\/)+/, '').replace(/\/+$/, '');
      if (normP) {
        allPaths.push(normP);
        sliceOwned.push(normP);
      }
    }
    sliceFileAssignments.push(sliceOwned);
  }

  // Witness Firewall Layer 3: EVERY heal-v2 staging (all tiers) MUST have policy needleFiles configured so stageDotPack generates a fresh manifest-bound witnessFirewallReceipt (Q-05)!
  if (isHealV2 && (!Array.isArray(policy.needleFiles) || policy.needleFiles.length === 0)) {
    throw new GateRefusalError(
      'missing-policy-needle-files',
      attemptId,
      'Refused staging heal-v2 attempt without policy --needle-file configured at init',
    );
  }

  const stageNonce = randomBytes(6).toString('hex');
  let stageOutDir;
  const customStageDir = typeof stageDir === 'string' && stageDir.trim().length > 0;
  if (customStageDir) {
    const stageCheck = inspectNoReparsePath(stageDir, {
      label: '--stage-dir',
      allowMissingTail: true,
      allowTilde: false,
      checkPortableSegments: false,
      expectKind: 'dir',
    });
    if (!stageCheck.ok) {
      const reason = stageCheck.reason === 'reparse-point' ? 'reparse-point' : 'invalid-stage-dir';
      throw new GateRefusalError(reason, '--stage-dir', stageCheck.detail);
    }
    const canonicalStageDir = stageCheck.canonicalPath;
    if (isWithinRoot(canonicalStageDir, canonicalControl) || isWithinRoot(canonicalControl, canonicalStageDir)) {
      throw new GateRefusalError(
        'stage-dir-overlaps-control',
        '--stage-dir',
        'Refused: --stage-dir must be strictly disjoint from --control-dir / --queue',
      );
    }
    if (isWithinRoot(canonicalStageDir, policy.repoDir) || isWithinRoot(policy.repoDir, canonicalStageDir)) {
      throw new GateRefusalError(
        'stage-dir-overlaps-repo',
        '--stage-dir',
        'Refused: --stage-dir must be strictly disjoint from target repository',
      );
    }
    if (isWithinRoot(canonicalStageDir, policy.localOutDir)
      || isWithinRoot(policy.localOutDir, canonicalStageDir)
      || isWithinRoot(canonicalStageDir, attemptRow.sink_dir)
      || isWithinRoot(attemptRow.sink_dir, canonicalStageDir)) {
      throw new GateRefusalError(
        'stage-dir-overlaps-local-out',
        '--stage-dir',
        'Refused: --stage-dir must be strictly disjoint from --local-out sink directory',
      );
    }
    stageOutDir = canonicalStageDir;
  } else {
    stageOutDir = path.join(canonicalControl, 'staged', `${attemptId}-${stageNonce}`);
  }

  // A-#12 (A-O-05): Reserve stageOutDir exclusively via atomic non-recursive mkdirSync BEFORE any I/O!
  // Losing concurrent racers get EEXIST and NEVER touch or delete the winner's directory or files.
  const stageParentDir = path.dirname(stageOutDir);
  if (!existsSync(stageParentDir)) {
    mkdirSync(stageParentDir, { recursive: true, ...(process.platform !== 'win32' ? { mode: 0o700 } : {}) });
  }
  let ownsStageDir = false;
  let ownedStageDirStat = null;
  try {
    mkdirSync(stageOutDir, process.platform !== 'win32' ? { mode: 0o700 } : undefined);
    ownsStageDir = true;
    const st = lstatSync(stageOutDir, { bigint: true });
    ownedStageDirStat = { dev: st.dev, ino: st.ino };
  } catch (mkdirErr) {
    if (mkdirErr && mkdirErr.code === 'EEXIST') {
      let hasEntries = false;
      try { hasEntries = readdirSync(stageOutDir).length > 0; } catch { hasEntries = true; }
      throw new GateRefusalError(
        hasEntries ? 'stage-dir-not-empty' : 'stage-dir-already-exists',
        '--stage-dir',
        hasEntries
          ? 'Refused: --stage-dir already exists and is not empty; pass a fresh unused directory path'
          : 'Refused: --stage-dir already exists (concurrent or prior reservation); pass a fresh unused directory path',
      );
    }
    throw mkdirErr;
  }

  const hasPerSliceSpecs = sliceRows.length > 1 && sliceFileAssignments.every((arr) => arr.length > 0);
  const allSliceJobs = sliceRows.map((sr) => JSON.parse(sr.payload_json));
  const resolvedMode = resolveBurstMode(allSliceJobs);
  const requestedModel = refModel.trim() && refModel.trim().toLowerCase() !== 'default' ? refModel.trim() : null;
  const stageOpts = {
    mode: resolvedMode,
    ...(firstJob.effort ? { effort: String(firstJob.effort).trim().toLowerCase() } : {}),
    ...(requestedModel ? { requestedModel } : {}),
    slices: sliceRows.length,
    delivery: 'local-disk',
    localOut: attemptRow.sink_dir,
    contract: attemptRow.contract,
    compactPrompt: true,
    burstId: attemptRow.burst_id,
    attemptId: attemptRow.attempt_id,
    nonce: attemptRow.nonce,
    denyGlobs: policy.forbiddenGlobs || [],
    needleFiles: policy.needleFiles || [],
    task: sliceRows.map((sr, i) => `Slice ${i + 1}: ${JSON.parse(sr.payload_json).task}`).join(' | '),
    hostChecks: firstJob.hostChecks || '',
    qualityBar: firstJob.qualityBar || '',
    exitCriterion: firstJob.exitCriterion || '',
    expectedOutputs: sliceRows.map((sr) => sr.expected_output),
    ...(hasPerSliceSpecs ? { sliceFileAssignments } : {}),
    out: stageOutDir,
  };
  if (firstJob.gitTree) {
    stageOpts.gitTree = firstJob.gitTree;
    stageOpts.gitRepo = policy.repoDir;
    if (firstJob.base) stageOpts.base = firstJob.base;
    if (allPaths.length > 0) stageOpts.paths = [...new Set(allPaths)];
  } else {
    stageOpts.root = policy.repoDir;
    stageOpts.files = allFileRels.length > 0
      ? [...new Set(allFileRels)].map((r) => path.resolve(policy.repoDir, r))
      : [policy.repoDir];
  }

  let sealedCommitted = false;
  let createdArtifactIdentities = [];
  try {
    const staged = stageDotPack(stageOpts, { cwd: policy.repoDir });
    if (Array.isArray(staged.createdArtifacts) && staged.createdArtifacts.length > 0) {
      createdArtifactIdentities = staged.createdArtifacts;
    } else {
      createdArtifactIdentities = [
        ...(staged.packPaths || []),
        staged.promptPath,
        staged.manifestPath,
        staged.witnessReceiptPath,
      ].filter(Boolean).map((p) => {
        try {
          const st = lstatSync(p, { bigint: true });
          return { path: p, dev: st.dev.toString(), ino: st.ino.toString() };
        } catch {
          return { path: p, dev: null, ino: null };
        }
      });
    }
    const emittedOutputs = staged.manifest?.delivery?.expectedOutputs || [];
    if (emittedOutputs.length !== sliceRows.length || (staged.manifest?.slices?.length || 0) !== sliceRows.length) {
      throw new GateRefusalError(
        'slice-count-mismatch',
        attemptId,
        `Staged slice count (${emittedOutputs.length}) does not match reserved attempt slices (${sliceRows.length})`,
      );
    }

    // Verify exact per-slice file membership and single-owner disjointness for multi-job bursts before sealing!
    if (hasPerSliceSpecs) {
      const seenStagedFiles = new Set();
      for (let i = 0; i < sliceRows.length; i += 1) {
        const expectedSet = new Set(sliceFileAssignments[i].map((r) => (process.platform === 'win32' ? r.toLowerCase() : r)));
        const actualFiles = staged.manifest.slices[i]?.files || [];
        if (actualFiles.length === 0) {
          throw new GateRefusalError('slice-membership-mismatch', attemptId, `Slice ${i + 1} received zero staged files`);
        }
        for (const af of actualFiles) {
          const ak = process.platform === 'win32' ? af.toLowerCase() : af;
          if (seenStagedFiles.has(ak)) {
            throw new GateRefusalError('slice-membership-mismatch', attemptId, `File "${af}" was assigned to multiple slices in attempt ${attemptId}`);
          }
          seenStagedFiles.add(ak);
          let allowed = expectedSet.has(ak);
          if (!allowed) {
            for (const exp of expectedSet) {
              if (exp && (exp === '.' || ak.startsWith(`${exp}/`))) { allowed = true; break; }
            }
          }
          if (!allowed) {
            throw new GateRefusalError('slice-membership-mismatch', attemptId, `Slice ${i + 1} contains file "${af}" not assigned to its owning job`);
          }
        }
      }
    }

    // Verify Witness Firewall Layer 3 manifest-bound + policy-bound receipt when Tier 0 heal-v2 or policy needleFiles are active!
    let witnessReceiptJson = null;
    if (staged.witnessFirewallReceipt) {
      const expectedNeedleDigests = computeNeedleFileDigests(policy.needleFiles || [], policy.repoDir);
      const expectedPolicySha = computeWitnessPolicyBinding({
        contract: attemptRow.contract,
        denyGlobs: policy.forbiddenGlobs || [],
        needleFileDigests: expectedNeedleDigests,
        needleCount: staged.witnessFirewallReceipt.needleCount,
      });
      if (
        staged.witnessFirewallReceipt.verified !== true
        || staged.witnessFirewallReceipt.manifestSha256 !== staged.manifestSha256
        || staged.witnessFirewallReceipt.policyBindingSha256 !== expectedPolicySha
      ) {
        throw new GateRefusalError('witness-receipt-mismatch', attemptId, 'Staged Witness Firewall receipt does not bind to manifestSha256 and active policy');
      }
      witnessReceiptJson = JSON.stringify(staged.witnessFirewallReceipt);
      // Keep external Dot-readable --stage-dir free of control-plane receipt files (store receipt under controlDir/staged/).
      if (customStageDir && staged.witnessReceiptPath && existsSync(staged.witnessReceiptPath)) {
        const ctrlStagedDir = path.join(canonicalControl, 'staged');
        mkdirSync(ctrlStagedDir, { recursive: true, ...(process.platform !== 'win32' ? { mode: 0o700 } : {}) });
        const ctrlReceiptPath = path.join(ctrlStagedDir, `${attemptId}-${stageNonce}-witness-receipt.json`);
        writeFileSync(ctrlReceiptPath, readFileSync(staged.witnessReceiptPath), process.platform !== 'win32' ? { mode: 0o600 } : undefined);
        unlinkSync(staged.witnessReceiptPath);
      }
    } else if (isHealV2) {
      throw new GateRefusalError('missing-witness-firewall-receipt', attemptId, 'heal-v2 staging failed to produce manifest-bound witnessFirewallReceipt');
    }

    // Verify every caller-supplied files[].sha256 against staged manifest before committing SEALED!
    if (callerFileHashes.length > 0) {
      const manifestByRel = new Map();
      for (const mf of staged.manifest.files || []) {
        const k = process.platform === 'win32' ? mf.rel.toLowerCase() : mf.rel;
        manifestByRel.set(k, mf);
      }
      for (const req of callerFileHashes) {
        const k = process.platform === 'win32' ? req.rel.toLowerCase() : req.rel;
        const mf = manifestByRel.get(k);
        if (!mf) {
          throw new GateRefusalError('caller-sha256-mismatch', req.rel, `Caller-pinned file "${req.rel}" missing from staged manifest`);
        }
        const rawHash = String(mf.rawSha256 || '').toLowerCase();
        const packedHash = String(mf.sha256 || '').toLowerCase();
        const matchesDomain = (h) => Boolean(h && (h === req.sha256 || (req.sha256.length === 12 && h.startsWith(req.sha256))));
        const matches = req.hashDomain === 'raw'
          ? matchesDomain(rawHash)
          : (req.hashDomain === 'packed' ? matchesDomain(packedHash) : (matchesDomain(rawHash) || matchesDomain(packedHash)));
        if (!matches) {
          throw new GateRefusalError('caller-sha256-mismatch', req.rel, `Staged hash for "${req.rel}" does not match caller-supplied sha256`);
        }
      }
    }

    // Hash EVERY pack file assigned to each slice deterministically.
    const slicePackHashes = new Map();
    for (const sr of sliceRows) {
      const packFiles = staged.manifest.slices[sr.slice_id - 1]?.packFiles;
      if (!Array.isArray(packFiles) || packFiles.length === 0) {
        throw new GateRefusalError('missing-slice-pack', attemptId, `No pack files emitted for slice ${sr.slice_id}`);
      }
      const orderedPairs = [];
      for (const pf of packFiles) {
        const packPath = path.join(stageOutDir, pf);
        if (!existsSync(packPath)) {
          throw new GateRefusalError('missing-slice-pack', pf, `Emitted pack file "${pf}" not found on disk`);
        }
        orderedPairs.push([pf, sha256Buf(readFileSync(packPath))]);
      }
      slicePackHashes.set(sr.slice_id, sha256Hex(JSON.stringify(orderedPairs)));
    }

    const promptBuf = readFileSync(staged.promptPath);
    const promptSha256 = sha256Buf(promptBuf);
    const promptBytes = promptBuf.length;

    // Commit SEALED state inside BEGIN IMMEDIATE with CAS re-check + pre-send expiry guard (A-#13).
    const db2 = openQueueDb(canonicalControl);
    try {
      const result = withImmediateTx(db2, () => {
        const effectiveNow = nowMs ?? Date.now();
        const cur = db2.prepare('SELECT state, rev FROM attempts WHERE attempt_id = ?').get(attemptId);
        if (!cur || cur.state !== 'RESERVED' || Number(cur.rev) !== Number(rev)) {
          throw new GateRefusalError('rev-mismatch', attemptId, `Attempt ${attemptId} changed concurrently during staging`);
        }
        const expiredInStage = db2.prepare(`
          SELECT s.job_id FROM attempt_slices s JOIN jobs j ON j.job_id = s.job_id
          WHERE s.attempt_id = ? AND j.expires_at <= ? LIMIT 1
        `).get(attemptId, effectiveNow);
        if (expiredInStage) {
          sweepPreSendExpiry(db2, effectiveNow, { targetAttemptId: attemptId });
          throw new GateRefusalError('attempt-expired', attemptId, `Attempt ${attemptId} expired before SEALED commit`);
        }
        const nextRev = Number(rev) + 1;
        const sealUpd = db2.prepare(`
          UPDATE attempts SET state = 'SEALED', manifest_sha256 = ?, manifest_path = ?, prompt_path = ?, prompt_sha256 = ?, prompt_bytes = ?, witness_receipt_json = ?, rev = ?, updated_at = ?
          WHERE attempt_id = ? AND state = 'RESERVED' AND rev = ?
        `).run(staged.manifestSha256, staged.manifestPath, staged.promptPath, promptSha256, promptBytes, witnessReceiptJson, nextRev, effectiveNow, attemptId, Number(rev));
        if (sealUpd.changes !== 1) {
          throw new GateRefusalError('rev-mismatch', attemptId, `Attempt ${attemptId} changed concurrently during SEALED commit`);
        }
        for (const sr of sliceRows) {
          db2.prepare('UPDATE attempt_slices SET pack_sha256 = ? WHERE attempt_id = ? AND slice_id = ?').run(slicePackHashes.get(sr.slice_id), attemptId, sr.slice_id);
        }
        const seq = appendEvent(db2, { attemptId, kind: 'SEALED', sha256: staged.manifestSha256, at: effectiveNow });
        return {
          exitCode: 0,
          payload: {
            ok: true,
            op: 'stage',
            attemptId,
            rev: nextRev,
            stageDir: stageOutDir,
            manifestPath: staged.manifestPath,
            manifestSha256: staged.manifestSha256,
            promptPath: staged.promptPath,
            promptSha256,
            promptBytes,
            packPaths: staged.packPaths,
            ...(staged.witnessFirewallReceipt ? { witnessFirewallReceipt: staged.witnessFirewallReceipt } : {}),
            seq,
          },
        };
      });
      sealedCommitted = true;
      return result;
    } finally {
      db2.close();
    }
  } catch (err) {
    // A-#12 (A-O-05) + U-11: Verify stageOutDir identity BEFORE unlinking any children; never unlink null/mismatched identities; ZERO rmSync!
    if (!sealedCommitted && ownsStageDir && ownedStageDirStat && existsSync(stageOutDir)) {
      cleanupOwnedStageArtifacts(stageOutDir, ownedStageDirStat, createdArtifactIdentities);
    }
    // Release RESERVED atomically under rev CAS on terminal pre-SEALED failure (Q-01 / SB-P2-3):
    // Requeue-by-ungrouping ONLY for recoverable multi-slice burst-size errors; deterministic content/security/policy refusals
    // ALWAYS mark attempt BLOCKED + jobs FAILED so they NEVER enter an infinite poison requeue loop!
    const isCompactOverflow = /Compact prompt exceeded/i.test(String(err?.message || ''));
    const isTerminalStageErr = !sealedCommitted && (
      isCompactOverflow
      || (err instanceof GateRefusalError && err.reason !== 'rev-mismatch' && err.reason !== 'attempt-expired')
      || err instanceof UsageError
    );
    if (isTerminalStageErr) {
      const releaseReason = isCompactOverflow ? 'compact-prompt-overflow' : (err?.reason || 'stage-terminal-failure');
      const isRecoverableBurstSplit = sliceRows.length > 1 && (
        isCompactOverflow
        || releaseReason === 'slice-count-mismatch'
        || releaseReason === 'slice-membership-mismatch'
      );
      let recoveryErr = null;
      try {
        const relDb = openQueueDb(canonicalControl);
        try {
          withImmediateTx(relDb, () => {
            const effectiveNow = nowMs ?? Date.now();
            const cur = relDb.prepare('SELECT state, rev FROM attempts WHERE attempt_id = ?').get(attemptId);
            if (cur && cur.state === 'RESERVED' && Number(cur.rev) === Number(rev)) {
              const targetAttemptState = isRecoverableBurstSplit ? 'CANCELLED' : 'BLOCKED';
              const targetJobState = isRecoverableBurstSplit ? 'QUEUED' : 'FAILED';
              const attUpd = relDb.prepare(
                "UPDATE attempts SET state = ?, rev = rev + 1, updated_at = ? WHERE attempt_id = ? AND state = 'RESERVED' AND rev = ?",
              ).run(targetAttemptState, effectiveNow, attemptId, Number(rev));
              if (attUpd.changes !== 1) {
                throw new Error(`Failed to release RESERVED attempt ${attemptId} (changes=${attUpd.changes})`);
              }
              const jobUpd = relDb.prepare(`
                UPDATE jobs SET state = ?, rev = rev + 1
                WHERE job_id IN (SELECT job_id FROM attempt_slices WHERE attempt_id = ?) AND state = 'RESERVED'
              `).run(targetJobState, attemptId);
              if (jobUpd.changes !== sliceRows.length) {
                throw new Error(`Expected ${sliceRows.length} RESERVED job(s) updated to ${targetJobState}, got ${jobUpd.changes}`);
              }
              appendEvent(relDb, { attemptId, kind: targetAttemptState, reason: releaseReason, at: effectiveNow });
            }
          });
        } finally {
          relDb.close();
        }
      } catch (rErr) {
        recoveryErr = rErr;
      }
      if (recoveryErr) {
        const combined = new Error(
          `${err?.message || String(err)}; additionally failed to release RESERVED attempt ${attemptId}: ${recoveryErr?.message || String(recoveryErr)}`,
        );
        combined.cause = err;
        throw combined;
      }
    }
    throw err;
  }
}

export function permitAttempt({ controlDir, attemptId, rev, requestId, maxActiveExecutorSlices = null, nowMs = null }) {
  if (!requestId || !String(requestId).trim()) throw new UsageError('permit requires --request-id <key>');
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  const policy = loadPolicy(canonicalControl);
  const reqSha = sha256Hex(JSON.stringify({ attemptId, rev: Number(rev) }));

  const db = openQueueDb(canonicalControl);
  try {
    return withImmediateTx(db, () => {
      const effectiveNow = nowMs ?? Date.now();
      // ALWAYS inspect current attempt state AND result_state BEFORE replaying any historical permit requestId!
      const cur = db.prepare('SELECT state, result_state, rev, manifest_sha256, contract, witness_receipt_json, executor FROM attempts WHERE attempt_id = ?').get(attemptId);
      if (!cur) throw new UsageError(`Attempt not found: ${attemptId}`);
      if (cur.state === 'UNKNOWN_DELIVERY') {
        const prior = checkIdempotency(db, requestId, 'permit', reqSha);
        return {
          exitCode: 5,
          payload: {
            ok: false,
            op: 'permit',
            sendAllowed: false,
            reason: 'UNKNOWN_DELIVERY_NO_AUTO_RETRY',
            attemptId,
            state: cur.state,
            resultState: cur.result_state || 'NONE',
            rev: Number(cur.rev),
            ...(prior ? { replayed: true, priorPermit: prior.payload } : {}),
          },
        };
      }

      const replay = checkIdempotency(db, requestId, 'permit', reqSha);
      if (replay) {
        const resultState = cur.result_state || 'NONE';
        if (cur.state === 'SEND_INTENT' && resultState === 'NONE') {
          return {
            exitCode: 5,
            payload: {
              ok: false,
              op: 'permit',
              sendAllowed: false,
              reason: 'AMBIGUOUS_REPLAY_RECONCILE_REQUIRED',
              attemptId,
              state: cur.state,
              resultState,
              rev: Number(cur.rev),
              replayed: true,
              ambiguousReplay: true,
              priorPermit: replay.payload,
              note: 'Historical SEND_INTENT permit replayed while delivery is unconfirmed; inspect sink/attempt and record receipt (accepted, unknown_delivery, or blocked) instead of resending',
            },
          };
        }
        return {
          exitCode: replay.exitCode,
          payload: {
            ok: true,
            op: 'permit',
            sendAllowed: false,
            attemptId,
            state: cur.state,
            resultState,
            rev: Number(cur.rev),
            replayed: true,
            priorPermit: replay.payload,
          },
        };
      }

      if (cur.state !== 'SEALED') {
        throw new GateRefusalError('invalid-attempt-state', attemptId, `Refused permit: attempt ${attemptId} is in state ${cur.state} (must be SEALED)`);
      }
      if (Number(cur.rev) !== Number(rev)) {
        throw new GateRefusalError('rev-mismatch', attemptId, `CAS rev mismatch for ${attemptId}: expected ${cur.rev}, got ${rev}`);
      }

      // Witness Firewall Layer 3 enforcement at permit transition for ALL heal-v2 attempts regardless of tier (Q-05)!
      const hasHealV2 = requiresWitnessFirewall(cur.contract) || Boolean(db.prepare(`
        SELECT 1 FROM attempt_slices s JOIN jobs j ON j.job_id = s.job_id
        WHERE s.attempt_id = ? AND LOWER(j.contract) = 'heal-v2' LIMIT 1
      `).get(attemptId));
      if (hasHealV2) {
        let receipt = null;
        try {
          receipt = cur.witness_receipt_json ? JSON.parse(cur.witness_receipt_json) : null;
        } catch {
          receipt = null;
        }
        if (!Array.isArray(policy.needleFiles) || policy.needleFiles.length === 0) {
          throw new GateRefusalError(
            'witness-receipt-unverified',
            attemptId,
            'Refused permit for heal-v2 attempt: queue policy has no configured needleFiles',
          );
        }
        const expectedNeedleDigests = computeNeedleFileDigests(policy.needleFiles, policy.repoDir);
        const expectedPolicySha = receipt && Number.isInteger(receipt.needleCount)
          ? computeWitnessPolicyBinding({
            contract: cur.contract,
            denyGlobs: policy.forbiddenGlobs || [],
            needleFileDigests: expectedNeedleDigests,
            needleCount: receipt.needleCount,
          })
          : null;
        const vr = validateWitnessReceipt(receipt, expectedPolicySha);
        if (!vr.ok || !cur.manifest_sha256 || vr.receipt.manifestSha256 !== cur.manifest_sha256.toLowerCase()) {
          throw new GateRefusalError(
            'witness-receipt-unverified',
            attemptId,
            `Refused permit for heal-v2 attempt: ${vr.detail || 'missing or mismatched manifest/policy-bound witnessFirewallReceipt'}`,
          );
        }
      }

      // Enforce queue pause and linked job TTL expiry on SEALED attempts before committing SEND_INTENT (Q-04)!
      const metaRow = db.prepare('SELECT paused, pause_reason FROM meta WHERE id = 1').get();
      if (Number(metaRow?.paused) === 1) {
        return {
          exitCode: 6,
          payload: {
            ok: false,
            op: 'permit',
            sendAllowed: false,
            reason: 'QUEUE_PAUSED',
            pauseReason: metaRow.pause_reason || null,
            attemptId,
            state: cur.state,
            rev: Number(cur.rev),
          },
        };
      }
      const expiredSlice = db.prepare(`
        SELECT s.job_id, j.expires_at
        FROM attempt_slices s JOIN jobs j ON j.job_id = s.job_id
        WHERE s.attempt_id = ? AND j.expires_at <= ?
        LIMIT 1
      `).get(attemptId, effectiveNow);
      if (expiredSlice) {
        // A-#13 (A-O-08): Atomically cancel this expired pre-send SEALED attempt and return healthy siblings to QUEUED!
        const swept = sweepPreSendExpiry(db, effectiveNow, { targetAttemptId: attemptId });
        const sweptInfo = swept.expiredAttempts[0] || null;
        return {
          exitCode: 6,
          payload: {
            ok: false,
            op: 'permit',
            sendAllowed: false,
            reason: 'ATTEMPT_EXPIRED',
            expiredJobId: expiredSlice.job_id,
            attemptId,
            state: sweptInfo ? 'CANCELLED' : cur.state,
            rev: sweptInfo ? sweptInfo.rev : Number(cur.rev),
            ...(sweptInfo ? { requeuedSiblings: sweptInfo.requeuedSiblings } : {}),
          },
        };
      }

      // DOT-P1-6: Atomic in-flight concurrency cap check inside BEGIN IMMEDIATE accounting for BOTH
      // active/ambiguous slices AND this attempt's own width (activeInFlight + attemptSliceCount <= cap)!
      const attemptSliceCount = Number(
        db.prepare('SELECT COUNT(*) AS cnt FROM attempt_slices WHERE attempt_id = ?').get(attemptId)?.cnt || 0,
      );
      if (!Number.isInteger(attemptSliceCount) || attemptSliceCount < 1 || attemptSliceCount > MAX_SLICES) {
        throw new GateRefusalError('invalid-attempt-width', attemptId, `Invalid slice count (${attemptSliceCount}) for attempt ${attemptId}`);
      }
      if (maxActiveExecutorSlices !== null && maxActiveExecutorSlices !== undefined) {
        const rawCap = Number(maxActiveExecutorSlices);
        if (!Number.isInteger(rawCap) || rawCap < 0) {
          throw new UsageError('maxActiveExecutorSlices must be a non-negative integer');
        }
        const effectiveCap = Math.min(rawCap, policy.maxWidth || MAX_SLICES);
        const activeInFlight = Number(
          db.prepare(`
            SELECT COUNT(s.slice_id) AS cnt
            FROM attempts a
            JOIN attempt_slices s ON s.attempt_id = a.attempt_id
            WHERE a.executor = ? AND a.attempt_id != ?
              AND a.state IN ('SEND_INTENT', 'ACCEPTED', 'UNKNOWN_DELIVERY')
          `).get(cur.executor, attemptId)?.cnt || 0,
        );
        if (effectiveCap === 0 || (activeInFlight + attemptSliceCount) > effectiveCap) {
          return {
            exitCode: 6,
            payload: {
              ok: false,
              op: 'permit',
              sendAllowed: false,
              reason: 'QUOTA_BAND_CAP',
              activeCount: activeInFlight,
              attemptSliceCount,
              cap: effectiveCap,
              attemptId,
              state: cur.state,
              rev: Number(cur.rev),
            },
          };
        }
      }

      const nextRev = Number(rev) + 1;
      const permUpd = db.prepare("UPDATE attempts SET state = 'SEND_INTENT', rev = ?, updated_at = ? WHERE attempt_id = ? AND state = 'SEALED' AND rev = ?")
        .run(nextRev, effectiveNow, attemptId, Number(rev));
      if (permUpd.changes !== 1) {
        throw new GateRefusalError('rev-mismatch', attemptId, `Attempt ${attemptId} changed concurrently during permit CAS`);
      }
      const seq = appendEvent(db, { attemptId, kind: 'SEND_INTENT', sha256: cur.manifest_sha256, at: effectiveNow });
      const payload = { ok: true, op: 'permit', sendAllowed: true, attemptId, state: 'SEND_INTENT', sealedWidth: attemptSliceCount, rev: nextRev, seq };
      saveIdempotency(db, requestId, 'permit', reqSha, payload, 0);
      return { exitCode: 0, payload };
    });
  } finally {
    db.close();
  }
}

function normalizeSliceDigestsInput(sliceDigests) {
  if (sliceDigests === null || sliceDigests === undefined) return null;
  let parsed = sliceDigests;
  if (typeof sliceDigests === 'string') {
    const trimmed = sliceDigests.trim();
    if (!trimmed) return null;
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      rejectDuplicateJsonKeys(trimmed);
      try { parsed = JSON.parse(trimmed); } catch { throw new GateRefusalError('invalid-slice-digests', '--slice-digests', 'Invalid JSON in --slice-digests'); }
    } else {
      const raw = readBoundedJsonText(trimmed, '--slice-digests');
      rejectDuplicateJsonKeys(raw);
      try { parsed = JSON.parse(raw); } catch { throw new GateRefusalError('invalid-slice-digests', '--slice-digests', 'Invalid JSON in --slice-digests file'); }
    }
  }
  const map = new Map();
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (!item || typeof item !== 'object' || typeof item.output !== 'string' || typeof item.sha256 !== 'string') {
        throw new GateRefusalError('invalid-slice-digests', '--slice-digests', 'Each sliceDigests item must have { output, sha256 }');
      }
      const out = item.output.trim();
      const sha = item.sha256.trim().toLowerCase();
      if (!SHA256_HEX_RE.test(sha)) throw new GateRefusalError('invalid-sha256', out, 'Slice digest must be exact 64-hex SHA-256');
      const key = normalizeOutputKey(out);
      if (map.has(key)) throw new GateRefusalError('duplicate-slice-digest', out, `Duplicate slice digest for "${out}"`);
      map.set(key, { output: out, sha256: sha });
    }
  } else if (parsed && typeof parsed === 'object') {
    for (const [out, rawSha] of Object.entries(parsed)) {
      if (typeof rawSha !== 'string' || !SHA256_HEX_RE.test(rawSha.trim())) {
        throw new GateRefusalError('invalid-sha256', out, 'Slice digest must be exact 64-hex SHA-256');
      }
      const key = normalizeOutputKey(out.trim());
      if (map.has(key)) throw new GateRefusalError('duplicate-slice-digest', out, `Duplicate slice digest for "${out}"`);
      map.set(key, { output: out.trim(), sha256: rawSha.trim().toLowerCase() });
    }
  } else {
    throw new GateRefusalError('invalid-slice-digests', '--slice-digests', 'sliceDigests must be an array of { output, sha256 } or an object map');
  }
  return map;
}

function readBoundedVerifiedFileSha256(filePath, expectedRoot, label) {
  const checked = inspectNoReparsePath(filePath, {
    label,
    allowMissingTail: false,
    allowTilde: false,
    checkPortableSegments: false,
    expectKind: 'file',
  });
  if (!checked.ok) {
    throw new GateRefusalError(
      checked.reason === 'not-found' ? 'missing-verified-copy' : 'untrusted-verified-copy',
      label,
      checked.detail || `Verified copy "${label}" not found or unsafe`,
    );
  }
  if (!isWithinRoot(checked.canonicalPath, expectedRoot)) {
    throw new GateRefusalError('untrusted-verified-copy', label, `Verified copy "${label}" escaped verified-copies directory`);
  }
  let fd = null;
  try {
    const lst = lstatSync(checked.canonicalPath, { bigint: true });
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new GateRefusalError('untrusted-verified-copy', label, `Verified copy "${label}" must be a regular non-symlink file`);
    }
    fd = openSync(checked.canonicalPath, fsConstants.O_RDONLY | O_NOFOLLOW_FLAG);
    const fst = fstatSync(fd, { bigint: true });
    if (!fst.isFile() || fst.dev !== lst.dev || fst.ino !== lst.ino) {
      throw new GateRefusalError('untrusted-verified-copy', label, `Verified copy "${label}" identity changed during open`);
    }
    if (fst.nlink !== 1n) {
      throw new GateRefusalError('untrusted-verified-copy', label, `Refused hardlinked verified copy "${label}" (nlink=${fst.nlink.toString()})`);
    }
    if (fst.size > BigInt(MAX_VERIFIED_COPY_BYTES)) {
      throw new GateRefusalError('oversized-verified-copy', label, `Verified copy "${label}" exceeds ${MAX_VERIFIED_COPY_BYTES} bytes`);
    }
    const chunks = [];
    let total = 0;
    const chunk = Buffer.allocUnsafe(65536);
    while (true) {
      const n = readSync(fd, chunk, 0, Math.min(chunk.length, (MAX_VERIFIED_COPY_BYTES + 1) - total), null);
      if (n <= 0) break;
      total += n;
      if (total > MAX_VERIFIED_COPY_BYTES) {
        throw new GateRefusalError('oversized-verified-copy', label, `Verified copy "${label}" grew past ${MAX_VERIFIED_COPY_BYTES} bytes`);
      }
      chunks.push(Buffer.from(chunk.subarray(0, n)));
    }
    const fstPost = fstatSync(fd, { bigint: true });
    if (fstPost.dev !== fst.dev || fstPost.ino !== fst.ino || fstPost.size !== BigInt(total)) {
      throw new GateRefusalError('untrusted-verified-copy', label, `Verified copy "${label}" mutated during read`);
    }
    return sha256Buf(Buffer.concat(chunks, total));
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function verifyTrustedBatchReceipt({
  canonicalControl,
  attemptId,
  cur,
  orderedPairs,
  receiptFile = null,
}) {
  if (!cur.manifest_sha256 || !SHA256_HEX_RE.test(String(cur.manifest_sha256))) {
    throw new GateRefusalError('unsealed-attempt-manifest', attemptId, 'Cannot verify batch_valid on an attempt without a sealed manifest_sha256');
  }
  const expectedReceiptsDir = path.join(canonicalControl, 'receipts', attemptId);
  const expectedVerifiedDir = path.join(canonicalControl, 'verified-copies', attemptId);
  const rawReceiptPath = receiptFile
    ? path.resolve(String(receiptFile))
    : path.join(expectedReceiptsDir, 'batch-receipt.json');

  const recCheck = inspectNoReparsePath(rawReceiptPath, {
    label: '--receipt-file',
    allowMissingTail: false,
    allowTilde: false,
    checkPortableSegments: false,
    expectKind: 'file',
  });
  if (!recCheck.ok) {
    throw new GateRefusalError(
      recCheck.reason === 'not-found' ? 'missing-batch-receipt' : 'untrusted-batch-receipt',
      '--receipt-file',
      `${recCheck.detail || 'Trusted dot-watch batch-receipt.json not found'} (run dot-watch with --receipt-dir/--verified-dir or pass explicit --manual-reconcile)`,
    );
  }
  if (!isWithinRoot(recCheck.canonicalPath, expectedReceiptsDir)) {
    throw new GateRefusalError(
      'untrusted-batch-receipt',
      '--receipt-file',
      `Refused: batch receipt must reside strictly inside ${expectedReceiptsDir}`,
    );
  }

  const rawText = readBoundedJsonText(recCheck.canonicalPath, '--receipt-file');
  rejectDuplicateJsonKeys(rawText);
  let rec;
  try {
    rec = JSON.parse(rawText);
  } catch {
    throw new GateRefusalError('invalid-batch-receipt', '--receipt-file', 'batch-receipt.json is not valid JSON');
  }
  if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
    throw new GateRefusalError('invalid-batch-receipt', '--receipt-file', 'batch-receipt.json must be a JSON object');
  }
  const recReason = String(rec.reason || rec.result || '');
  if (rec.exitCode !== 0 || rec.ok !== true || recReason !== 'BATCH_VALID') {
    throw new GateRefusalError(
      'receipt-not-valid',
      '--receipt-file',
      `Refused batch_valid: trusted batch-receipt.json is not BATCH_VALID (exitCode=${rec.exitCode}, ok=${rec.ok}, reason=${recReason || 'unknown'})`,
    );
  }
  // SB-P2-4: Require explicit published===true, inspectOnly!==true, repairRequired!==true, valid validatorVersion, and complete sliceDigests map!
  if (rec.published !== true || rec.inspectOnly === true || rec.repairRequired === true) {
    throw new GateRefusalError(
      'receipt-not-published',
      '--receipt-file',
      `Refused batch_valid: batch-receipt.json must have published===true and inspectOnly!==true (published=${String(rec.published)}, inspectOnly=${String(rec.inspectOnly)})`,
    );
  }
  if (rec.validatorVersion !== undefined && rec.validatorVersion !== 'v1') {
    throw new GateRefusalError(
      'receipt-validator-mismatch',
      '--receipt-file',
      `Unsupported batch-receipt.json validatorVersion: ${String(rec.validatorVersion)}`,
    );
  }
  const recManifestSha = typeof rec.manifestSha256 === 'string' ? rec.manifestSha256.trim().toLowerCase() : '';
  if (recManifestSha !== String(cur.manifest_sha256).trim().toLowerCase()) {
    throw new GateRefusalError(
      'receipt-manifest-mismatch',
      attemptId,
      `batch-receipt.json manifestSha256 "${recManifestSha.slice(0, 12)}" does not match attempt manifest_sha256 "${String(cur.manifest_sha256).slice(0, 12)}"`,
    );
  }
  const recContract = typeof rec.contract === 'string' ? rec.contract.trim().toLowerCase() : '';
  if (recContract !== String(cur.contract || '').trim().toLowerCase()) {
    throw new GateRefusalError(
      'receipt-contract-mismatch',
      attemptId,
      `batch-receipt.json contract "${recContract}" does not match attempt contract "${cur.contract}"`,
    );
  }
  if (rec.attemptId !== undefined && rec.attemptId !== null && String(rec.attemptId) !== attemptId) {
    throw new GateRefusalError(
      'receipt-attempt-mismatch',
      attemptId,
      `batch-receipt.json attemptId "${rec.attemptId}" does not match "${attemptId}"`,
    );
  }
  if (rec.burstId !== undefined && rec.burstId !== null && cur.burst_id && String(rec.burstId) !== cur.burst_id) {
    throw new GateRefusalError(
      'receipt-burst-mismatch',
      attemptId,
      `batch-receipt.json burstId "${rec.burstId}" does not match "${cur.burst_id}"`,
    );
  }
  if (!rec.sliceDigests || typeof rec.sliceDigests !== 'object' || Array.isArray(rec.sliceDigests)) {
    throw new GateRefusalError(
      'receipt-missing-slice-digests',
      '--receipt-file',
      'Refused batch_valid: batch-receipt.json missing required sliceDigests map',
    );
  }

  for (const [expectedOutput, expectedSha] of orderedPairs) {
    const recSliceSha = typeof rec.sliceDigests[expectedOutput] === 'string'
      ? rec.sliceDigests[expectedOutput].trim().toLowerCase()
      : '';
    if (!SHA256_HEX_RE.test(recSliceSha) || recSliceSha !== expectedSha) {
      throw new GateRefusalError(
        'receipt-slice-digest-mismatch',
        expectedOutput,
        `batch-receipt.json digest for "${expectedOutput}" is missing or does not match submitted digest`,
      );
    }
    const verifiedPath = path.join(expectedVerifiedDir, expectedOutput);
    const actualSha = readBoundedVerifiedFileSha256(verifiedPath, expectedVerifiedDir, expectedOutput);
    if (actualSha !== expectedSha) {
      throw new GateRefusalError(
        'verified-copy-digest-mismatch',
        expectedOutput,
        `Verified copy "${expectedOutput}" SHA-256 (${actualSha.slice(0, 12)}) does not match submitted digest (${expectedSha.slice(0, 12)})`,
      );
    }
  }
}

export function recordReceipt({
  controlDir,
  attemptId,
  event,
  rev,
  requestId,
  sha256 = null,
  sliceDigests = null,
  sliceDigestsFile = null,
  receiptFile = null,
  manualReconcile = false,
  actor = null,
  reason = null,
  nowMs = null,
}) {
  const evNorm = String(event || '').toLowerCase();
  if (!VALID_RECEIPT_EVENTS.includes(evNorm)) {
    throw new UsageError(`Invalid --event "${evNorm}". Allowed: ${VALID_RECEIPT_EVENTS.join(', ')}`);
  }
  if (!requestId || !String(requestId).trim()) throw new UsageError('receipt requires --request-id <key>');
  if (sliceDigests !== null && sliceDigests !== undefined && sliceDigestsFile !== null && sliceDigestsFile !== undefined) {
    throw new UsageError('Cannot combine --slice-digests with --slice-digests-file');
  }
  if (manualReconcile && receiptFile !== null && receiptFile !== undefined) {
    throw new UsageError('Cannot combine --manual-reconcile with --receipt-file');
  }
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  loadPolicy(canonicalControl);
  let effectiveSliceDigests = sliceDigests;
  if (sliceDigestsFile !== null && sliceDigestsFile !== undefined) {
    const raw = readBoundedJsonText(String(sliceDigestsFile), '--slice-digests-file');
    rejectDuplicateJsonKeys(raw);
    try {
      effectiveSliceDigests = JSON.parse(raw);
    } catch {
      throw new GateRefusalError('invalid-slice-digests', '--slice-digests-file', 'Invalid JSON in --slice-digests-file');
    }
  }
  const sliceDigestMap = normalizeSliceDigestsInput(effectiveSliceDigests);
  const reqSha = sha256Hex(JSON.stringify({
    attemptId,
    event: evNorm,
    rev: Number(rev),
    sha256,
    sliceDigests: sliceDigestMap ? [...sliceDigestMap.entries()].sort((a, b) => a[0].localeCompare(b[0])) : null,
    receiptFile: receiptFile ? String(receiptFile) : null,
    manualReconcile: Boolean(manualReconcile),
    reason,
  }));

  const db = openQueueDb(canonicalControl);
  try {
    return withImmediateTx(db, () => {
      const effectiveNow = nowMs ?? Date.now();
      const replay = checkIdempotency(db, requestId, 'receipt', reqSha);
      if (replay) return { exitCode: replay.exitCode, payload: { ...replay.payload, replayed: true } };

      const cur = db.prepare('SELECT state, result_state, batch_sha256, rev, manifest_sha256, contract, burst_id FROM attempts WHERE attempt_id = ?').get(attemptId);
      if (!cur) throw new UsageError(`Attempt not found: ${attemptId}`);
      if (Number(cur.rev) !== Number(rev)) {
        throw new GateRefusalError('rev-mismatch', attemptId, `CAS rev mismatch for ${attemptId}: expected ${cur.rev}, got ${rev}`);
      }

      let nextState = cur.state;
      let nextResultState = cur.result_state;
      let nextBatchSha = cur.batch_sha256 || null;
      let exitCode = 0;

      if (evNorm === 'accepted') {
        if (cur.state !== 'SEND_INTENT') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot accept attempt in state ${cur.state}`);
        }
        nextState = 'ACCEPTED';
      } else if (evNorm === 'unknown_delivery') {
        if (cur.state !== 'SEND_INTENT' && cur.state !== 'ACCEPTED') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot mark unknown_delivery from state ${cur.state}`);
        }
        nextState = 'UNKNOWN_DELIVERY';
        exitCode = 5;
      } else if (evNorm === 'slice_ready') {
        if (cur.result_state === 'CONSUMED') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot mark slice_ready after attempt ${attemptId} is already CONSUMED`);
        }
        if (cur.state !== 'ACCEPTED' && cur.state !== 'UNKNOWN_DELIVERY' && cur.state !== 'SEND_INTENT' && cur.state !== 'FINISHED') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot mark slice_ready from state ${cur.state}`);
        }
        if (nextResultState === 'NONE' || nextResultState === 'PARTIAL') nextResultState = 'SLICE_READY';
      } else if (evNorm === 'batch_valid') {
        if (cur.result_state === 'CONSUMED') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot reopen CONSUMED attempt ${attemptId} back to BATCH_VALID`);
        }
        if (cur.state !== 'ACCEPTED' && cur.state !== 'UNKNOWN_DELIVERY' && cur.state !== 'SEND_INTENT' && cur.state !== 'FINISHED') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot mark batch_valid from state ${cur.state}`);
        }
        const sliceRows = db.prepare('SELECT slice_id, expected_output, output_sha256 FROM attempt_slices WHERE attempt_id = ? ORDER BY slice_id ASC').all(attemptId);
        if (sliceRows.length === 0) {
          throw new GateRefusalError('empty-attempt', attemptId, `Attempt ${attemptId} has no slices`);
        }

        if (sliceDigestMap) {
          if (sliceDigestMap.size !== sliceRows.length) {
            throw new GateRefusalError(
              'slice-digest-count-mismatch',
              attemptId,
              `batch_valid sliceDigests count (${sliceDigestMap.size}) must match attempt slice count (${sliceRows.length})`,
            );
          }
          const orderedPairs = [];
          for (const sr of sliceRows) {
            const entry = sliceDigestMap.get(normalizeOutputKey(sr.expected_output));
            if (!entry || entry.output !== sr.expected_output) {
              throw new GateRefusalError('missing-slice-digest', sr.expected_output, `Missing exact slice digest for "${sr.expected_output}"`);
            }
            if (sr.output_sha256 && sr.output_sha256.toLowerCase() !== entry.sha256) {
              throw new GateRefusalError('conflicting-slice-digest', sr.expected_output, `Conflicting output_sha256 for "${sr.expected_output}"`);
            }
            orderedPairs.push([sr.expected_output, entry.sha256]);
          }
          const canonicalEnvelopeSha = sliceRows.length === 1
            ? orderedPairs[0][1]
            : sha256Hex(JSON.stringify(orderedPairs));
          if (sha256) {
            const cleanSha = String(sha256).trim().toLowerCase();
            if (!SHA256_HEX_RE.test(cleanSha)) {
              throw new GateRefusalError('invalid-sha256', attemptId, 'batch_valid --sha256 must be exact 64-hex SHA-256');
            }
            if (cleanSha !== canonicalEnvelopeSha) {
              throw new GateRefusalError('conflicting-batch-receipt', attemptId, 'Supplied batch_valid --sha256 conflicts with canonical per-slice envelope hash');
            }
          }
          if (cur.batch_sha256 && cur.batch_sha256.toLowerCase() !== canonicalEnvelopeSha) {
            throw new GateRefusalError('conflicting-batch-receipt', attemptId, 'Conflicting batch_valid digest against previously recorded receipt');
          }
          if (!manualReconcile) {
            verifyTrustedBatchReceipt({
              canonicalControl,
              attemptId,
              cur,
              orderedPairs,
              receiptFile,
            });
          }
          for (const sr of sliceRows) {
            const entry = sliceDigestMap.get(normalizeOutputKey(sr.expected_output));
            db.prepare('UPDATE attempt_slices SET output_sha256 = ? WHERE attempt_id = ? AND slice_id = ?').run(entry.sha256, attemptId, sr.slice_id);
          }
          nextBatchSha = canonicalEnvelopeSha;
        } else if (sha256) {
          const cleanSha = String(sha256).trim().toLowerCase();
          if (!SHA256_HEX_RE.test(cleanSha)) {
            throw new GateRefusalError('invalid-sha256', attemptId, 'batch_valid --sha256 must be exact 64-hex SHA-256');
          }
          if (sliceRows.length > 1) {
            throw new GateRefusalError(
              'missing-slice-digests',
              attemptId,
              'Multi-slice batch_valid requires per-slice digests (--slice-digests); refusing to copy one hash across distinct slices',
            );
          }
          if (cur.batch_sha256 && cur.batch_sha256.toLowerCase() !== cleanSha) {
            throw new GateRefusalError('conflicting-batch-receipt', attemptId, 'Conflicting batch_valid digest against previously recorded receipt');
          }
          if (sliceRows[0].output_sha256 && sliceRows[0].output_sha256.toLowerCase() !== cleanSha) {
            throw new GateRefusalError('conflicting-slice-digest', sliceRows[0].expected_output, 'Conflicting output_sha256 for slice');
          }
          if (!manualReconcile) {
            verifyTrustedBatchReceipt({
              canonicalControl,
              attemptId,
              cur,
              orderedPairs: [[sliceRows[0].expected_output, cleanSha]],
              receiptFile,
            });
          }
          nextBatchSha = cleanSha;
          db.prepare('UPDATE attempt_slices SET output_sha256 = ? WHERE attempt_id = ? AND slice_id = ?').run(cleanSha, attemptId, sliceRows[0].slice_id);
        } else {
          throw new GateRefusalError(
            'missing-batch-sha256',
            attemptId,
            'batch_valid requires --sha256 (single-slice) or --slice-digests (multi-slice) digest evidence',
          );
        }
        nextResultState = 'BATCH_VALID';
      } else if (evNorm === 'finished') {
        if (cur.state !== 'ACCEPTED' && cur.state !== 'UNKNOWN_DELIVERY') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot finish attempt from state ${cur.state}`);
        }
        if (cur.result_state !== 'BATCH_VALID' && cur.result_state !== 'CONSUMED') {
          throw new GateRefusalError(
            'invalid-transition',
            attemptId,
            'Cannot mark attempt FINISHED without BATCH_VALID/CONSUMED result; use --event blocked for failed attempts',
          );
        }
        nextState = 'FINISHED';
      } else if (evNorm === 'blocked') {
        if (cur.result_state === 'BATCH_VALID' || cur.result_state === 'CONSUMED') {
          throw new GateRefusalError(
            'invalid-transition',
            attemptId,
            'Refused blocked after BATCH_VALID/CONSUMED; ack/consume the validated batch instead',
          );
        }
        if (cur.state === 'FINISHED' || cur.state === 'CANCELLED') {
          throw new GateRefusalError('invalid-transition', attemptId, `Cannot block terminal attempt in state ${cur.state}`);
        }
        nextState = 'BLOCKED';
      }

      const nextRev = Number(rev) + 1;
      const attUpd = db.prepare('UPDATE attempts SET state = ?, result_state = ?, batch_sha256 = ?, rev = ?, updated_at = ? WHERE attempt_id = ? AND rev = ?')
        .run(nextState, nextResultState, nextBatchSha, nextRev, effectiveNow, attemptId, Number(rev));
      if (attUpd.changes !== 1) {
        throw new GateRefusalError('rev-mismatch', attemptId, `Attempt ${attemptId} changed concurrently during receipt`);
      }

      const failedJobs = [];
      if (evNorm === 'blocked') {
        const attachedJobs = db.prepare(`
          SELECT DISTINCT s.job_id, j.rev
          FROM attempt_slices s
          JOIN jobs j ON j.job_id = s.job_id
          WHERE s.attempt_id = ? AND j.state = 'RESERVED'
          ORDER BY s.slice_id ASC
        `).all(attemptId);
        for (const aj of attachedJobs) {
          const jUpd = db.prepare(
            "UPDATE jobs SET state = 'FAILED', rev = rev + 1 WHERE job_id = ? AND state = 'RESERVED' AND rev = ?",
          ).run(aj.job_id, aj.rev);
          if (jUpd.changes === 1) {
            failedJobs.push(aj.job_id);
            appendEvent(db, { jobId: aj.job_id, attemptId, kind: 'JOB_FAILED', reason: reason || 'attempt-blocked', at: effectiveNow });
          }
        }
      }

      const eventReason = manualReconcile
        ? `manual_reconcile${actor ? `:actor=${String(actor).trim()}` : ''}${reason ? `:reason=${String(reason).trim()}` : ''}`
        : reason;
      const seq = appendEvent(db, { attemptId, kind: evNorm.toUpperCase(), reason: eventReason, sha256: nextBatchSha || sha256, at: effectiveNow });
      const payload = {
        ok: exitCode === 0,
        op: 'receipt',
        attemptId,
        event: evNorm,
        state: nextState,
        resultState: nextResultState,
        ...(nextBatchSha ? { batchSha256: nextBatchSha } : {}),
        ...(manualReconcile ? { manualReconcile: true, ...(actor ? { actor: String(actor).trim() } : {}) } : {}),
        ...(evNorm === 'blocked' ? { failedJobs } : {}),
        rev: nextRev,
        seq,
        ...(exitCode === 5 ? { reason: 'UNKNOWN_DELIVERY' } : {}),
      };
      saveIdempotency(db, requestId, 'receipt', reqSha, payload, exitCode);
      return { exitCode, payload };
    });
  } finally {
    db.close();
  }
}

export function ackAttempt({ controlDir, attemptId, sha256, consumer, rev, nowMs = null }) {
  const consumerClean = typeof consumer === 'string' ? consumer.trim() : '';
  if (!consumerClean) throw new UsageError('ack requires non-empty --consumer <name>');
  const shaClean = typeof sha256 === 'string' ? sha256.trim().toLowerCase() : '';
  if (!shaClean || !SHA256_HEX_RE.test(shaClean)) throw new UsageError('ack requires valid 64-hex --sha256 <hex>');
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  loadPolicy(canonicalControl);

  const db = openQueueDb(canonicalControl);
  try {
    return withImmediateTx(db, () => {
      const effectiveNow = nowMs ?? Date.now();
      const cur = db.prepare('SELECT state, result_state, batch_sha256, rev FROM attempts WHERE attempt_id = ?').get(attemptId);
      if (!cur) throw new UsageError(`Attempt not found: ${attemptId}`);
      if (Number(cur.rev) !== Number(rev)) {
        throw new GateRefusalError('rev-mismatch', attemptId, `CAS rev mismatch for ${attemptId}: expected ${cur.rev}, got ${rev}`);
      }
      if (cur.result_state !== 'BATCH_VALID') {
        throw new GateRefusalError('not-batch-valid', attemptId, `Cannot ack attempt ${attemptId} in result_state=${cur.result_state} (must be BATCH_VALID)`);
      }
      // Require prior verified batch digest (zero COALESCE fabrication!).
      if (!cur.batch_sha256 || !SHA256_HEX_RE.test(cur.batch_sha256)) {
        throw new GateRefusalError('missing-recorded-digest', attemptId, `Cannot ack attempt ${attemptId} without prior verified batch_valid digest`);
      }
      if (cur.batch_sha256.toLowerCase() !== shaClean) {
        throw new GateRefusalError('sha256-mismatch', attemptId, `ack --sha256 does not match batch_valid digest for ${attemptId}`);
      }

      const sliceJobs = db.prepare(`
        SELECT s.slice_id, s.job_id, s.output_sha256, j.consumer, j.state, j.rev
        FROM attempt_slices s JOIN jobs j ON j.job_id = s.job_id
        WHERE s.attempt_id = ? ORDER BY s.slice_id ASC
      `).all(attemptId);
      if (sliceJobs.length === 0) {
        throw new GateRefusalError('empty-attempt', attemptId, `Attempt ${attemptId} has no slices`);
      }

      for (const sj of sliceJobs) {
        if (!sj.output_sha256 || !SHA256_HEX_RE.test(sj.output_sha256)) {
          throw new GateRefusalError('missing-recorded-digest', sj.job_id, `Slice ${sj.slice_id} lacks a prior verified output_sha256 digest`);
        }
        if (sj.consumer !== consumerClean) {
          throw new GateRefusalError(
            'consumer-mismatch',
            sj.job_id,
            `Consumer "${consumerClean}" is not authorized to ack job ${sj.job_id} owned by "${sj.consumer}"`,
          );
        }
        if (sj.state !== 'RESERVED') {
          throw new GateRefusalError('invalid-job-state', sj.job_id, `Cannot ack job ${sj.job_id} in state ${sj.state} (expected RESERVED)`);
        }
      }

      const nextRev = Number(rev) + 1;
      const nextState = (cur.state === 'SEND_INTENT' || cur.state === 'ACCEPTED' || cur.state === 'UNKNOWN_DELIVERY') ? 'FINISHED' : cur.state;
      const attUpd = db.prepare("UPDATE attempts SET state = ?, result_state = 'CONSUMED', rev = ?, updated_at = ? WHERE attempt_id = ? AND result_state = 'BATCH_VALID' AND rev = ?")
        .run(nextState, nextRev, effectiveNow, attemptId, Number(rev));
      if (attUpd.changes !== 1) {
        throw new GateRefusalError('rev-mismatch', attemptId, `Attempt ${attemptId} changed concurrently during ack`);
      }
      db.prepare('UPDATE attempt_slices SET consumed_by = ?, consumed_at = ? WHERE attempt_id = ?')
        .run(consumerClean, effectiveNow, attemptId);

      for (const sj of sliceJobs) {
        const jobUpd = db.prepare("UPDATE jobs SET state = 'CONSUMED', rev = rev + 1 WHERE job_id = ? AND state = 'RESERVED' AND rev = ?")
          .run(sj.job_id, sj.rev);
        if (jobUpd.changes !== 1) {
          throw new GateRefusalError('invalid-job-state', sj.job_id, `Job ${sj.job_id} changed state concurrently during ack`);
        }
      }

      const seq = appendEvent(db, { attemptId, kind: 'CONSUMED', reason: `consumer=${consumerClean}`, sha256: shaClean, at: effectiveNow });
      return {
        exitCode: 0,
        payload: { ok: true, op: 'ack', attemptId, state: nextState, resultState: 'CONSUMED', consumer: consumerClean, sha256: shaClean, rev: nextRev, seq },
      };
    });
  } finally {
    db.close();
  }
}

export function getStatus({ controlDir, since = 0, limit = 500 }) {
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  const policy = loadPolicy(canonicalControl);
  const db = openQueueDb(canonicalControl, { readonly: true });
  try {
    return withDeferredReadTx(db, () => {
      const meta = db.prepare('SELECT paused, pause_reason, rev, consecutive_stalls FROM meta WHERE id = 1').get();
      const jobCounts = {};
      for (const r of db.prepare('SELECT state, COUNT(*) AS cnt FROM jobs GROUP BY state').all()) {
        jobCounts[r.state] = Number(r.cnt);
      }
      const attemptCounts = {};
      for (const r of db.prepare('SELECT state, COUNT(*) AS cnt FROM attempts GROUP BY state').all()) {
        attemptCounts[r.state] = Number(r.cnt);
      }
      const unconsumedBatches = Number(db.prepare("SELECT COUNT(*) AS cnt FROM attempts WHERE result_state = 'BATCH_VALID'").get()?.cnt || 0);
      const unknownDeliveryAttempts = db.prepare("SELECT attempt_id, burst_id, executor, rev, sink_dir FROM attempts WHERE state = 'UNKNOWN_DELIVERY'").all();
      const pageCap = Math.min(2000, Math.max(1, Number.isInteger(limit) ? limit : 500));
      const events = db.prepare('SELECT seq, at, job_id, attempt_id, kind, reason, sha256 FROM events WHERE seq > ? ORDER BY seq ASC LIMIT ?').all(Number(since) || 0, pageCap);
      const latestSeq = Number(db.prepare('SELECT COALESCE(MAX(seq), 0) AS m FROM events').get()?.m || 0);
      return {
        exitCode: 0,
        payload: {
          ok: true,
          op: 'status',
          controlDir: canonicalControl,
          policySha256: policy.policySha256,
          paused: Boolean(meta.paused),
          pauseReason: meta.pause_reason,
          rev: Number(meta.rev),
          unconsumedBatches,
          jobCounts,
          attemptCounts,
          unknownDeliveryAttempts,
          latestSeq,
          events,
        },
      };
    });
  } finally {
    db.close();
  }
}

export function setPaused({ controlDir, paused, reason = '', rev, nowMs = null }) {
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  loadPolicy(canonicalControl);
  const db = openQueueDb(canonicalControl);
  try {
    return withImmediateTx(db, () => {
      const effectiveNow = nowMs ?? Date.now();
      const meta = db.prepare('SELECT rev FROM meta WHERE id = 1').get();
      if (Number(meta.rev) !== Number(rev)) {
        throw new GateRefusalError('rev-mismatch', 'meta', `CAS rev mismatch for queue meta: expected ${meta.rev}, got ${rev}`);
      }
      const nextRev = Number(rev) + 1;
      db.prepare('UPDATE meta SET paused = ?, pause_reason = ?, rev = ? WHERE id = 1 AND rev = ?').run(paused ? 1 : 0, reason || null, nextRev, Number(rev));
      const seq = appendEvent(db, { kind: paused ? 'PAUSED' : 'RESUMED', reason: reason || null, at: effectiveNow });
      return { exitCode: 0, payload: { ok: true, op: paused ? 'pause' : 'resume', paused: Boolean(paused), reason: reason || null, rev: nextRev, seq } };
    });
  } finally {
    db.close();
  }
}

export function cancelJob({ controlDir, jobId, rev, nowMs = null }) {
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  loadPolicy(canonicalControl);
  const db = openQueueDb(canonicalControl);
  try {
    return withImmediateTx(db, () => {
      const effectiveNow = nowMs ?? Date.now();
      const job = db.prepare('SELECT state, rev FROM jobs WHERE job_id = ?').get(jobId);
      if (!job) throw new UsageError(`Job not found: ${jobId}`);
      if (Number(job.rev) !== Number(rev)) {
        throw new GateRefusalError('rev-mismatch', jobId, `CAS rev mismatch for ${jobId}: expected ${job.rev}, got ${rev}`);
      }
      if (job.state !== 'QUEUED' && job.state !== 'RESERVED') {
        throw new GateRefusalError('cannot-cancel', jobId, `Cannot cancel job ${jobId} in state ${job.state}`);
      }
      // Never cancel a job belonging to a submitted, in-flight, or finished attempt (requires explicit reconcile/ack)!
      const liveAttempt = db.prepare(`
        SELECT a.attempt_id, a.state, a.result_state FROM attempts a
        JOIN attempt_slices s ON s.attempt_id = a.attempt_id
        WHERE s.job_id = ?
          AND (a.state IN ('SEND_INTENT','ACCEPTED','UNKNOWN_DELIVERY','FINISHED')
            OR a.result_state IN ('SLICE_READY','BATCH_VALID','CONSUMED'))
      `).get(jobId);
      if (liveAttempt) {
        throw new GateRefusalError(
          'attempt-in-flight',
          jobId,
          `Refused cancel: job ${jobId} is attached to submitted/finished attempt ${liveAttempt.attempt_id} (${liveAttempt.state}/${liveAttempt.result_state})`,
        );
      }
      const nextRev = Number(rev) + 1;
      const upd = db.prepare("UPDATE jobs SET state = 'CANCELLED', rev = ? WHERE job_id = ? AND state = ? AND rev = ?")
        .run(nextRev, jobId, job.state, Number(rev));
      if (upd.changes !== 1) {
        throw new GateRefusalError('rev-mismatch', jobId, `Job ${jobId} changed state concurrently during cancel`);
      }
      // Partial cancel of a pre-send RESERVED/SEALED attempt invalidates the attempt and requeues surviving sibling jobs.
      const preAttempts = db.prepare(`
        SELECT DISTINCT a.attempt_id, a.rev FROM attempts a
        JOIN attempt_slices s ON s.attempt_id = a.attempt_id
        WHERE s.job_id = ? AND a.state IN ('RESERVED','SEALED')
      `).all(jobId);
      const requeuedJobs = [];
      for (const pa of preAttempts) {
        db.prepare("UPDATE attempts SET state = 'CANCELLED', rev = rev + 1, updated_at = ? WHERE attempt_id = ? AND rev = ?").run(effectiveNow, pa.attempt_id, pa.rev);
        const survivors = db.prepare(`
          SELECT s.job_id, j.rev FROM attempt_slices s
          JOIN jobs j ON j.job_id = s.job_id
          WHERE s.attempt_id = ? AND s.job_id != ? AND j.state = 'RESERVED'
        `).all(pa.attempt_id, jobId);
        for (const sv of survivors) {
          const rUpd = db.prepare("UPDATE jobs SET state = 'QUEUED', rev = rev + 1 WHERE job_id = ? AND state = 'RESERVED' AND rev = ?").run(sv.job_id, sv.rev);
          if (rUpd.changes === 1) requeuedJobs.push(sv.job_id);
        }
        appendEvent(db, { attemptId: pa.attempt_id, jobId, kind: 'ATTEMPT_CANCELLED_REQUEUED', reason: `requeued=${requeuedJobs.length}`, at: effectiveNow });
      }
      const seq = appendEvent(db, { jobId, kind: 'CANCELLED', at: effectiveNow });
      return { exitCode: 0, payload: { ok: true, op: 'cancel', jobId, state: 'CANCELLED', rev: nextRev, requeuedJobs, seq } };
    });
  } finally {
    db.close();
  }
}

export function planGc({ controlDir, dryRun = false }) {
  if (!dryRun) {
    throw new GateRefusalError('gc-dry-run-only', 'gc', 'gc is a read-only retention preview; pass --dry-run (never auto-deletes)');
  }
  const canonicalControl = canonicalizeNoReparseAncestors(controlDir, '--queue');
  loadPolicy(canonicalControl);
  const db = openQueueDb(canonicalControl, { readonly: true });
  try {
    return withDeferredReadTx(db, () => {
      const expiredJobs = db.prepare("SELECT job_id FROM jobs WHERE state IN ('CONSUMED','CANCELLED','EXPIRED','FAILED')").all().map((r) => r.job_id);
      const completedAttempts = db.prepare("SELECT attempt_id, sink_dir FROM attempts WHERE result_state = 'CONSUMED' OR state = 'CANCELLED'").all();
      return {
        exitCode: 0,
        payload: { ok: true, op: 'gc', dryRun: true, planOnly: true, reclaimableJobs: expiredJobs, reclaimableAttempts: completedAttempts },
      };
    });
  } finally {
    db.close();
  }
}
// END_BLOCK_QUEUE_OPERATIONS

// START_BLOCK_CLI
const ALLOWED_FLAGS_BY_CMD = Object.freeze({
  init: new Set(['--repo', '--local-out', '--control-dir', '--deny-glob', '--needle-file', '--json']),
  enqueue: new Set(['--queue', '--control-dir', '--job', '--request-id', '--allow-heavy', '--now-ms', '--json']),
  'pop-burst': new Set(['--queue', '--control-dir', '--max-slots', '--executor', '--dry-run', '--now-ms', '--json']),
  stage: new Set(['--queue', '--control-dir', '--attempt', '--rev', '--stage-dir', '--now-ms', '--json']),
  permit: new Set(['--queue', '--control-dir', '--attempt', '--rev', '--request-id', '--now-ms', '--json']),
  receipt: new Set(['--queue', '--control-dir', '--attempt', '--event', '--rev', '--request-id', '--sha256', '--slice-digests', '--slice-digests-file', '--receipt-file', '--manual-reconcile', '--actor', '--reason', '--now-ms', '--json']),
  ack: new Set(['--queue', '--control-dir', '--attempt', '--sha256', '--consumer', '--rev', '--now-ms', '--json']),
  status: new Set(['--queue', '--control-dir', '--since', '--json']),
  pause: new Set(['--queue', '--control-dir', '--reason', '--rev', '--now-ms', '--json']),
  resume: new Set(['--queue', '--control-dir', '--reason', '--rev', '--now-ms', '--json']),
  cancel: new Set(['--queue', '--control-dir', '--job', '--rev', '--now-ms', '--json']),
  gc: new Set(['--queue', '--control-dir', '--dry-run', '--json']),
});

export function parseArgs(argv) {
  const cmd = argv[0] && !argv[0].startsWith('-') ? argv[0] : null;
  const opts = {
    cmd,
    controlDir: null,
    queue: null,
    repo: null,
    localOut: null,
    denyGlobs: [],
    needleFiles: [],
    job: null,
    requestId: null,
    allowHeavy: false,
    maxSlots: 3,
    executor: 'dot',
    dryRun: false,
    attempt: null,
    rev: null,
    stageDir: null,
    event: null,
    sha256: null,
    sliceDigests: null,
    sliceDigestsFile: null,
    receiptFile: null,
    manualReconcile: false,
    actor: null,
    reason: '',
    consumer: null,
    since: 0,
    nowMs: null,
    json: false,
    help: false,
  };

  if (cmd && !ALLOWED_FLAGS_BY_CMD[cmd]) {
    if (argv.includes('-h') || argv.includes('--help')) {
      opts.help = true;
      return opts;
    }
    throw new UsageError(`Unknown command: ${cmd}`);
  }

  const allowed = cmd ? ALLOWED_FLAGS_BY_CMD[cmd] : null;
  let i = cmd ? 1 : 0;
  const needVal = (flag) => {
    if (i + 1 >= argv.length) throw new UsageError(`${flag} requires a value`);
    const v = argv[++i];
    if (typeof v !== 'string' || !v.trim() || v.startsWith('--')) {
      throw new UsageError(`${flag} requires a non-flag value (got "${String(v)}")`);
    }
    return v;
  };

  for (; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') { opts.help = true; continue; }
    if (allowed && !allowed.has(arg)) {
      throw new UsageError(`Option "${arg}" is not supported by command "${cmd}"`);
    }
    if (arg === '--json') { opts.json = true; continue; }
    if (arg === '--dry-run') { opts.dryRun = true; continue; }
    if (arg === '--allow-heavy') { opts.allowHeavy = true; continue; }
    if (arg === '--manual-reconcile') { opts.manualReconcile = true; continue; }
    if (arg === '--control-dir') { opts.controlDir = needVal('--control-dir'); continue; }
    if (arg === '--queue') { opts.queue = needVal('--queue'); continue; }
    if (arg === '--repo') { opts.repo = needVal('--repo'); continue; }
    if (arg === '--local-out') { opts.localOut = needVal('--local-out'); continue; }
    if (arg === '--deny-glob') {
      const rawGlob = needVal('--deny-glob');
      let added = 0;
      for (const p of rawGlob.split(',')) {
        if (p.trim()) { opts.denyGlobs.push(p.trim()); added += 1; }
      }
      if (added === 0) throw new UsageError('--deny-glob requires at least one non-empty glob');
      continue;
    }
    if (arg === '--needle-file') { opts.needleFiles.push(needVal('--needle-file')); continue; }
    if (arg === '--job') { opts.job = needVal('--job'); continue; }
    if (arg === '--request-id') { opts.requestId = needVal('--request-id'); continue; }
    if (arg === '--max-slots') { opts.maxSlots = Number(needVal('--max-slots')); continue; }
    if (arg === '--executor') { opts.executor = needVal('--executor'); continue; }
    if (arg === '--attempt') { opts.attempt = needVal('--attempt'); continue; }
    if (arg === '--rev') { opts.rev = Number(needVal('--rev')); continue; }
    if (arg === '--stage-dir') { opts.stageDir = needVal('--stage-dir'); continue; }
    if (arg === '--event') { opts.event = needVal('--event'); continue; }
    if (arg === '--sha256') { opts.sha256 = needVal('--sha256'); continue; }
    if (arg === '--slice-digests') { opts.sliceDigests = needVal('--slice-digests'); continue; }
    if (arg === '--slice-digests-file') { opts.sliceDigestsFile = needVal('--slice-digests-file'); continue; }
    if (arg === '--receipt-file') { opts.receiptFile = needVal('--receipt-file'); continue; }
    if (arg === '--reason') { opts.reason = needVal('--reason'); continue; }
    if (arg === '--actor') { opts.actor = needVal('--actor'); continue; }
    if (arg === '--consumer') { opts.consumer = needVal('--consumer'); continue; }
    if (arg === '--since') {
      const s = Number(needVal('--since'));
      if (!Number.isInteger(s) || s < 0) throw new UsageError('--since must be a non-negative integer');
      opts.since = s;
      continue;
    }
    if (arg === '--now-ms') {
      const nm = Number(needVal('--now-ms'));
      if (!Number.isSafeInteger(nm) || nm < 0) throw new UsageError('--now-ms must be a non-negative safe integer');
      opts.nowMs = nm;
      continue;
    }
    throw new UsageError(`Unknown argument: ${arg}`);
  }
  return opts;
}

function usageText() {
  return [
    'Usage: dot-queue <command> [options]  (or: dot-harness queue <command> [options])',
    '',
    'Workflow: init -> enqueue -> pop-burst -> stage -> permit -> [external handoff] -> receipt -> ack',
    'Exit 5 (UNKNOWN_DELIVERY): do NOT auto-resend; reconcile the current attempt first.',
    '',
    'Commands:',
    '  init       --repo <dir> --local-out <dir> [--control-dir <dir>] [--deny-glob <csv>] [--needle-file <path>] [--json]',
    '  enqueue    --queue <dir> --job <file.json> --request-id <key> [--allow-heavy] [--json]',
    '  pop-burst  --queue <dir> [--max-slots 3] [--dry-run] [--json]',
    '  stage      --queue <dir> --attempt <id> --rev <n> [--stage-dir <disjoint-empty-dir>] [--json]',
    '  permit     --queue <dir> --attempt <id> --rev <n> --request-id <key> [--json]',
    '  receipt    --queue <dir> --attempt <id> --event <ev> --rev <n> --request-id <key> [--sha256 H] [--slice-digests JSON|file | --slice-digests-file <file.json>] [--receipt-file <batch-receipt.json> | --manual-reconcile] [--reason R] [--json]',
    '  ack        --queue <dir> --attempt <id> --sha256 <hex> --consumer <name> --rev <n> [--json]',
    '  status     --queue <dir> [--since <seq>] [--json]',
    '  pause      --queue <dir> [--reason <text>] --rev <n> [--json]',
    '  resume     --queue <dir> [--reason <text>] --rev <n> [--json]',
    '  cancel     --queue <dir> --job <id> --rev <n> [--json]',
    '  gc         --queue <dir> --dry-run [--json]   (read-only retention preview; never deletes)',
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

export function runCli(argv = process.argv.slice(2)) {
  try {
    const opts = parseArgs(argv);
    if (opts.help || !opts.cmd) {
      process.stdout.write(`${usageText()}\n`);
      return opts.help ? 0 : 1;
    }
    checkNodeVersion();
    const qDir = opts.queue || opts.controlDir;
    const nowMs = Number.isFinite(opts.nowMs) && opts.nowMs !== null ? opts.nowMs : null;
    let res;
    switch (opts.cmd) {
      case 'init':
        res = initQueue({ controlDir: opts.controlDir, repoDir: opts.repo, localOutDir: opts.localOut, denyGlobs: opts.denyGlobs, needleFiles: opts.needleFiles });
        break;
      case 'enqueue': {
        if (!qDir || !opts.job) throw new UsageError('enqueue requires --queue <dir> and --job <file.json>');
        const jobRawText = readBoundedJsonText(opts.job, '--job');
        res = enqueueJob({ controlDir: qDir, jobRawText, requestId: opts.requestId, allowHeavy: opts.allowHeavy, nowMs });
        break;
      }
      case 'pop-burst':
        if (!qDir) throw new UsageError('pop-burst requires --queue <dir>');
        res = popBurst({ controlDir: qDir, maxSlots: opts.maxSlots, executor: opts.executor, dryRun: opts.dryRun, nowMs });
        break;
      case 'stage':
        if (!qDir || !opts.attempt || !Number.isInteger(opts.rev)) throw new UsageError('stage requires --queue, --attempt, --rev');
        res = stageAttempt({ controlDir: qDir, attemptId: opts.attempt, rev: opts.rev, stageDir: opts.stageDir, nowMs });
        break;
      case 'permit':
        if (!qDir || !opts.attempt || !Number.isInteger(opts.rev)) throw new UsageError('permit requires --queue, --attempt, --rev, --request-id');
        res = permitAttempt({ controlDir: qDir, attemptId: opts.attempt, rev: opts.rev, requestId: opts.requestId, nowMs });
        break;
      case 'receipt':
        if (!qDir || !opts.attempt || !opts.event || !Number.isInteger(opts.rev)) throw new UsageError('receipt requires --queue, --attempt, --event, --rev, --request-id');
        res = recordReceipt({
          controlDir: qDir,
          attemptId: opts.attempt,
          event: opts.event,
          rev: opts.rev,
          requestId: opts.requestId,
          sha256: opts.sha256,
          sliceDigests: opts.sliceDigests,
          sliceDigestsFile: opts.sliceDigestsFile,
          receiptFile: opts.receiptFile,
          manualReconcile: opts.manualReconcile,
          actor: opts.actor || null,
          reason: opts.reason || null,
          nowMs,
        });
        break;
      case 'ack':
        if (!qDir || !opts.attempt || !Number.isInteger(opts.rev)) throw new UsageError('ack requires --queue, --attempt, --sha256, --consumer, --rev');
        res = ackAttempt({ controlDir: qDir, attemptId: opts.attempt, sha256: opts.sha256, consumer: opts.consumer, rev: opts.rev, nowMs });
        break;
      case 'status':
        if (!qDir) throw new UsageError('status requires --queue <dir>');
        res = getStatus({ controlDir: qDir, since: opts.since });
        break;
      case 'pause':
        if (!qDir || !Number.isInteger(opts.rev)) throw new UsageError('pause requires --queue and --rev');
        res = setPaused({ controlDir: qDir, paused: true, reason: opts.reason, rev: opts.rev, nowMs });
        break;
      case 'resume':
        if (!qDir || !Number.isInteger(opts.rev)) throw new UsageError('resume requires --queue and --rev');
        res = setPaused({ controlDir: qDir, paused: false, reason: opts.reason, rev: opts.rev, nowMs });
        break;
      case 'cancel':
        if (!qDir || !opts.job || !Number.isInteger(opts.rev)) throw new UsageError('cancel requires --queue, --job <id>, --rev');
        res = cancelJob({ controlDir: qDir, jobId: opts.job, rev: opts.rev, nowMs });
        break;
      case 'gc':
        if (!qDir) throw new UsageError('gc requires --queue <dir> --dry-run');
        res = planGc({ controlDir: qDir, dryRun: opts.dryRun });
        break;
      default:
        throw new UsageError(`Unknown command: ${opts.cmd}`);
    }
    process.stdout.write(`${JSON.stringify(res.payload, null, 2)}\n`);
    return res.exitCode;
  } catch (err) {
    if (err instanceof GateRefusalError) {
      process.stderr.write(`${JSON.stringify({ ok: false, error: err.message, reason: err.reason, target: err.target })}\n`);
      return 2;
    }
    if (err instanceof UsageError) {
      process.stderr.write(`Error: ${err.message}\n`);
      return 1;
    }
    process.stderr.write(`Unexpected error: ${err?.message || String(err)}\n`);
    return 1;
  }
}

if (isMainModule()) {
  process.exitCode = runCli(process.argv.slice(2));
}
// END_BLOCK_CLI
