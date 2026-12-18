// START_MODULE_CONTRACT
// PURPOSE: Automated unit, concurrency, and adversarial tests for scripts/dot-queue.mjs (SQLite WAL queue & decision store).
// SCOPE: Control-plane OS defaults (XDG/macOS/Windows) & legacy migration guard, read-only DB opener (never auto-creates), policySha256 tamper rejection, strict enqueue schema/projection/full-payload secret screening, manifest-bound Witness Firewall Layer 3 receipts, requiredWidth enforcement, per-job multi-slice file isolation, concurrent 2-process pop-burst race, UNKNOWN_DELIVERY replay refusal (sendAllowed=false, exit 5), per-slice batch_valid digests, consumer-owned ack without COALESCE fabrication, cancel refusal on FINISHED attempts, and per-command CLI flag validation.
// DEPENDS: node:test, node:assert/strict, node:child_process, node:fs, node:os, node:path, ../scripts/dot-queue.mjs, ../scripts/stage-dot-pack.mjs.
// LINKS: ../scripts/dot-queue.mjs; ../scripts/stage-dot-pack.mjs.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { after } from 'node:test';
import { fileURLToPath } from 'node:url';

import { cleanupOwnedStageArtifacts, computeDedupKey, defaultControlDirForRepo, loadPolicy, openQueueDb, permitAttempt, withImmediateTx } from '../scripts/dot-queue.mjs';
import { stageDotPack } from '../scripts/stage-dot-pack.mjs';
import { watchDotBurst } from '../scripts/dot-watch.mjs';
import { END_OF_REPORT_MARKER } from '../scripts/triage-dot-output.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const QUEUE_CLI = path.join(REPO_ROOT, 'scripts', 'dot-queue.mjs');

const scratchRoot = mkdtempSync(path.join(os.tmpdir(), 'dot-harness-queue-test-'));
after(() => rmSync(scratchRoot, { recursive: true, force: true }));

function runQueue(args, { env = process.env, timeout = 20_000 } = {}) {
  return spawnSync(process.execPath, [QUEUE_CLI, ...args], {
    encoding: 'utf8',
    windowsHide: true,
    timeout,
    env,
  });
}

function runQueueAsync(args, { timeoutMs = 20_000 } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [QUEUE_CLI, ...args], { windowsHide: true });
    const outChunks = [];
    const errChunks = [];
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        ...res,
        stdout: Buffer.concat(outChunks).toString('utf8'),
        stderr: Buffer.concat(errChunks).toString('utf8'),
      });
    };
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      finish({ status: null, signal: 'SIGKILL', error: new Error(`runQueueAsync timed out after ${timeoutMs}ms`) });
    }, timeoutMs);
    child.stdout.on('data', (d) => outChunks.push(d));
    child.stderr.on('data', (d) => errChunks.push(d));
    child.on('error', (error) => finish({ status: null, signal: null, error }));
    child.on('close', (status, signal) => finish({ status, signal, error: null }));
  });
}

function makeEnv(name) {
  const base = path.join(scratchRoot, name);
  const repo = path.join(base, 'repo');
  const localOut = path.join(base, 'repo-dot-out');
  const controlDir = path.join(base, 'control');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 1;\n', 'utf8');
  writeFileSync(path.join(repo, 'src', 'b.mjs'), 'export const b = 2;\n', 'utf8');
  writeFileSync(path.join(repo, 'src', 'c.mjs'), 'export const c = 3;\n', 'utf8');
  return { base, repo, localOut, controlDir };
}

function writeJob(dir, name, obj) {
  const p = path.join(dir, name);
  writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2), 'utf8');
  return p;
}

test('defaultControlDirForRepo honors XDG_STATE_HOME, macOS Application Support, and Windows LOCALAPPDATA; init refuses overlaps, symlinks, OneDrive, and tampered policy', () => {
  // 3-OS default control-plane directory tests
  const linXdg = defaultControlDirForRepo('/work/my-repo', { platform: 'linux', env: { XDG_STATE_HOME: '/srv/state' }, homedir: '/home/u' });
  assert.ok(linXdg.startsWith('/srv/state/dot-harness/my-repo-'), linXdg);
  const linDef = defaultControlDirForRepo('/work/my-repo', { platform: 'linux', env: {}, homedir: '/home/u' });
  assert.ok(linDef.startsWith('/home/u/.local/state/dot-harness/my-repo-'), linDef);
  const macDef = defaultControlDirForRepo('/work/my-repo', { platform: 'darwin', env: {}, homedir: '/Users/u' });
  assert.ok(macDef.startsWith('/Users/u/Library/Application Support/dot-harness/my-repo-'), macDef);
  const winDef = defaultControlDirForRepo('C:\\dev\\my-repo', { platform: 'win32', env: { LOCALAPPDATA: 'C:\\LocalApp' }, homedir: 'C:\\Users\\u' });
  assert.ok(winDef.startsWith('C:\\LocalApp\\dot-harness\\my-repo-'), winDef);

  const fx = makeEnv('init-gates');
  // Overlap checks
  assert.equal(runQueue(['init', '--control-dir', path.join(fx.localOut, 'ctrl'), '--repo', fx.repo, '--local-out', fx.localOut, '--json']).status, 2);
  assert.equal(runQueue(['init', '--control-dir', path.join(fx.repo, 'ctrl'), '--repo', fx.repo, '--local-out', fx.localOut, '--json']).status, 2);
  assert.equal(runQueue(['init', '--control-dir', fx.controlDir, '--repo', fx.repo, '--local-out', path.join(fx.repo, 'out'), '--json']).status, 2);

  // Symlink/junction control dir refused
  const realTarget = path.join(fx.base, 'real-target');
  const linkCtrl = path.join(fx.base, 'link-ctrl');
  mkdirSync(realTarget, { recursive: true });
  symlinkSync(realTarget, linkCtrl, process.platform === 'win32' ? 'junction' : 'dir');
  assert.equal(runQueue(['init', '--control-dir', linkCtrl, '--repo', fx.repo, '--local-out', fx.localOut, '--json']).status, 2);

  // OneDrive cloud-synced directory refused with actionable hint
  const fakeOneDrive = path.join(fx.base, 'FakeOneDrive');
  mkdirSync(fakeOneDrive, { recursive: true });
  const odRes = runQueue(
    ['init', '--control-dir', path.join(fakeOneDrive, 'state'), '--repo', fx.repo, '--local-out', fx.localOut, '--json'],
    { env: { ...process.env, OneDrive: fakeOneDrive } },
  );
  assert.equal(odRes.status, 2);
  assert.match(odRes.stderr, /cloud-synced/i);
  if (process.platform === 'win32') {
    assert.match(odRes.stderr, /LOCALAPPDATA|C:\\\\dev/i);
  }

  // Read-only commands MUST fail cleanly on uninitialized dir and NEVER auto-create queue.sqlite!
  const missingDir = path.join(fx.base, 'missing-queue');
  mkdirSync(missingDir, { recursive: true });
  assert.equal(runQueue(['status', '--queue', missingDir, '--json']).status, 2);
  assert.equal(runQueue(['pop-burst', '--queue', missingDir, '--dry-run', '--json']).status, 2);
  assert.equal(runQueue(['gc', '--queue', missingDir, '--dry-run', '--json']).status, 2);
  assert.equal(existsSync(path.join(missingDir, 'queue.sqlite')), false, 'Read-only ops must NEVER create missing queue.sqlite');

  // Clean init succeeds; tampering policy.json policySha256 is rejected by loadPolicy!
  assert.equal(runQueue(['init', '--control-dir', fx.controlDir, '--repo', fx.repo, '--local-out', fx.localOut, '--json']).status, 0);
  const policyPath = path.join(fx.controlDir, 'policy.json');
  const origPolicy = readFileSync(policyPath, 'utf8');
  const tampered = JSON.parse(origPolicy);
  tampered.defaultWidth = 99;
  writeFileSync(policyPath, `${JSON.stringify(tampered, null, 2)}\n`, 'utf8');
  assert.throws(() => loadPolicy(fx.controlDir), /policySha256 verification failed/i);
  writeFileSync(policyPath, origPolicy, 'utf8');

  // Missing queue.sqlite with valid policy.json -> read-only status fails queue-not-initialized without creating DB!
  rmSync(path.join(fx.controlDir, 'queue.sqlite'), { force: true });
  const missDbRes = runQueue(['status', '--queue', fx.controlDir, '--json']);
  assert.equal(missDbRes.status, 2);
  assert.match(missDbRes.stderr, /queue-not-initialized/);
  assert.equal(existsSync(path.join(fx.controlDir, 'queue.sqlite')), false);

  // Orphan queue.sqlite WITHOUT policy.json -> init refuses partial-queue-state (never overwrites existing queue history)!
  const fxPartial = makeEnv('partial-state');
  assert.equal(runQueue(['init', '--control-dir', fxPartial.controlDir, '--repo', fxPartial.repo, '--local-out', fxPartial.localOut, '--json']).status, 0);
  rmSync(path.join(fxPartial.controlDir, 'policy.json'), { force: true });
  const partialInit = runQueue(['init', '--control-dir', fxPartial.controlDir, '--repo', fxPartial.repo, '--local-out', fxPartial.localOut, '--json']);
  assert.equal(partialInit.status, 2);
  assert.match(partialInit.stderr, /partial-queue-state/);

  // Stale dead-PID .init.lock (>1s old) is safely reaped so init recovers cleanly!
  const fxStaleLock = makeEnv('stale-init-lock');
  mkdirSync(fxStaleLock.controlDir, { recursive: true });
  const staleLockPath = path.join(fxStaleLock.controlDir, '.init.lock');
  writeFileSync(staleLockPath, JSON.stringify({ pid: 99999999, createdAt: Date.now() - 10_000 }), 'utf8');
  const oldTime = new Date(Date.now() - 10_000);
  utimesSync(staleLockPath, oldTime, oldTime);
  const staleInit = runQueue(['init', '--control-dir', fxStaleLock.controlDir, '--repo', fxStaleLock.repo, '--local-out', fxStaleLock.localOut, '--json']);
  assert.equal(staleInit.status, 0, staleInit.stderr);
  assert.equal(existsSync(staleLockPath), false);
});

test('enqueue enforces strict projection, full-payload secret screening, input scope, consumer dedup, CLI option schemas, and Layer 3 manifest-bound witness receipt', () => {
  const fx = makeEnv('enqueue-hard');
  const needlePath = path.join(fx.base, 'needles.jsonl');
  const canaryNeedle = ['QUEUE', 'LAYER3', 'NEEDLE', '9911'].join('_');
  writeFileSync(needlePath, `${JSON.stringify({ input_utf8: canaryNeedle })}\n`, 'utf8');

  assert.equal(runQueue(['init', '--control-dir', fx.controlDir, '--repo', fx.repo, '--local-out', fx.localOut, '--needle-file', needlePath, '--json']).status, 0);

  // Per-command CLI flag guard: enqueue --dry-run MUST exit 1 with ZERO DB mutations!
  const goodJob = writeJob(fx.base, 'j-good.json', { projectId: 'p', scopeId: '1', task: 'Audit A', consumer: 'alice', files: ['src/a.mjs'] });
  const badFlag = runQueue(['enqueue', '--queue', fx.controlDir, '--job', goodJob, '--request-id', 'r-badflag', '--dry-run', '--json']);
  assert.equal(badFlag.status, 1, `enqueue --dry-run must exit 1, got ${badFlag.status}`);
  const stAfterBadFlag = JSON.parse(runQueue(['status', '--queue', fx.controlDir, '--json']).stdout);
  assert.equal(stAfterBadFlag.jobCounts.QUEUED || 0, 0, 'Invalid enqueue invocation must not mutate DB');

  // Secret inside model OR nested files[].rel MUST be rejected with zero echo on stdout/stderr and unchanged queue state!
  const synthKey = ['sk', 'proj', 'ABCDEF1234567890abcdef1234567890'].join('-');
  const secModel = writeJob(fx.base, 'j-sec-model.json', { task: 'Audit', consumer: 'alice', files: ['src/a.mjs'], model: synthKey });
  const secModelRes = runQueue(['enqueue', '--queue', fx.controlDir, '--job', secModel, '--request-id', 'r-secm', '--json']);
  assert.equal(secModelRes.status, 2);
  assert.equal(`${secModelRes.stdout}\n${secModelRes.stderr}`.includes(synthKey), false);
  const secNested = writeJob(fx.base, 'j-sec-nested.json', { task: 'Audit', consumer: 'alice', files: [{ rel: `src/${synthKey}.mjs` }] });
  const secNestedRes = runQueue(['enqueue', '--queue', fx.controlDir, '--job', secNested, '--request-id', 'r-secn', '--json']);
  assert.equal(secNestedRes.status, 2);
  assert.equal(`${secNestedRes.stdout}\n${secNestedRes.stderr}`.includes(synthKey), false);
  assert.equal(JSON.parse(runQueue(['status', '--queue', fx.controlDir, '--json']).stdout).jobCounts.QUEUED || 0, 0);

  // Unknown nested key in files[] object refused!
  const badNested = writeJob(fx.base, 'j-bad-nested.json', { task: 'Audit', consumer: 'alice', files: [{ rel: 'src/a.mjs', sneaky: 1 }] });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', badNested, '--request-id', 'r-bn', '--json']).status, 2);

  // Unpartitioned whole-repo job with requiredWidth > 1 is refused at enqueue time!
  const unpartWide = writeJob(fx.base, 'j-unpart-wide.json', { task: 'Wide repo', consumer: 'alice', requiredWidth: 2 });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', unpartWide, '--request-id', 'r-uw', '--json']).status, 2);

  // Tier 0 heal-v2 on a queue initialized WITHOUT policy --needle-file is refused at enqueue time!
  const fxNoNeedle = makeEnv('no-needle-policy');
  assert.equal(runQueue(['init', '--control-dir', fxNoNeedle.controlDir, '--repo', fxNoNeedle.repo, '--local-out', fxNoNeedle.localOut, '--json']).status, 0);
  const preStagedTmp = stageDotPack({
    files: [path.join(fxNoNeedle.repo, 'src', 'a.mjs')],
    root: fxNoNeedle.repo,
    contract: 'heal-v2',
    needleFiles: [needlePath],
    out: path.join(fxNoNeedle.base, 'pre-stage-nn'),
  });
  const healNoPolicyNeedle = writeJob(fxNoNeedle.base, 'j-heal-nn.json', {
    tier: 0,
    contract: 'heal-v2',
    task: 'Heal slot',
    consumer: 'doctor',
    files: ['src/a.mjs'],
    witnessFirewallReceipt: preStagedTmp.witnessFirewallReceipt,
  });
  assert.equal(runQueue(['enqueue', '--queue', fxNoNeedle.controlDir, '--job', healNoPolicyNeedle, '--request-id', 'r-hnn', '--json']).status, 2);

  // Ambiguous paths without gitTree, files with gitTree, gitTree+base+requiredWidth>1, and single-context mode+requiredWidth>1 ALL refused!
  const pathsNoTree = writeJob(fx.base, 'j-paths-notree.json', { task: 'Audit', consumer: 'alice', paths: ['src/a.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', pathsNoTree, '--request-id', 'r-pnt', '--json']).status, 2);
  const filesWithTree = writeJob(fx.base, 'j-files-tree.json', { task: 'Audit', consumer: 'alice', files: ['src/a.mjs'], gitTree: 'HEAD' });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', filesWithTree, '--request-id', 'r-fwt', '--json']).status, 2);
  const treeBaseWide = writeJob(fx.base, 'j-tree-base-w2.json', { task: 'Compare', consumer: 'alice', gitTree: 'HEAD', base: 'HEAD~1', paths: ['src/a.mjs'], requiredWidth: 2 });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', treeBaseWide, '--request-id', 'r-tbw2', '--json']).status, 2);
  const directWide = writeJob(fx.base, 'j-direct-w2.json', { task: 'Direct wide', consumer: 'alice', files: ['src/a.mjs'], mode: 'direct', requiredWidth: 2 });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', directWide, '--request-id', 'r-dw2', '--json']).status, 2);

  // Excessive TTL upper bound rejected!
  const hugeTtl = writeJob(fx.base, 'j-huge-ttl.json', { task: 'Audit', consumer: 'alice', files: ['src/a.mjs'], ttlSec: 999_999_999 });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', hugeTtl, '--request-id', 'r-ttl', '--json']).status, 2);

  // Dedup key stability (equivalent separate objects match) and single-field sensitivity across consumer, hashDomain, hostChecks, qualityBar, exitCriterion, mode, duration, strictModelProof!
  const baseJob = { projectId: 'p', scopeId: '1', task: 'Audit A', consumer: 'alice', files: [{ rel: 'src/a.mjs', hashDomain: 'raw' }], hostChecks: 'lint', qualityBar: 'strict', exitCriterion: 'pass', mode: 'deep', duration: 'short', strictModelProof: false };
  const dkBase = computeDedupKey(baseJob);
  assert.equal(dkBase, computeDedupKey({ ...baseJob, files: [{ rel: 'src/a.mjs', hashDomain: 'raw' }] }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, consumer: 'bob' }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, files: [{ rel: 'src/a.mjs', hashDomain: 'packed' }] }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, hostChecks: 'test' }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, qualityBar: 'relaxed' }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, exitCriterion: 'zero-p0' }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, mode: 'fast' }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, duration: 'long' }));
  assert.notEqual(dkBase, computeDedupKey({ ...baseJob, strictModelProof: true }));

  // Unschedulable combinations and Dot strictModelProof: true are refused at enqueue time!
  const badCodexWidth = writeJob(fx.base, 'j-codex-w2.json', { task: 'Wide', consumer: 'alice', files: ['src/a.mjs'], allowedExecutor: 'codex', requiredWidth: 2 });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', badCodexWidth, '--request-id', 'r-cw2', '--json']).status, 2);
  const badBlindWidth = writeJob(fx.base, 'j-blind-w2.json', { task: 'Blind wide', consumer: 'alice', files: ['src/a.mjs'], tier: 0, isolation: 'BLIND', requiredWidth: 2 });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', badBlindWidth, '--request-id', 'r-bw2', '--json']).status, 2);
  const badDotStrict = writeJob(fx.base, 'j-dot-strict.json', { task: 'Strict on dot', consumer: 'alice', files: ['src/a.mjs'], allowedExecutor: 'dot', strictModelProof: true });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', badDotStrict, '--request-id', 'r-ds', '--json']).status, 2);

  // Witness Firewall Layer 3: bare boolean witness_firewall_verified: true is REFUSED; manifest-bound witnessFirewallReceipt is ACCEPTED!
  const bareBoolHeal = writeJob(fx.base, 'j-heal-bool.json', {
    tier: 0,
    contract: 'heal-v2',
    task: 'Heal slot',
    consumer: 'doctor',
    files: ['src/a.mjs'],
    witness_firewall_verified: true,
  });
  const bareRes = runQueue(['enqueue', '--queue', fx.controlDir, '--job', bareBoolHeal, '--request-id', 'r-hb', '--json']);
  assert.equal(bareRes.status, 2);
  assert.match(bareRes.stderr, /missing-witness-firewall-receipt|witnessFirewallReceipt/i);

  // Produce a genuine manifest-bound witnessFirewallReceipt via stageDotPack --needle-file!
  const preStaged = stageDotPack({
    files: [path.join(fx.repo, 'src', 'a.mjs')],
    root: fx.repo,
    contract: 'heal-v2',
    needleFiles: [needlePath],
    out: path.join(fx.base, 'pre-stage'),
  });
  const boundHeal = writeJob(fx.base, 'j-heal-bound.json', {
    tier: 0,
    contract: 'heal-v2',
    task: 'Heal slot',
    consumer: 'doctor',
    files: ['src/a.mjs'],
    witnessFirewallReceipt: preStaged.witnessFirewallReceipt,
  });
  const boundRes = runQueue(['enqueue', '--queue', fx.controlDir, '--job', boundHeal, '--request-id', 'r-hbound', '--json']);
  assert.equal(boundRes.status, 0, boundRes.stderr);

  // Pop -> stage -> permit for Tier 0 heal-v2 verifies manifestSha256 binding at BOTH stage and permit!
  const popH = JSON.parse(runQueue(['pop-burst', '--queue', fx.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']).stdout);
  const stgH = runQueue(['stage', '--queue', fx.controlDir, '--attempt', popH.attemptId, '--rev', String(popH.rev), '--json']);
  assert.equal(stgH.status, 0, stgH.stderr);
  const stgHJson = JSON.parse(stgH.stdout);
  assert.equal(stgHJson.witnessFirewallReceipt.manifestSha256, stgHJson.manifestSha256);

  // Tamper stored witness_receipt_json in DB -> permit MUST refuse exit 2!
  const db = openQueueDb(fx.controlDir);
  let origReceiptJson;
  try {
    origReceiptJson = db.prepare('SELECT witness_receipt_json FROM attempts WHERE attempt_id = ?').get(popH.attemptId).witness_receipt_json;
    const fakeRec = { ...JSON.parse(origReceiptJson), manifestSha256: '0'.repeat(64) };
    db.prepare('UPDATE attempts SET witness_receipt_json = ? WHERE attempt_id = ?').run(JSON.stringify(fakeRec), popH.attemptId);
  } finally {
    db.close();
  }
  const badPermit = runQueue(['permit', '--queue', fx.controlDir, '--attempt', popH.attemptId, '--rev', String(stgHJson.rev), '--request-id', 'p-tampered', '--json']);
  assert.equal(badPermit.status, 2);
  assert.match(badPermit.stderr, /witness-receipt-unverified/);

  // Restore valid receipt -> permit succeeds!
  const db2 = openQueueDb(fx.controlDir);
  try {
    db2.prepare('UPDATE attempts SET witness_receipt_json = ? WHERE attempt_id = ?').run(origReceiptJson, popH.attemptId);
  } finally {
    db2.close();
  }
  const okPermit = runQueue(['permit', '--queue', fx.controlDir, '--attempt', popH.attemptId, '--rev', String(stgHJson.rev), '--request-id', 'p-ok', '--json']);
  assert.equal(okPermit.status, 0, okPermit.stderr);
  assert.equal(JSON.parse(okPermit.stdout).sendAllowed, true);
});

test('enforces queue state-machine invariants: UNKNOWN_DELIVERY replay order, per-slice batch_valid digests, consumer-owned ack without COALESCE, FINISHED cancel block, and blocked receipt termination', () => {
  const fx = makeEnv('state-machine-invariants');
  assert.equal(runQueue(['init', '--control-dir', fx.controlDir, '--repo', fx.repo, '--local-out', fx.localOut, '--json']).status, 0);

  // 1) Multi-job burst preserves per-job file assignments AND requires --slice-digests on batch_valid!
  const j1 = writeJob(fx.base, 'j1.json', { projectId: 'm', scopeId: '1', task: 'Slice 1 task', consumer: 'owner-a', files: ['src/a.mjs', 'src/b.mjs'], expectedOutput: 's1.md' });
  const j2 = writeJob(fx.base, 'j2.json', { projectId: 'm', scopeId: '2', task: 'Slice 2 task', consumer: 'owner-a', files: ['src/c.mjs'], expectedOutput: 's2.md' });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', j1, '--request-id', 'm-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', j2, '--request-id', 'm-2', '--json']).status, 0);

  const pop = JSON.parse(runQueue(['pop-burst', '--queue', fx.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']).stdout);
  assert.equal(pop.slices.length, 2);

  const stg = JSON.parse(runQueue(['stage', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(pop.rev), '--json']).stdout);
  const manifest = JSON.parse(readFileSync(stg.manifestPath, 'utf8'));
  // Verify per-job file membership preserved (Job 1 owns a+b, Job 2 owns c — NOT rebalanced!).
  assert.deepEqual([...manifest.slices[0].files].sort(), ['src/a.mjs', 'src/b.mjs']);
  assert.deepEqual(manifest.slices[1].files, ['src/c.mjs']);

  // Permit with req-id 'perm-orig' -> SEND_INTENT; replaying while unconfirmed MUST exit 5 with sendAllowed=false (AMBIGUOUS_REPLAY_RECONCILE_REQUIRED)!
  const perm = JSON.parse(runQueue(['permit', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(stg.rev), '--request-id', 'perm-orig', '--json']).stdout);
  assert.equal(perm.sendAllowed, true);
  const replayInSendIntentRes = runQueue(['permit', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(stg.rev), '--request-id', 'perm-orig', '--json']);
  assert.equal(replayInSendIntentRes.status, 5, replayInSendIntentRes.stdout);
  const replayInSendIntent = JSON.parse(replayInSendIntentRes.stdout);
  assert.equal(replayInSendIntent.sendAllowed, false);
  assert.equal(replayInSendIntent.reason, 'AMBIGUOUS_REPLAY_RECONCILE_REQUIRED');
  assert.equal(replayInSendIntent.replayed, true);
  assert.equal(replayInSendIntent.ambiguousReplay, true);
  assert.equal(replayInSendIntent.priorPermit?.sendAllowed, true);

  // Transition to UNKNOWN_DELIVERY (exit 5)
  const unk = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'unknown_delivery', '--rev', String(perm.rev), '--request-id', 'unk-1', '--reason', 'timeout', '--json']);
  assert.equal(unk.status, 5);
  const unkJson = JSON.parse(unk.stdout);

  // finished BEFORE batch_valid MUST be refused exit 2!
  const premFin = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'finished', '--rev', String(unkJson.rev), '--request-id', 'prem-fin', '--json']);
  assert.equal(premFin.status, 2);
  assert.match(premFin.stderr, /invalid-transition/);

  // Replaying the original permit requestId after UNKNOWN_DELIVERY MUST return exit 5 & sendAllowed=false (never sendAllowed=true)!
  const replayAfterUnk = runQueue(['permit', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(stg.rev), '--request-id', 'perm-orig', '--json']);
  assert.equal(replayAfterUnk.status, 5, `Replay after UNKNOWN_DELIVERY must exit 5, got ${replayAfterUnk.status}: ${replayAfterUnk.stdout}`);
  const replayJson = JSON.parse(replayAfterUnk.stdout);
  assert.equal(replayJson.sendAllowed, false);
  assert.equal(replayJson.replayed, true);

  // Multi-slice batch_valid MUST reject omitting hash AND reject copying a single --sha256 across 2 distinct slices!
  const bvNoHash = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid', '--rev', String(unkJson.rev), '--request-id', 'bv-nohash', '--json']);
  assert.equal(bvNoHash.status, 2);
  const bvSingleHash = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid', '--sha256', 'aa'.repeat(32), '--rev', String(unkJson.rev), '--request-id', 'bv-single', '--json']);
  assert.equal(bvSingleHash.status, 2);
  assert.match(bvSingleHash.stderr, /missing-slice-digests/);

  // Provide distinct per-slice digests in REVERSED input order and verify exact canonical batch SHA-256 test vector + output-to-digest map!
  const sha1 = '11'.repeat(32);
  const sha2 = '22'.repeat(32);
  const expectedBatchSha = createHash('sha256').update(JSON.stringify([['s1.md', sha1], ['s2.md', sha2]]), 'utf8').digest('hex');
  const digestsReversedJson = JSON.stringify([{ output: 's2.md', sha256: sha2 }, { output: 's1.md', sha256: sha1 }]);
  const bvOk = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid', '--slice-digests', digestsReversedJson, '--manual-reconcile', '--rev', String(unkJson.rev), '--request-id', 'bv-ok', '--json']);
  assert.equal(bvOk.status, 0, bvOk.stderr);
  const bvOkJson = JSON.parse(bvOk.stdout);
  assert.equal(bvOkJson.batchSha256, expectedBatchSha);

  // blocked AFTER batch_valid MUST be refused exit 2!
  const blkAfterBv = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'blocked', '--rev', String(bvOkJson.rev), '--request-id', 'blk-after-bv', '--json']);
  assert.equal(blkAfterBv.status, 2);
  assert.match(blkAfterBv.stderr, /invalid-transition/);

  const dbCheck = openQueueDb(fx.controlDir, { readonly: true });
  let slice0JobRev;
  let slice0JobStateBeforeCancel;
  try {
    const rows = dbCheck.prepare('SELECT expected_output, output_sha256 FROM attempt_slices WHERE attempt_id = ? ORDER BY slice_id ASC').all(pop.attemptId);
    const byOutput = Object.fromEntries(rows.map((r) => [r.expected_output, r.output_sha256]));
    assert.deepEqual(byOutput, { 's1.md': sha1, 's2.md': sha2 });
    const jRow = dbCheck.prepare('SELECT state, rev FROM jobs WHERE job_id = ?').get(pop.slices[0].jobId);
    slice0JobRev = jRow.rev;
    slice0JobStateBeforeCancel = jRow.state;
  } finally {
    dbCheck.close();
  }

  // Transition to FINISHED before ack
  const finRes = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'finished', '--rev', String(bvOkJson.rev), '--request-id', 'fin-1', '--json']);
  assert.equal(finRes.status, 0, finRes.stderr);
  const fin = JSON.parse(finRes.stdout);

  // cancel on a FINISHED attempt's job (using its exact current rev!) MUST be refused with attempt-in-flight and leave job state untouched!
  const cancelFin = runQueue(['cancel', '--queue', fx.controlDir, '--job', pop.slices[0].jobId, '--rev', String(slice0JobRev), '--json']);
  assert.equal(cancelFin.status, 2, `cancel on FINISHED job must fail exit 2, got ${cancelFin.status}`);
  assert.match(cancelFin.stderr, /attempt-in-flight/);
  const dbAfterCancel = openQueueDb(fx.controlDir, { readonly: true });
  try {
    const jAfter = dbAfterCancel.prepare('SELECT state, rev FROM jobs WHERE job_id = ?').get(pop.slices[0].jobId);
    assert.equal(jAfter.state, slice0JobStateBeforeCancel);
    assert.equal(jAfter.rev, slice0JobRev);
  } finally {
    dbAfterCancel.close();
  }

  // ack by wrong consumer MUST be refused exit 2 (consumer-mismatch)!
  const wrongConsumerAck = runQueue(['ack', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--sha256', expectedBatchSha, '--consumer', 'intruder', '--rev', String(fin.rev), '--json']);
  assert.equal(wrongConsumerAck.status, 2);
  assert.match(wrongConsumerAck.stderr, /consumer-mismatch/);

  // ack by owning consumer with WRONG digest MUST fail exit 2 (sha256-mismatch) before exact digest succeeds!
  const wrongShaAck = runQueue(['ack', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--sha256', 'ff'.repeat(32), '--consumer', 'owner-a', '--rev', String(fin.rev), '--json']);
  assert.equal(wrongShaAck.status, 2);
  assert.match(wrongShaAck.stderr, /sha256-mismatch/);

  // Ack by owning consumer with exact canonical batch envelope hash succeeds!
  const okAck = runQueue(['ack', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--sha256', expectedBatchSha, '--consumer', 'owner-a', '--rev', String(fin.rev), '--json']);
  assert.equal(okAck.status, 0, okAck.stderr);
  assert.equal(JSON.parse(okAck.stdout).resultState, 'CONSUMED');
});

test('enforces requiredWidth against chosen count, concurrent 2-process pop-burst race, and non-retry of non-SQLite errors', async () => {
  const fx = makeEnv('width-and-race');
  assert.equal(runQueue(['init', '--control-dir', fx.controlDir, '--repo', fx.repo, '--local-out', fx.localOut, '--json']).status, 0);

  // Single job with requiredWidth=3 when no sibling jobs exist MUST fail exit 6 REQUIRED_WIDTH_UNMET with ZERO DB side effects, then succeed once compatible siblings arrive!
  const jW3 = writeJob(fx.base, 'j-w3.json', { projectId: 'w', scopeId: '1', task: 'Needs width 3', consumer: 'c', files: ['src/a.mjs'], requiredWidth: 3 });
  const enqW3 = JSON.parse(runQueue(['enqueue', '--queue', fx.controlDir, '--job', jW3, '--request-id', 'rw-1', '--json']).stdout);
  const snapshotRows = (ctrlDir) => {
    const dbSnap = openQueueDb(ctrlDir, { readonly: true });
    try {
      return {
        jobs: dbSnap.prepare('SELECT job_id, state, rev FROM jobs ORDER BY job_id ASC').all(),
        attempts: dbSnap.prepare('SELECT attempt_id, state, rev FROM attempts ORDER BY attempt_id ASC').all(),
      };
    } finally {
      dbSnap.close();
    }
  };
  const beforeUnmet = snapshotRows(fx.controlDir);
  const unmet = runQueue(['pop-burst', '--queue', fx.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']);
  assert.equal(unmet.status, 6, unmet.stdout);
  assert.equal(JSON.parse(unmet.stdout).reason, 'REQUIRED_WIDTH_UNMET');
  assert.deepEqual(snapshotRows(fx.controlDir), beforeUnmet, 'REQUIRED_WIDTH_UNMET must leave jobs and attempts tables completely unchanged');

  // Adding two compatible siblings (also with requiredWidth=3) allows the 3-slice burst to pop cleanly!
  const jW3b = writeJob(fx.base, 'j-w3b.json', { projectId: 'w', scopeId: '2', task: 'Sibling B', consumer: 'c', files: ['src/b.mjs'], requiredWidth: 3 });
  const jW3c = writeJob(fx.base, 'j-w3c.json', { projectId: 'w', scopeId: '3', task: 'Sibling C', consumer: 'c', files: ['src/c.mjs'], requiredWidth: 3 });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', jW3b, '--request-id', 'rw-2', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', jW3c, '--request-id', 'rw-3', '--json']).status, 0);
  const metBurst = runQueue(['pop-burst', '--queue', fx.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']);
  assert.equal(metBurst.status, 0, metBurst.stderr);
  const metBurstJson = JSON.parse(metBurst.stdout);
  assert.equal(metBurstJson.slices.length, 3);
  assert.ok(metBurstJson.slices.some((s) => s.jobId === enqW3.jobId));

  // Bidirectional path overlap: 'src' vs 'src/a.mjs' MUST NOT be coalesced into the same multi-slice burst!
  const fxOverlap = makeEnv('parent-child-overlap');
  assert.equal(runQueue(['init', '--control-dir', fxOverlap.controlDir, '--repo', fxOverlap.repo, '--local-out', fxOverlap.localOut, '--json']).status, 0);
  const jDir = writeJob(fxOverlap.base, 'j-dir.json', { projectId: 'ov', scopeId: '1', task: 'Audit dir', consumer: 'c', files: ['src'] });
  const jChild = writeJob(fxOverlap.base, 'j-child.json', { projectId: 'ov', scopeId: '2', task: 'Audit file', consumer: 'c', files: ['src/a.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fxOverlap.controlDir, '--job', jDir, '--request-id', 'ov-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxOverlap.controlDir, '--job', jChild, '--request-id', 'ov-2', '--json']).status, 0);
  const popOv = JSON.parse(runQueue(['pop-burst', '--queue', fxOverlap.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']).stdout);
  assert.equal(popOv.slices.length, 1, 'Parent directory src and child src/a.mjs must never coalesce into one burst');

  // Concurrent 6-process parallel init storm across 3 rounds MUST succeed cleanly and leave a valid initialized queue with no leftover lock!
  for (let round = 0; round < 3; round += 1) {
    const fxInitRace = makeEnv(`init-race-${round}`);
    const initResults = await Promise.all(
      Array.from({ length: 6 }, () => runQueueAsync([
        'init', '--control-dir', fxInitRace.controlDir, '--repo', fxInitRace.repo, '--local-out', fxInitRace.localOut, '--json',
      ])),
    );
    for (const r of initResults) {
      assert.equal(r.status, 0, `Concurrent init failed in round ${round}: stdout=${r.stdout} stderr=${r.stderr}`);
    }
    assert.equal(existsSync(path.join(fxInitRace.controlDir, '.init.lock')), false);
    assert.equal(runQueue(['status', '--queue', fxInitRace.controlDir, '--json']).status, 0);
  }

  // Concurrent 2-process pop-burst race via BEGIN IMMEDIATE grants strictly 1 persisted reservation mapped to the enqueued job!
  const fxRace = makeEnv('race-pop');
  assert.equal(runQueue(['init', '--control-dir', fxRace.controlDir, '--repo', fxRace.repo, '--local-out', fxRace.localOut, '--json']).status, 0);
  const jRace = writeJob(fxRace.base, 'j-race.json', { task: 'Single race job', consumer: 'racer', files: ['src/a.mjs'], effort: 'max' });
  const enqRace = JSON.parse(runQueue(['enqueue', '--queue', fxRace.controlDir, '--job', jRace, '--request-id', 'req-race', '--json']).stdout);

  const [r1, r2] = await Promise.all([
    runQueueAsync(['pop-burst', '--queue', fxRace.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']),
    runQueueAsync(['pop-burst', '--queue', fxRace.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']),
  ]);
  const sorted = [r1, r2].sort((a, b) => a.status - b.status);
  assert.deepEqual(sorted.map((r) => r.status), [0, 6]);
  const winnerJson = JSON.parse(sorted[0].stdout);
  const loserJson = JSON.parse(sorted[1].stdout);
  assert.ok(['NO_ELIGIBLE_WORK', 'DOT_ROOM_BUSY'].includes(loserJson.reason), `Unexpected loser reason: ${loserJson.reason}`);
  const dbRace = openQueueDb(fxRace.controlDir, { readonly: true });
  try {
    const attempts = dbRace.prepare('SELECT attempt_id, state FROM attempts').all().map((r) => ({ ...r }));
    const slices = dbRace.prepare('SELECT attempt_id, job_id FROM attempt_slices').all().map((r) => ({ ...r }));
    assert.deepEqual(attempts, [{ attempt_id: winnerJson.attemptId, state: 'RESERVED' }]);
    assert.deepEqual(slices, [{ attempt_id: winnerJson.attemptId, job_id: enqRace.jobId }]);
  } finally {
    dbRace.close();
  }

  // Stage forwards job.effort='max' into emitted prompt and manifest!
  const stgRace = JSON.parse(runQueue(['stage', '--queue', fxRace.controlDir, '--attempt', winnerJson.attemptId, '--rev', String(winnerJson.rev), '--json']).stdout);
  assert.equal(JSON.parse(readFileSync(stgRace.manifestPath, 'utf8')).effort, 'max');
  assert.ok(readFileSync(stgRace.promptPath, 'utf8').includes('effort `max`'));

  // Distinct-consumer compatible disjoint jobs MUST NOT be merged into one attempt (prevents ackAttempt consumer-ownership deadlock).
  const fxConsumers = makeEnv('distinct-consumers');
  assert.equal(runQueue(['init', '--control-dir', fxConsumers.controlDir, '--repo', fxConsumers.repo, '--local-out', fxConsumers.localOut, '--json']).status, 0);
  const jC1 = writeJob(fxConsumers.base, 'jc1.json', { projectId: 'dc', scopeId: 's1', task: 'Audit A', consumer: 'owner-x', files: ['src/a.mjs'] });
  const jC2 = writeJob(fxConsumers.base, 'jc2.json', { projectId: 'dc', scopeId: 's2', task: 'Audit B', consumer: 'owner-y', files: ['src/b.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fxConsumers.controlDir, '--job', jC1, '--request-id', 'dc-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxConsumers.controlDir, '--job', jC2, '--request-id', 'dc-2', '--json']).status, 0);

  const popDc1 = runQueue(['pop-burst', '--queue', fxConsumers.controlDir, '--max-slots', '2', '--executor', 'dot', '--json']);
  assert.equal(popDc1.status, 0, popDc1.stderr);
  const dc1 = JSON.parse(popDc1.stdout);
  assert.equal(dc1.slices.length, 1, 'popBurst must not coalesce jobs owned by different consumers');
  const stDc1 = JSON.parse(runQueue(['status', '--queue', fxConsumers.controlDir, '--json']).stdout);
  assert.equal(stDc1.jobCounts.QUEUED, 1, 'Second consumer job must remain QUEUED for its own attempt');

  // Complete and ack owner-x's attempt via --slice-digests (proves 1-slice --slice-digests normalizes to batchSha256 === sliceSha AND permit replay after ACCEPTED returns sendAllowed=false)!
  const stgDc1 = JSON.parse(runQueue(['stage', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--rev', String(dc1.rev), '--json']).stdout);
  const permDc1 = JSON.parse(runQueue(['permit', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--rev', String(stgDc1.rev), '--request-id', 'dc-p1', '--json']).stdout);
  const accDc1 = JSON.parse(runQueue(['receipt', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--event', 'accepted', '--rev', String(permDc1.rev), '--request-id', 'dc-a1', '--json']).stdout);
  const replayAfterAcc = JSON.parse(runQueue(['permit', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--rev', String(stgDc1.rev), '--request-id', 'dc-p1', '--json']).stdout);
  assert.equal(replayAfterAcc.sendAllowed, false);
  const shaDc1 = 'c'.repeat(64);
  const bvDc1 = JSON.parse(runQueue(['receipt', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--event', 'batch_valid', '--slice-digests', JSON.stringify([{ output: dc1.slices[0].expectedOutput, sha256: shaDc1 }]), '--manual-reconcile', '--rev', String(accDc1.rev), '--request-id', 'dc-bv1', '--json']).stdout);
  assert.equal(bvDc1.batchSha256, shaDc1);
  const finDc1 = JSON.parse(runQueue(['receipt', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--event', 'finished', '--rev', String(bvDc1.rev), '--request-id', 'dc-f1', '--json']).stdout);
  const ackDc1 = runQueue(['ack', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--sha256', shaDc1, '--consumer', 'owner-x', '--rev', String(finDc1.rev), '--json']);
  assert.equal(ackDc1.status, 0, ackDc1.stderr);

  // Pop owner-y's attempt, advance to BLOCKED, and verify its RESERVED job transitions to FAILED freeing active dedup!
  const popDc2 = runQueue(['pop-burst', '--queue', fxConsumers.controlDir, '--max-slots', '2', '--executor', 'dot', '--json']);
  assert.equal(popDc2.status, 0, popDc2.stderr);
  const dc2 = JSON.parse(popDc2.stdout);
  assert.equal(dc2.slices.length, 1);
  const stgDc2 = JSON.parse(runQueue(['stage', '--queue', fxConsumers.controlDir, '--attempt', dc2.attemptId, '--rev', String(dc2.rev), '--json']).stdout);
  const permDc2 = JSON.parse(runQueue(['permit', '--queue', fxConsumers.controlDir, '--attempt', dc2.attemptId, '--rev', String(stgDc2.rev), '--request-id', 'dc-p2', '--json']).stdout);
  const blkDc2 = runQueue(['receipt', '--queue', fxConsumers.controlDir, '--attempt', dc2.attemptId, '--event', 'blocked', '--rev', String(permDc2.rev), '--request-id', 'dc-blk2', '--reason', 'upstream-blocked', '--json']);
  assert.equal(blkDc2.status, 0, blkDc2.stderr);
  const stAfterBlk = JSON.parse(runQueue(['status', '--queue', fxConsumers.controlDir, '--json']).stdout);
  assert.equal(stAfterBlk.jobCounts.FAILED, 1);
  const reEnqRes = runQueue(['enqueue', '--queue', fxConsumers.controlDir, '--job', jC2, '--request-id', 'dc-2-reenqueue', '--json']);
  assert.equal(reEnqRes.status, 0, reEnqRes.stderr);
  const reEnqJson = JSON.parse(reEnqRes.stdout);
  assert.equal(reEnqJson.ok, true);
  assert.equal(Boolean(reEnqJson.replayed), false);
  assert.notEqual(reEnqJson.jobId, dc2.slices[0].jobId);
  const popReEnq = runQueue(['pop-burst', '--queue', fxConsumers.controlDir, '--max-slots', '2', '--executor', 'dot', '--json']);
  assert.equal(popReEnq.status, 0, popReEnq.stderr);
  assert.equal(JSON.parse(popReEnq.stdout).slices[0].jobId, reEnqJson.jobId);

  // Future SQLite PRAGMA user_version must fail closed cleanly (unsupported-schema-version)!
  const futureDb = openQueueDb(fxConsumers.controlDir);
  try {
    futureDb.exec('PRAGMA user_version = 99;');
  } finally {
    futureDb.close();
  }
  const futureStatus = runQueue(['status', '--queue', fxConsumers.controlDir, '--json']);
  assert.equal(futureStatus.status, 2);
  assert.match(futureStatus.stderr, /unsupported-schema-version/i);

  // Explicit single-context mode ('direct' / 'persistent') stays single-slice and keeps its mode/exitCriterion (never silently rewritten to 'sharded')!
  const fxSingleMode = makeEnv('explicit-single-mode');
  assert.equal(runQueue(['init', '--control-dir', fxSingleMode.controlDir, '--repo', fxSingleMode.repo, '--local-out', fxSingleMode.localOut, '--json']).status, 0);
  const jDir1 = writeJob(fxSingleMode.base, 'j-dir1.json', { projectId: 'sm', scopeId: '1', task: 'Direct A', consumer: 'c', files: ['src/a.mjs'], mode: 'direct' });
  const jDir2 = writeJob(fxSingleMode.base, 'j-dir2.json', { projectId: 'sm', scopeId: '2', task: 'Direct B', consumer: 'c', files: ['src/b.mjs'], mode: 'direct' });
  assert.equal(runQueue(['enqueue', '--queue', fxSingleMode.controlDir, '--job', jDir1, '--request-id', 'sm-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxSingleMode.controlDir, '--job', jDir2, '--request-id', 'sm-2', '--json']).status, 0);
  const popDir = JSON.parse(runQueue(['pop-burst', '--queue', fxSingleMode.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']).stdout);
  assert.equal(popDir.slices.length, 1, 'Explicit direct mode must stay single-slice');
  const stgDir = JSON.parse(runQueue(['stage', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--rev', String(popDir.rev), '--json']).stdout);
  assert.equal(JSON.parse(readFileSync(stgDir.manifestPath, 'utf8')).mode, 'direct');

  // Permit replay while state==='SEND_INTENT' returns sendAllowed=false once an early slice_ready or batch_valid receipt exists!
  const permDir = JSON.parse(runQueue(['permit', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--rev', String(stgDir.rev), '--request-id', 'p-sm-1', '--json']).stdout);
  assert.equal(permDir.sendAllowed, true);
  const earlySr = JSON.parse(runQueue(['receipt', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--event', 'slice_ready', '--rev', String(permDir.rev), '--request-id', 'sr-sm-1', '--json']).stdout);
  const replayAfterSr = JSON.parse(runQueue(['permit', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--rev', String(stgDir.rev), '--request-id', 'p-sm-1', '--json']).stdout);
  assert.equal(replayAfterSr.sendAllowed, false);
  assert.equal(replayAfterSr.resultState, 'SLICE_READY');
  const earlyBv = JSON.parse(runQueue(['receipt', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--event', 'batch_valid', '--sha256', 'd'.repeat(64), '--manual-reconcile', '--rev', String(earlySr.rev), '--request-id', 'bv-sm-1', '--json']).stdout);
  assert.equal(earlyBv.resultState, 'BATCH_VALID');
  const replayAfterBv = JSON.parse(runQueue(['permit', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--rev', String(stgDir.rev), '--request-id', 'p-sm-1', '--json']).stdout);
  assert.equal(replayAfterBv.sendAllowed, false);
  assert.equal(replayAfterBv.resultState, 'BATCH_VALID');

  // Two large-task jobs (~925 B each, fitting individually <=4,096 B across Linux/Windows/macOS tmpdir lengths) do NOT coalesce into an >4,096 B compact prompt — pop-burst selects 1 slice cleanly and stages exit 0!
  const fxPromptBudget = makeEnv('prompt-budget');
  assert.equal(runQueue(['init', '--control-dir', fxPromptBudget.controlDir, '--repo', fxPromptBudget.repo, '--local-out', fxPromptBudget.localOut, '--json']).status, 0);
  const bigTask = 'Audit boundary conditions carefully. '.repeat(25);
  const jPb1 = writeJob(fxPromptBudget.base, 'j-pb1.json', { projectId: 'pb', scopeId: '1', task: `A ${bigTask}`, consumer: 'c', files: ['src/a.mjs'] });
  const jPb2 = writeJob(fxPromptBudget.base, 'j-pb2.json', { projectId: 'pb', scopeId: '2', task: `B ${bigTask}`, consumer: 'c', files: ['src/b.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fxPromptBudget.controlDir, '--job', jPb1, '--request-id', 'pb-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxPromptBudget.controlDir, '--job', jPb2, '--request-id', 'pb-2', '--json']).status, 0);
  const popPb = JSON.parse(runQueue(['pop-burst', '--queue', fxPromptBudget.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']).stdout);
  assert.equal(popPb.slices.length, 1, 'Combined prompt >4096 B must choose smaller compatible group instead of stranding stage');
  const stgPb = runQueue(['stage', '--queue', fxPromptBudget.controlDir, '--attempt', popPb.attemptId, '--rev', String(popPb.rev), '--json']);
  assert.equal(stgPb.status, 0, stgPb.stderr);

  // Concurrent 2-process stage retry on same RESERVED rev: strictly 1 seals and all its returned manifest/prompt/pack bytes & SHA-256 digests remain intact on disk!
  const fxStageRace = makeEnv('stage-race');
  assert.equal(runQueue(['init', '--control-dir', fxStageRace.controlDir, '--repo', fxStageRace.repo, '--local-out', fxStageRace.localOut, '--json']).status, 0);
  const jSr = writeJob(fxStageRace.base, 'j-sr.json', { task: 'Stage race', consumer: 'c', files: ['src/a.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fxStageRace.controlDir, '--job', jSr, '--request-id', 'sr-race', '--json']).status, 0);
  const popSr = JSON.parse(runQueue(['pop-burst', '--queue', fxStageRace.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']).stdout);
  const [st1, st2] = await Promise.all([
    runQueueAsync(['stage', '--queue', fxStageRace.controlDir, '--attempt', popSr.attemptId, '--rev', String(popSr.rev), '--json']),
    runQueueAsync(['stage', '--queue', fxStageRace.controlDir, '--attempt', popSr.attemptId, '--rev', String(popSr.rev), '--json']),
  ]);
  const stSorted = [st1, st2].sort((a, b) => a.status - b.status);
  assert.deepEqual(stSorted.map((r) => r.status), [0, 2]);
  const stWin = JSON.parse(stSorted[0].stdout);
  const winManifestBuf = readFileSync(stWin.manifestPath);
  assert.equal(createHash('sha256').update(winManifestBuf).digest('hex'), stWin.manifestSha256, 'Winning manifest bytes must match manifestSha256');
  const winManifest = JSON.parse(winManifestBuf.toString('utf8'));
  assert.ok(Array.isArray(stWin.packPaths) && stWin.packPaths.length === winManifest.packs.length && stWin.packPaths.length >= 1);
  for (let idx = 0; idx < winManifest.packs.length; idx += 1) {
    const pkMeta = winManifest.packs[idx];
    const pkPath = stWin.packPaths[idx];
    const pkBuf = readFileSync(pkPath);
    assert.equal(pkBuf.length, pkMeta.bytes, `Pack ${pkMeta.file} byte length mismatch`);
    assert.equal(createHash('sha256').update(pkBuf).digest('hex'), pkMeta.sha256, `Pack ${pkMeta.file} SHA-256 mismatch`);
  }
  assert.match(readFileSync(stWin.promptPath, 'utf8'), /Stage race/);

  // Explicit 'ultra' mode is NEVER downgraded to 'sharded' by an implicit seed regardless of arrival order!
  for (const ultraFirst of [false, true]) {
    const fxUltra = makeEnv(`ultra-order-${ultraFirst ? 'first' : 'second'}`);
    assert.equal(runQueue(['init', '--control-dir', fxUltra.controlDir, '--repo', fxUltra.repo, '--local-out', fxUltra.localOut, '--json']).status, 0);
    const jImp = writeJob(fxUltra.base, 'j-imp.json', { projectId: 'u', scopeId: '1', task: 'Implicit job', consumer: 'c', files: ['src/a.mjs'] });
    const jUlt = writeJob(fxUltra.base, 'j-ult.json', { projectId: 'u', scopeId: '2', task: 'Explicit ultra job', consumer: 'c', files: ['src/b.mjs'], mode: 'ultra' });
    const pair = ultraFirst ? [[jUlt, 'u-1'], [jImp, 'u-2']] : [[jImp, 'u-1'], [jUlt, 'u-2']];
    for (const [jf, rid] of pair) {
      assert.equal(runQueue(['enqueue', '--queue', fxUltra.controlDir, '--job', jf, '--request-id', rid, '--json']).status, 0);
    }
    const pop1 = JSON.parse(runQueue(['pop-burst', '--queue', fxUltra.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']).stdout);
    assert.equal(pop1.slices.length, 1, `Implicit and explicit ultra jobs must not coalesce (ultraFirst=${ultraFirst})`);
    const stg1 = JSON.parse(runQueue(['stage', '--queue', fxUltra.controlDir, '--attempt', pop1.attemptId, '--rev', String(pop1.rev), '--json']).stdout);
    assert.equal(JSON.parse(readFileSync(stg1.manifestPath, 'utf8')).mode, ultraFirst ? 'ultra' : 'deep');
  }

  // NFC vs NFD canonically equivalent expectedOutput names ('café.md' vs 'cafe\u0301.md') MUST NOT coalesce into an unstageable burst!
  const fxNfc = makeEnv('nfc-nfd-outputs');
  assert.equal(runQueue(['init', '--control-dir', fxNfc.controlDir, '--repo', fxNfc.repo, '--local-out', fxNfc.localOut, '--json']).status, 0);
  const jNfc = writeJob(fxNfc.base, 'j-nfc.json', { projectId: 'nf', scopeId: '1', task: 'NFC out', consumer: 'c', files: ['src/a.mjs'], expectedOutput: 'caf\u00e9.md' });
  const jNfd = writeJob(fxNfc.base, 'j-nfd.json', { projectId: 'nf', scopeId: '2', task: 'NFD out', consumer: 'c', files: ['src/b.mjs'], expectedOutput: 'cafe\u0301.md' });
  assert.equal(runQueue(['enqueue', '--queue', fxNfc.controlDir, '--job', jNfc, '--request-id', 'nf-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxNfc.controlDir, '--job', jNfd, '--request-id', 'nf-2', '--json']).status, 0);
  const popNfc = JSON.parse(runQueue(['pop-burst', '--queue', fxNfc.controlDir, '--max-slots', '3', '--executor', 'dot', '--json']).stdout);
  assert.equal(popNfc.slices.length, 1, 'NFC/NFD equivalent expected outputs must not be coalesced');
  assert.equal(runQueue(['stage', '--queue', fxNfc.controlDir, '--attempt', popNfc.attemptId, '--rev', String(popNfc.rev), '--json']).status, 0);

  // Prompt-overflow rollback on REAL SQLite schema releases BOTH 1-job (BLOCKED/FAILED) and multi-job (CANCELLED/QUEUED) reservations so unrelated jobs pop cleanly!
  const fxOv1 = makeEnv('overflow-recovery-single');
  assert.equal(runQueue(['init', '--control-dir', fxOv1.controlDir, '--repo', fxOv1.repo, '--local-out', fxOv1.localOut, '--json']).status, 0);
  const jOv1 = writeJob(fxOv1.base, 'j-ov1.json', { projectId: 'ov1', scopeId: '1', task: 'Single overflow', consumer: 'c', files: ['src/a.mjs'] });
  const jRel1 = writeJob(fxOv1.base, 'j-rel1.json', { projectId: 'ov1', scopeId: '2', task: 'Unrelated job', consumer: 'other', files: ['src/b.mjs'] });
  const enqOv1 = JSON.parse(runQueue(['enqueue', '--queue', fxOv1.controlDir, '--job', jOv1, '--request-id', 'ov1-1', '--json']).stdout);
  assert.equal(runQueue(['enqueue', '--queue', fxOv1.controlDir, '--job', jRel1, '--request-id', 'ov1-2', '--json']).status, 0);
  const popOv1 = JSON.parse(runQueue(['pop-burst', '--queue', fxOv1.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']).stdout);
  // Trigger real post-pack compact-prompt overflow in stageDotPack without bypassing SQLite schema!
  const dbOv1 = openQueueDb(fxOv1.controlDir);
  try {
    const row = dbOv1.prepare('SELECT payload_json FROM jobs WHERE job_id = ?').get(enqOv1.jobId);
    const mut = { ...JSON.parse(row.payload_json), task: 'X'.repeat(4200) };
    dbOv1.prepare('UPDATE jobs SET payload_json = ? WHERE job_id = ?').run(JSON.stringify(mut), enqOv1.jobId);
  } finally {
    dbOv1.close();
  }
  const stgOv1 = runQueue(['stage', '--queue', fxOv1.controlDir, '--attempt', popOv1.attemptId, '--rev', String(popOv1.rev), '--json']);
  assert.notEqual(stgOv1.status, 0);
  const dbOv1After = openQueueDb(fxOv1.controlDir, { readonly: true });
  try {
    assert.equal(dbOv1After.prepare('SELECT state FROM attempts WHERE attempt_id = ?').get(popOv1.attemptId).state, 'BLOCKED');
    assert.equal(dbOv1After.prepare('SELECT state FROM jobs WHERE job_id = ?').get(enqOv1.jobId).state, 'FAILED');
  } finally {
    dbOv1After.close();
  }
  const popNext1 = runQueue(['pop-burst', '--queue', fxOv1.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']);
  assert.equal(popNext1.status, 0, `Unrelated job must pop after 1-job overflow rollback: ${popNext1.stdout} ${popNext1.stderr}`);

  const fxOv2 = makeEnv('overflow-recovery-multi');
  assert.equal(runQueue(['init', '--control-dir', fxOv2.controlDir, '--repo', fxOv2.repo, '--local-out', fxOv2.localOut, '--json']).status, 0);
  const jOv2a = writeJob(fxOv2.base, 'j-ov2a.json', { projectId: 'ov2', scopeId: '1', task: 'Multi A', consumer: 'c', files: ['src/a.mjs'] });
  const jOv2b = writeJob(fxOv2.base, 'j-ov2b.json', { projectId: 'ov2', scopeId: '2', task: 'Multi B', consumer: 'c', files: ['src/b.mjs'] });
  const enqOv2a = JSON.parse(runQueue(['enqueue', '--queue', fxOv2.controlDir, '--job', jOv2a, '--request-id', 'ov2-1', '--json']).stdout);
  const enqOv2b = JSON.parse(runQueue(['enqueue', '--queue', fxOv2.controlDir, '--job', jOv2b, '--request-id', 'ov2-2', '--json']).stdout);
  const popOv2 = JSON.parse(runQueue(['pop-burst', '--queue', fxOv2.controlDir, '--max-slots', '2', '--executor', 'dot', '--json']).stdout);
  assert.equal(popOv2.slices.length, 2);
  const dbOv2 = openQueueDb(fxOv2.controlDir);
  try {
    const row = dbOv2.prepare('SELECT payload_json FROM jobs WHERE job_id = ?').get(enqOv2a.jobId);
    const mut = { ...JSON.parse(row.payload_json), task: 'Y'.repeat(4200) };
    dbOv2.prepare('UPDATE jobs SET payload_json = ? WHERE job_id = ?').run(JSON.stringify(mut), enqOv2a.jobId);
  } finally {
    dbOv2.close();
  }
  const stgOv2 = runQueue(['stage', '--queue', fxOv2.controlDir, '--attempt', popOv2.attemptId, '--rev', String(popOv2.rev), '--json']);
  assert.notEqual(stgOv2.status, 0);
  const dbOv2After = openQueueDb(fxOv2.controlDir, { readonly: true });
  try {
    assert.equal(dbOv2After.prepare('SELECT state FROM attempts WHERE attempt_id = ?').get(popOv2.attemptId).state, 'CANCELLED');
    assert.equal(dbOv2After.prepare('SELECT state FROM jobs WHERE job_id = ?').get(enqOv2a.jobId).state, 'QUEUED');
    assert.equal(dbOv2After.prepare('SELECT state FROM jobs WHERE job_id = ?').get(enqOv2b.jobId).state, 'QUEUED');
  } finally {
    dbOv2After.close();
  }
  const jUnrel2 = writeJob(fxOv2.base, 'j-unrel2.json', { projectId: 'ov2', scopeId: '3', task: 'Unrelated C', consumer: 'other', files: ['src/c.mjs'], tier: 0 });
  assert.equal(runQueue(['enqueue', '--queue', fxOv2.controlDir, '--job', jUnrel2, '--request-id', 'ov2-3', '--json']).status, 0);
  const popNext2 = runQueue(['pop-burst', '--queue', fxOv2.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']);
  assert.equal(popNext2.status, 0, `Unrelated job must pop after multi-job overflow rollback: ${popNext2.stdout} ${popNext2.stderr}`);

  // withImmediateTx does NOT retry application errors whose message contains "blocked"
  const txDb = openQueueDb(fxRace.controlDir);
  let calls = 0;
  try {
    assert.throws(() => withImmediateTx(txDb, () => { calls += 1; throw new Error('operation blocked by policy'); }), /operation blocked by policy/);
  } finally {
    txDb.close();
  }
  assert.equal(calls, 1);
});

test('DOT-08/SHIM-01 regressions: stage --stage-dir enforces strict disjointness & exports clean Dot-readable dir; receipt --slice-digests-file works cmd-safely', () => {
  const fx = makeEnv('dot08-stage-dir-and-digests-file');
  const needlePath = path.join(fx.base, 'witness.jsonl');
  writeFileSync(needlePath, `${JSON.stringify({ id: 'H1', in: 'secret-witness-payload-value-xyz' })}\n`, 'utf8');
  assert.equal(
    runQueue(['init', '--control-dir', fx.controlDir, '--repo', fx.repo, '--local-out', fx.localOut, '--needle-file', needlePath, '--json']).status,
    0,
  );

  const j1 = writeJob(fx.base, 'j-s1.json', { projectId: 'd8', scopeId: '1', task: 'Slice A', consumer: 'alice', files: ['src/a.mjs'] });
  const j2 = writeJob(fx.base, 'j-s2.json', { projectId: 'd8', scopeId: '2', task: 'Slice B', consumer: 'alice', files: ['src/b.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', j1, '--request-id', 'd8-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', j2, '--request-id', 'd8-2', '--json']).status, 0);
  const pop = JSON.parse(runQueue(['pop-burst', '--queue', fx.controlDir, '--max-slots', '2', '--executor', 'dot', '--json']).stdout);
  assert.equal(pop.slices.length, 2);

  // Refusals: --stage-dir overlapping controlDir, repo, localOut, or non-empty dir must fail exit 2 without deleting user files!
  const nonEmptyStage = path.join(fx.base, 'non-empty-stage');
  mkdirSync(nonEmptyStage, { recursive: true });
  const sentinelFile = path.join(nonEmptyStage, 'keep-me.txt');
  writeFileSync(sentinelFile, 'must survive\n', 'utf8');
  for (const [label, badDir, expectedReason] of [
    ['inside-control', path.join(fx.controlDir, 'exported-bad'), /stage-dir-overlaps-control/],
    ['inside-repo', path.join(fx.repo, 'staged-bad'), /stage-dir-overlaps-repo/],
    ['inside-local-out', path.join(fx.localOut, 'staged-bad'), /stage-dir-overlaps-local-out/],
    ['non-empty', nonEmptyStage, /stage-dir-not-empty/],
  ]) {
    const badStg = runQueue(['stage', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(pop.rev), '--stage-dir', badDir, '--json']);
    assert.equal(badStg.status, 2, `${label}: ${badStg.stderr}`);
    assert.match(badStg.stderr, expectedReason, label);
  }
  assert.equal(readFileSync(sentinelFile, 'utf8'), 'must survive\n', 'Refused non-empty --stage-dir must preserve existing files');

  // Disjoint --stage-dir succeeds and exports ONLY manifest + packs + prompt (zero sqlite, policy, receipts, witness-receipt, or needle files)!
  const disjointStage = path.join(fx.base, 'disjoint-stage');
  const okStg = runQueue(['stage', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(pop.rev), '--stage-dir', disjointStage, '--json']);
  assert.equal(okStg.status, 0, okStg.stderr);
  const stgJson = JSON.parse(okStg.stdout);
  const canonicalRealpath = realpathSync.native || realpathSync;
  assert.equal(canonicalRealpath(stgJson.stageDir), canonicalRealpath(disjointStage));
  const exportedEntries = readdirSync(disjointStage);
  assert.ok(exportedEntries.some((f) => f.endsWith('-manifest.json')), `Missing manifest in ${JSON.stringify(exportedEntries)}`);
  assert.ok(exportedEntries.some((f) => f.includes('-pack-')), `Missing packs in ${JSON.stringify(exportedEntries)}`);
  assert.equal(exportedEntries.some((f) => /sqlite|policy|receipt|witness/i.test(f)), false, `Forbidden control file in stageDir: ${JSON.stringify(exportedEntries)}`);
  const dbCheck = openQueueDb(fx.controlDir, { readonly: true });
  try {
    const attRow = dbCheck.prepare('SELECT manifest_sha256, manifest_path FROM attempts WHERE attempt_id = ?').get(pop.attemptId);
    assert.equal(attRow.manifest_sha256, stgJson.manifestSha256);
    assert.equal(createHash('sha256').update(readFileSync(stgJson.manifestPath)).digest('hex'), attRow.manifest_sha256);
  } finally {
    dbCheck.close();
  }
  const promptText = readFileSync(stgJson.promptPath, 'utf8');
  assert.ok(promptText.includes(stgJson.manifestPath), 'Prompt must reference disjoint stageDir manifest path');

  // Permit + accept + record batch_valid via --slice-digests-file!
  const perm = JSON.parse(runQueue(['permit', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(stgJson.rev), '--request-id', 'p-d8', '--json']).stdout);
  const acc = JSON.parse(runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'accepted', '--rev', String(perm.rev), '--request-id', 'acc-d8', '--json']).stdout);

  const digestsFile = path.join(fx.base, 'slice-digests.json');
  writeFileSync(digestsFile, JSON.stringify({ 'slice-1.md': '1'.repeat(64), 'slice-2.md': '2'.repeat(64) }), 'utf8');

  // Mutual exclusion: combining --slice-digests and --slice-digests-file must fail exit 1.
  const bothRes = runQueue([
    'receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid',
    '--rev', String(acc.rev), '--request-id', 'bv-both',
    '--slice-digests', JSON.stringify({ 'slice-1.md': '1'.repeat(64), 'slice-2.md': '2'.repeat(64) }),
    '--slice-digests-file', digestsFile, '--json',
  ]);
  assert.equal(bothRes.status, 1, bothRes.stderr);

  // Duplicate keys in --slice-digests-file must fail closed exit 2.
  const dupFile = path.join(fx.base, 'dup-digests.json');
  writeFileSync(dupFile, `{"slice-1.md":"${'1'.repeat(64)}","slice-1.md":"${'2'.repeat(64)}"}`, 'utf8');
  const dupRes = runQueue([
    'receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid',
    '--rev', String(acc.rev), '--request-id', 'bv-dup', '--slice-digests-file', dupFile, '--json',
  ]);
  assert.equal(dupRes.status, 2, dupRes.stderr);

  // Valid --slice-digests-file succeeds exit 0 with explicit --manual-reconcile!
  const bvRes = runQueue([
    'receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid',
    '--rev', String(acc.rev), '--request-id', 'bv-file-ok', '--slice-digests-file', digestsFile, '--manual-reconcile', '--json',
  ]);
  assert.equal(bvRes.status, 0, bvRes.stderr);
  assert.equal(JSON.parse(bvRes.stdout).resultState, 'BATCH_VALID');
});

test('Wave-2 regressions (M2-S1-P1-01, P1-06, P1-07, P2-03): prompt_sha256 persisted, openQueueDb checks policy_binding, batch_valid verifies trusted dot-watch receipt & verified copy, and requestedModel propagates', async () => {
  const fx = makeEnv('w2-queue');
  assert.equal(runQueue(['init', '--control-dir', fx.controlDir, '--repo', fx.repo, '--local-out', fx.localOut, '--json']).status, 0);

  // [M2-S1-P2-03 & M2-S1-P1-01] requestedModel propagates into manifest + compact prompt; prompt_sha256/prompt_bytes persisted in SQLite at SEALED.
  const jModel = writeJob(fx.base, 'j-model.json', {
    projectId: 'w2',
    scopeId: 'm1',
    task: 'Audit src/a.mjs with requested model',
    consumer: 'owner-w2',
    model: 'gpt-6.3-astra',
    effort: 'max',
    files: ['src/a.mjs'],
  });
  assert.equal(runQueue(['enqueue', '--queue', fx.controlDir, '--job', jModel, '--request-id', 'w2-enq-1', '--json']).status, 0);
  const pop = JSON.parse(runQueue(['pop-burst', '--queue', fx.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']).stdout);
  const stg = JSON.parse(runQueue(['stage', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(pop.rev), '--json']).stdout);
  assert.equal(stg.ok, true);
  assert.match(stg.promptSha256, /^[0-9a-f]{64}$/);
  assert.equal(stg.promptBytes, readFileSync(stg.promptPath).length);
  const manifestObj = JSON.parse(readFileSync(stg.manifestPath, 'utf8'));
  assert.equal(manifestObj.requestedModel, 'gpt-6.3-astra');
  assert.match(readFileSync(stg.promptPath, 'utf8'), /gpt-6\.3-astra/);

  const dbCheck = openQueueDb(fx.controlDir, { readonly: true });
  try {
    const row = dbCheck.prepare('SELECT prompt_sha256, prompt_bytes FROM attempts WHERE attempt_id = ?').get(pop.attemptId);
    assert.equal(row.prompt_sha256, stg.promptSha256);
    assert.equal(Number(row.prompt_bytes), stg.promptBytes);
  } finally {
    dbCheck.close();
  }

  // [M2-S1-P1-07] batch_valid without --manual-reconcile refuses missing/forged/mismatched receipts & tampered verified copies, and succeeds with real dot-watch receipt!
  const perm = JSON.parse(runQueue(['permit', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--rev', String(stg.rev), '--request-id', 'w2-perm-1', '--json']).stdout);
  const acc = JSON.parse(runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'accepted', '--rev', String(perm.rev), '--request-id', 'w2-acc-1', '--json']).stdout);

  const m0 = manifestObj.files[0];
  const validReport = `checked: ${m0.rel}\nnot checked: none\nSee \`${m0.rel}:1\` (sha256=${m0.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const reportSha = createHash('sha256').update(Buffer.from(validReport, 'utf8')).digest('hex');

  // 1) Missing batch-receipt.json -> exit 2 missing-batch-receipt!
  const missingRecRes = runQueue([
    'receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid',
    '--rev', String(acc.rev), '--request-id', 'w2-bv-miss', '--sha256', reportSha, '--json',
  ]);
  assert.equal(missingRecRes.status, 2, missingRecRes.stdout + missingRecRes.stderr);
  assert.match(missingRecRes.stderr, /missing-batch-receipt/);

  // 2) Run real dot-watch to generate trusted batch-receipt.json & verified-copies/<attemptId>/slice-1.md.
  mkdirSync(pop.sinkDir, { recursive: true });
  writeFileSync(path.join(pop.sinkDir, 'slice-1.md'), validReport, 'utf8');
  const attReceiptDir = path.join(fx.controlDir, 'receipts', pop.attemptId);
  const attVerifiedDir = path.join(fx.controlDir, 'verified-copies', pop.attemptId);
  const watchRes = await watchDotBurst({
    manifestPath: stg.manifestPath,
    expectedManifestSha256: stg.manifestSha256,
    reportDir: pop.sinkDir,
    receiptDir: attReceiptDir,
    verifiedDir: attVerifiedDir,
    rootDir: fx.repo,
    scanMs: 25,
    settleMs: 50,
    allowShortSettle: true,
    timeoutSec: 5,
  });
  assert.equal(watchRes.exitCode, 0, JSON.stringify(watchRes));

  // 3) Receipt outside controlDir/receipts/<attemptId>/ MUST be refused (untrusted-batch-receipt)!
  const rogueReceipt = path.join(fx.base, 'rogue-batch-receipt.json');
  writeFileSync(rogueReceipt, readFileSync(path.join(attReceiptDir, 'batch-receipt.json')), 'utf8');
  const rogueRes = runQueue([
    'receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid',
    '--rev', String(acc.rev), '--request-id', 'w2-bv-rogue', '--sha256', reportSha, '--receipt-file', rogueReceipt, '--json',
  ]);
  assert.equal(rogueRes.status, 2, rogueRes.stdout + rogueRes.stderr);
  assert.match(rogueRes.stderr, /untrusted-batch-receipt/);

  // 4) Wrong manifestSha256 in batch-receipt.json MUST be refused (receipt-manifest-mismatch)!
  const realReceiptPath = path.join(attReceiptDir, 'batch-receipt.json');
  const origReceiptRaw = readFileSync(realReceiptPath, 'utf8');
  const forgedReceipt = { ...JSON.parse(origReceiptRaw), manifestSha256: 'f'.repeat(64) };
  writeFileSync(realReceiptPath, JSON.stringify(forgedReceipt, null, 2), 'utf8');
  const forgedRes = runQueue([
    'receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid',
    '--rev', String(acc.rev), '--request-id', 'w2-bv-forged', '--sha256', reportSha, '--json',
  ]);
  assert.equal(forgedRes.status, 2, forgedRes.stdout + forgedRes.stderr);
  assert.match(forgedRes.stderr, /receipt-manifest-mismatch/);
  writeFileSync(realReceiptPath, origReceiptRaw, 'utf8');

  // 5) Genuine dot-watch batch-receipt.json + verified copy SUCCEEDS exit 0 WITHOUT --manual-reconcile!
  const verifiedBv = runQueue([
    'receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid',
    '--rev', String(acc.rev), '--request-id', 'w2-bv-real-ok', '--sha256', reportSha, '--json',
  ]);
  assert.equal(verifiedBv.status, 0, verifiedBv.stdout + verifiedBv.stderr);
  assert.equal(JSON.parse(verifiedBv.stdout).resultState, 'BATCH_VALID');

  // [M2-S1-P1-06] Tampering policy_binding in SQLite (swapped DB / policy.json mismatch) fails closed on EVERY open (readonly status AND normal openQueueDb)!
  const dbTamper = openQueueDb(fx.controlDir);
  try {
    dbTamper.prepare('UPDATE policy_binding SET policy_sha256 = ? WHERE id = 1').run('0'.repeat(64));
  } finally {
    dbTamper.close();
  }
  const stMismatch = runQueue(['status', '--queue', fx.controlDir, '--json']);
  assert.equal(stMismatch.status, 2, stMismatch.stdout + stMismatch.stderr);
  assert.match(stMismatch.stderr, /policy-binding-mismatch/);
  assert.throws(
    () => openQueueDb(fx.controlDir),
    (err) => err.reason === 'policy-binding-mismatch',
  );
});

test('Wave-3 regressions (Q-05, Q-01, Q-04, D-09): heal-v2 Witness Firewall enforced on all tiers, terminal stage errors release RESERVED, permit enforces pause & TTL & atomic in-flight cap', () => {
  // 1) [Q-05] heal-v2 at default tier=1 (and tier=2) MUST require witnessFirewallReceipt + policy --needle-file at enqueue, stage, and permit!
  const fxNoNeedle = makeEnv('w3-q05-no-needle');
  assert.equal(runQueue(['init', '--control-dir', fxNoNeedle.controlDir, '--repo', fxNoNeedle.repo, '--local-out', fxNoNeedle.localOut, '--json']).status, 0);
  const healTier1NoReceipt = writeJob(fxNoNeedle.base, 'j-heal-t1-nr.json', {
    tier: 1,
    contract: 'heal-v2',
    task: 'Heal slot at tier 1',
    consumer: 'doctor',
    files: ['src/a.mjs'],
    expectedOutput: 'pilot__r1.md',
  });
  const nrRes = runQueue(['enqueue', '--queue', fxNoNeedle.controlDir, '--job', healTier1NoReceipt, '--request-id', 'q05-nr', '--json']);
  assert.equal(nrRes.status, 2, nrRes.stdout + nrRes.stderr);
  assert.match(nrRes.stderr, /missing-witness-firewall-receipt/);

  const needleFile = path.join(fxNoNeedle.base, 'needles.jsonl');
  writeFileSync(needleFile, `${JSON.stringify({ id: 'N1', encoding: 'utf8', in: 'secret-witness-q05-never-leak' })}\n`, 'utf8');
  const preStg = stageDotPack({
    files: [path.join(fxNoNeedle.repo, 'src', 'a.mjs')],
    root: fxNoNeedle.repo,
    contract: 'heal-v2',
    needleFiles: [needleFile],
    out: path.join(fxNoNeedle.base, 'pre-stg'),
  });
  const healTier1NoPolicy = writeJob(fxNoNeedle.base, 'j-heal-t1-np.json', {
    tier: 1,
    contract: 'heal-v2',
    task: 'Heal slot tier 1 without policy needle',
    consumer: 'doctor',
    files: ['src/a.mjs'],
    expectedOutput: 'pilot__r1.md',
    witnessFirewallReceipt: preStg.witnessFirewallReceipt,
  });
  const npRes = runQueue(['enqueue', '--queue', fxNoNeedle.controlDir, '--job', healTier1NoPolicy, '--request-id', 'q05-np', '--json']);
  assert.equal(npRes.status, 2, npRes.stdout + npRes.stderr);
  assert.match(npRes.stderr, /missing-policy-needle-files/);

  // With policy --needle-file: tier=1 heal-v2 stages cleanly, AND nulling witness_receipt_json in DB is refused at permit!
  const fxHealOk = makeEnv('w3-q05-with-needle');
  assert.equal(runQueue(['init', '--control-dir', fxHealOk.controlDir, '--repo', fxHealOk.repo, '--local-out', fxHealOk.localOut, '--needle-file', needleFile, '--json']).status, 0);
  const preStgOk = stageDotPack({
    files: [path.join(fxHealOk.repo, 'src', 'a.mjs')],
    root: fxHealOk.repo,
    contract: 'heal-v2',
    needleFiles: [needleFile],
    out: path.join(fxHealOk.base, 'pre-stg-ok'),
  });
  const healTier1Ok = writeJob(fxHealOk.base, 'j-heal-t1-ok.json', {
    tier: 1,
    contract: 'heal-v2',
    task: 'Heal slot tier 1 valid',
    consumer: 'doctor',
    files: ['src/a.mjs'],
    expectedOutput: 'pilot__r1.md',
    witnessFirewallReceipt: preStgOk.witnessFirewallReceipt,
  });
  assert.equal(runQueue(['enqueue', '--queue', fxHealOk.controlDir, '--job', healTier1Ok, '--request-id', 'q05-ok', '--json']).status, 0);
  const popHeal = JSON.parse(runQueue(['pop-burst', '--queue', fxHealOk.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']).stdout);
  const stgHeal = JSON.parse(runQueue(['stage', '--queue', fxHealOk.controlDir, '--attempt', popHeal.attemptId, '--rev', String(popHeal.rev), '--json']).stdout);
  assert.equal(stgHeal.ok, true);
  const dbHeal = openQueueDb(fxHealOk.controlDir);
  try {
    dbHeal.prepare('UPDATE attempts SET witness_receipt_json = NULL WHERE attempt_id = ?').run(popHeal.attemptId);
  } finally {
    dbHeal.close();
  }
  const permTamperedHeal = runQueue(['permit', '--queue', fxHealOk.controlDir, '--attempt', popHeal.attemptId, '--rev', String(stgHeal.rev), '--request-id', 'q05-perm-bad', '--json']);
  assert.equal(permTamperedHeal.status, 2, permTamperedHeal.stdout + permTamperedHeal.stderr);
  assert.match(permTamperedHeal.stderr, /witness-receipt-unverified/);

  // 2) [Q-01] Terminal stage failure (caller-sha256-mismatch) atomically releases RESERVED instead of stranding!
  const fxQ01 = makeEnv('w3-q01-release');
  assert.equal(runQueue(['init', '--control-dir', fxQ01.controlDir, '--repo', fxQ01.repo, '--local-out', fxQ01.localOut, '--json']).status, 0);
  const jBadHash = writeJob(fxQ01.base, 'j-bad-hash.json', {
    task: 'Audit with wrong pinned sha',
    consumer: 'owner-q01',
    files: [{ rel: 'src/a.mjs', sha256: '0'.repeat(64) }],
  });
  assert.equal(runQueue(['enqueue', '--queue', fxQ01.controlDir, '--job', jBadHash, '--request-id', 'q01-enq', '--json']).status, 0);
  const popQ01 = JSON.parse(runQueue(['pop-burst', '--queue', fxQ01.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']).stdout);
  const stgQ01 = runQueue(['stage', '--queue', fxQ01.controlDir, '--attempt', popQ01.attemptId, '--rev', String(popQ01.rev), '--json']);
  assert.equal(stgQ01.status, 2, stgQ01.stdout + stgQ01.stderr);
  assert.match(stgQ01.stderr, /caller-sha256-mismatch/);
  const dbQ01 = openQueueDb(fxQ01.controlDir, { readonly: true });
  try {
    assert.equal(dbQ01.prepare('SELECT state FROM attempts WHERE attempt_id = ?').get(popQ01.attemptId).state, 'BLOCKED');
    assert.equal(dbQ01.prepare('SELECT state FROM jobs WHERE job_id = ?').get(popQ01.slices[0].jobId).state, 'FAILED');
  } finally {
    dbQ01.close();
  }

  // 3) [Q-04 & D-09] permitAttempt enforces meta.paused, job TTL expiry, and atomic in-flight cap (ignoring peer SEALED attempts)!
  const fxQ04 = makeEnv('w3-q04-d09');
  assert.equal(runQueue(['init', '--control-dir', fxQ04.controlDir, '--repo', fxQ04.repo, '--local-out', fxQ04.localOut, '--json']).status, 0);
  const baseNow = 1_800_000_000_000;
  const jA = writeJob(fxQ04.base, 'j-a.json', {
    projectId: 'p', scopeId: 'a', task: 'Job A', consumer: 'c', allowedExecutor: 'codex', files: ['src/a.mjs'], ttlSec: 120,
  });
  const jB = writeJob(fxQ04.base, 'j-b.json', {
    projectId: 'p', scopeId: 'b', task: 'Job B', consumer: 'c', allowedExecutor: 'codex', files: ['src/b.mjs'], ttlSec: 120,
  });
  assert.equal(runQueue(['enqueue', '--queue', fxQ04.controlDir, '--job', jA, '--request-id', 'q04-a', '--now-ms', String(baseNow), '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxQ04.controlDir, '--job', jB, '--request-id', 'q04-b', '--now-ms', String(baseNow), '--json']).status, 0);
  const popA = JSON.parse(runQueue(['pop-burst', '--queue', fxQ04.controlDir, '--max-slots', '1', '--executor', 'codex', '--now-ms', String(baseNow), '--json']).stdout);
  const popB = JSON.parse(runQueue(['pop-burst', '--queue', fxQ04.controlDir, '--max-slots', '2', '--executor', 'codex', '--now-ms', String(baseNow), '--json']).stdout);
  const stgA = JSON.parse(runQueue(['stage', '--queue', fxQ04.controlDir, '--attempt', popA.attemptId, '--rev', String(popA.rev), '--now-ms', String(baseNow), '--json']).stdout);
  const stgB = JSON.parse(runQueue(['stage', '--queue', fxQ04.controlDir, '--attempt', popB.attemptId, '--rev', String(popB.rev), '--now-ms', String(baseNow), '--json']).stdout);

  // Pause queue -> permit on SEALED attempt A returns exit 6 QUEUE_PAUSED (never commits SEND_INTENT)!
  const stInit = JSON.parse(runQueue(['status', '--queue', fxQ04.controlDir, '--json']).stdout);
  const pauseRes = JSON.parse(runQueue(['pause', '--queue', fxQ04.controlDir, '--reason', 'maintenance', '--rev', String(stInit.rev), '--json']).stdout);
  const permPaused = runQueue(['permit', '--queue', fxQ04.controlDir, '--attempt', popA.attemptId, '--rev', String(stgA.rev), '--request-id', 'q04-perm-a', '--now-ms', String(baseNow + 10_000), '--json']);
  assert.equal(permPaused.status, 6, permPaused.stdout + permPaused.stderr);
  assert.equal(JSON.parse(permPaused.stdout).reason, 'QUEUE_PAUSED');
  assert.equal(JSON.parse(permPaused.stdout).sendAllowed, false);

  // Resume queue -> expired nowMs (> baseNow + 120s) atomically cancels expired attempt A (exit 6 ATTEMPT_EXPIRED, A-#13)!
  assert.equal(runQueue(['resume', '--queue', fxQ04.controlDir, '--rev', String(pauseRes.rev), '--json']).status, 0);
  const permExpired = runQueue(['permit', '--queue', fxQ04.controlDir, '--attempt', popA.attemptId, '--rev', String(stgA.rev), '--request-id', 'q04-perm-a-exp', '--now-ms', String(baseNow + 200_000), '--json']);
  assert.equal(permExpired.status, 6, permExpired.stdout + permExpired.stderr);
  const permExpJson = JSON.parse(permExpired.stdout);
  assert.equal(permExpJson.reason, 'ATTEMPT_EXPIRED');
  assert.equal(permExpJson.state, 'CANCELLED');

  // Enqueue a fresh job C so two fresh SEALED attempts (B and C) test cap=1 non-deadlock & active cap enforcement!
  const jC = writeJob(fxQ04.base, 'j-c.json', {
    projectId: 'p', scopeId: 'c', task: 'Job C', consumer: 'c', allowedExecutor: 'codex', files: ['src/a.mjs'], ttlSec: 120,
  });
  assert.equal(runQueue(['enqueue', '--queue', fxQ04.controlDir, '--job', jC, '--request-id', 'q04-c', '--now-ms', String(baseNow), '--json']).status, 0);
  const popC = JSON.parse(runQueue(['pop-burst', '--queue', fxQ04.controlDir, '--max-slots', '2', '--executor', 'codex', '--now-ms', String(baseNow), '--json']).stdout);
  const stgC = JSON.parse(runQueue(['stage', '--queue', fxQ04.controlDir, '--attempt', popC.attemptId, '--rev', String(popC.rev), '--now-ms', String(baseNow), '--json']).stdout);

  // Within TTL with maxActiveExecutorSlices=1: peer C is SEALED (NOT active), so B succeeds! Then C sees B in SEND_INTENT -> exit 6 QUOTA_BAND_CAP!
  const permBOk = permitAttempt({
    controlDir: fxQ04.controlDir,
    attemptId: popB.attemptId,
    rev: stgB.rev,
    requestId: 'q04-perm-b-ok',
    maxActiveExecutorSlices: 1,
    nowMs: baseNow + 10_000,
  });
  assert.equal(permBOk.exitCode, 0, JSON.stringify(permBOk));
  assert.equal(permBOk.payload.sendAllowed, true);

  const permCCapped = permitAttempt({
    controlDir: fxQ04.controlDir,
    attemptId: popC.attemptId,
    rev: stgC.rev,
    requestId: 'q04-perm-c-cap',
    maxActiveExecutorSlices: 1,
    nowMs: baseNow + 10_000,
  });
  assert.equal(permCCapped.exitCode, 6, JSON.stringify(permCCapped));
  assert.equal(permCCapped.payload.reason, 'QUOTA_BAND_CAP');
  assert.equal(permCCapped.payload.activeCount, 1);
});

test('Wave-4 regressions (DOT-P1-6, A-#12, A-#13, SB-P2-3, SB-P2-4): width-aware permit cap, non-destructive --stage-dir race, pre-send TTL sweep preserving siblings & UNKNOWN_DELIVERY, no poison loop, and strict receipt gates', () => {
  // 1) DOT-P1-6: 2-slice attempt MUST be refused under maxActiveExecutorSlices=1 and admitted under cap=2!
  const fxCap = makeEnv('w4-dot-p1-6');
  assert.equal(runQueue(['init', '--control-dir', fxCap.controlDir, '--repo', fxCap.repo, '--local-out', fxCap.localOut, '--json']).status, 0);
  const j1 = writeJob(fxCap.base, 'j1.json', { projectId: 'p', scopeId: 's1', task: 'Slice 1', consumer: 'c', files: ['src/a.mjs'] });
  const j2 = writeJob(fxCap.base, 'j2.json', { projectId: 'p', scopeId: 's2', task: 'Slice 2', consumer: 'c', files: ['src/b.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fxCap.controlDir, '--job', j1, '--request-id', 'p16-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxCap.controlDir, '--job', j2, '--request-id', 'p16-2', '--json']).status, 0);
  const pop2 = JSON.parse(runQueue(['pop-burst', '--queue', fxCap.controlDir, '--max-slots', '2', '--executor', 'dot', '--json']).stdout);
  assert.equal(pop2.slices.length, 2);
  const stg2 = JSON.parse(runQueue(['stage', '--queue', fxCap.controlDir, '--attempt', pop2.attemptId, '--rev', String(pop2.rev), '--json']).stdout);
  const cap1 = permitAttempt({ controlDir: fxCap.controlDir, attemptId: pop2.attemptId, rev: stg2.rev, requestId: 'p16-cap1', maxActiveExecutorSlices: 1 });
  assert.equal(cap1.exitCode, 6, JSON.stringify(cap1));
  assert.equal(cap1.payload.reason, 'QUOTA_BAND_CAP');
  assert.equal(cap1.payload.attemptSliceCount, 2);
  const cap2 = permitAttempt({ controlDir: fxCap.controlDir, attemptId: pop2.attemptId, rev: stg2.rev, requestId: 'p16-cap2', maxActiveExecutorSlices: 2 });
  assert.equal(cap2.exitCode, 0, JSON.stringify(cap2));
  assert.equal(cap2.payload.sendAllowed, true);

  // 2) A-#12: Concurrent/second attempt targeting an already-staged --stage-dir fails cleanly WITHOUT deleting winner's files!
  const fxDir = makeEnv('w4-a12-stagedir');
  assert.equal(runQueue(['init', '--control-dir', fxDir.controlDir, '--repo', fxDir.repo, '--local-out', fxDir.localOut, '--json']).status, 0);
  const ja = writeJob(fxDir.base, 'ja.json', { projectId: 'p', scopeId: 'a', task: 'A', consumer: 'c', allowedExecutor: 'codex', files: ['src/a.mjs'] });
  const jb = writeJob(fxDir.base, 'jb.json', { projectId: 'p', scopeId: 'b', task: 'B', consumer: 'c', allowedExecutor: 'codex', files: ['src/b.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fxDir.controlDir, '--job', ja, '--request-id', 'a12-a', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxDir.controlDir, '--job', jb, '--request-id', 'a12-b', '--json']).status, 0);
  const pA = JSON.parse(runQueue(['pop-burst', '--queue', fxDir.controlDir, '--max-slots', '1', '--executor', 'codex', '--json']).stdout);
  const pB = JSON.parse(runQueue(['pop-burst', '--queue', fxDir.controlDir, '--max-slots', '2', '--executor', 'codex', '--json']).stdout);
  const sharedStageDir = path.join(fxDir.base, 'shared-stage');
  const sA = runQueue(['stage', '--queue', fxDir.controlDir, '--attempt', pA.attemptId, '--rev', String(pA.rev), '--stage-dir', sharedStageDir, '--json']);
  assert.equal(sA.status, 0, sA.stdout + sA.stderr);
  const sAJson = JSON.parse(sA.stdout);
  const winnerManifestBefore = readFileSync(sAJson.manifestPath, 'utf8');
  const sB = runQueue(['stage', '--queue', fxDir.controlDir, '--attempt', pB.attemptId, '--rev', String(pB.rev), '--stage-dir', sharedStageDir, '--json']);
  assert.equal(sB.status, 2, sB.stdout + sB.stderr);
  assert.equal(readFileSync(sAJson.manifestPath, 'utf8'), winnerManifestBefore, 'Winner staged manifest MUST remain byte-identical');

  // 3) A-#13: Expired SEALED Dot attempt with 1 expired job + 1 healthy sibling is auto-swept on pop-burst (healthy sibling returns to QUEUED without refreshing expires_at)!
  const fxExp = makeEnv('w4-a13-expiry');
  assert.equal(runQueue(['init', '--control-dir', fxExp.controlDir, '--repo', fxExp.repo, '--local-out', fxExp.localOut, '--json']).status, 0);
  const t0 = 1_850_000_000_000;
  const jShort = writeJob(fxExp.base, 'j-short.json', { projectId: 'p', scopeId: 'short', task: 'Short TTL', consumer: 'c', files: ['src/a.mjs'], ttlSec: 60 });
  const jLong = writeJob(fxExp.base, 'j-long.json', { projectId: 'p', scopeId: 'long', task: 'Long TTL', consumer: 'c', files: ['src/b.mjs'], ttlSec: 3600 });
  assert.equal(runQueue(['enqueue', '--queue', fxExp.controlDir, '--job', jShort, '--request-id', 'exp-s', '--now-ms', String(t0), '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxExp.controlDir, '--job', jLong, '--request-id', 'exp-l', '--now-ms', String(t0), '--json']).status, 0);
  const popBoth = JSON.parse(runQueue(['pop-burst', '--queue', fxExp.controlDir, '--max-slots', '2', '--executor', 'dot', '--now-ms', String(t0), '--json']).stdout);
  assert.equal(popBoth.slices.length, 2);
  assert.equal(runQueue(['stage', '--queue', fxExp.controlDir, '--attempt', popBoth.attemptId, '--rev', String(popBoth.rev), '--now-ms', String(t0), '--json']).status, 0);

  // Advance clock past jShort TTL (t0 + 120s) but well before jLong TTL: pop-burst sweeps expired attempt and pops jLong cleanly!
  const popAfter = JSON.parse(runQueue(['pop-burst', '--queue', fxExp.controlDir, '--max-slots', '2', '--executor', 'dot', '--now-ms', String(t0 + 120_000), '--json']).stdout);
  assert.equal(popAfter.ok, true, JSON.stringify(popAfter));
  assert.equal(popAfter.slices.length, 1);
  assert.notEqual(popAfter.attemptId, popBoth.attemptId);
  const dbExp = openQueueDb(fxExp.controlDir, { readonly: true });
  try {
    assert.equal(dbExp.prepare('SELECT state FROM attempts WHERE attempt_id = ?').get(popBoth.attemptId).state, 'CANCELLED');
    const longRow = dbExp.prepare('SELECT state, expires_at FROM jobs WHERE job_id = ?').get(popAfter.slices[0].jobId);
    assert.equal(longRow.expires_at, t0 + 3600_000, 'Requeued sibling expires_at must NOT be refreshed');
  } finally {
    dbExp.close();
  }

  // 4) SB-P2-3: Deterministic content/hash failure on a 2-slice burst marks BLOCKED/FAILED (zero poison requeue loop)!
  const fxPoison = makeEnv('w4-poison-stop');
  assert.equal(runQueue(['init', '--control-dir', fxPoison.controlDir, '--repo', fxPoison.repo, '--local-out', fxPoison.localOut, '--json']).status, 0);
  const jp1 = writeJob(fxPoison.base, 'jp1.json', { projectId: 'p', scopeId: 'p1', task: 'Bad sha', consumer: 'c', files: [{ rel: 'src/a.mjs', sha256: 'f'.repeat(64) }] });
  const jp2 = writeJob(fxPoison.base, 'jp2.json', { projectId: 'p', scopeId: 'p2', task: 'Sibling', consumer: 'c', files: ['src/b.mjs'] });
  assert.equal(runQueue(['enqueue', '--queue', fxPoison.controlDir, '--job', jp1, '--request-id', 'p-1', '--json']).status, 0);
  assert.equal(runQueue(['enqueue', '--queue', fxPoison.controlDir, '--job', jp2, '--request-id', 'p-2', '--json']).status, 0);
  const popP = JSON.parse(runQueue(['pop-burst', '--queue', fxPoison.controlDir, '--max-slots', '2', '--executor', 'dot', '--json']).stdout);
  const stgP = runQueue(['stage', '--queue', fxPoison.controlDir, '--attempt', popP.attemptId, '--rev', String(popP.rev), '--json']);
  assert.equal(stgP.status, 2);
  const dbP = openQueueDb(fxPoison.controlDir, { readonly: true });
  try {
    assert.equal(dbP.prepare('SELECT state FROM attempts WHERE attempt_id = ?').get(popP.attemptId).state, 'BLOCKED');
    const failedCount = dbP.prepare("SELECT COUNT(*) AS cnt FROM jobs WHERE state = 'FAILED'").get().cnt;
    assert.equal(failedCount, 2, 'Deterministic stage refusal must mark jobs FAILED instead of poison-requeueing');
  } finally {
    dbP.close();
  }

  // 5) U-09: Swapping needle file content (preserving identical needleCount=1!) after stage MUST fail permitAttempt (witness-receipt-unverified)!
  const fxU09 = makeEnv('w4b-u09-policy-bind');
  const u09Needles = path.join(fxU09.base, 'needles.jsonl');
  writeFileSync(u09Needles, `${JSON.stringify({ id: 'W1', encoding: 'utf8', in: 'needle-original-111111' })}\n`, 'utf8');
  assert.equal(runQueue(['init', '--control-dir', fxU09.controlDir, '--repo', fxU09.repo, '--local-out', fxU09.localOut, '--needle-file', u09Needles, '--json']).status, 0);
  const preU09 = stageDotPack({
    files: [path.join(fxU09.repo, 'src', 'a.mjs')],
    root: fxU09.repo,
    contract: 'heal-v2',
    needleFiles: [u09Needles],
    out: path.join(fxU09.base, 'pre-u09'),
  });
  const jU09 = writeJob(fxU09.base, 'j-u09.json', {
    projectId: 'p', scopeId: 'u09', tier: 1, contract: 'heal-v2', task: 'Heal u09', consumer: 'doctor',
    files: ['src/a.mjs'], expectedOutput: 'pilot__u09.md', witnessFirewallReceipt: preU09.witnessFirewallReceipt,
  });
  assert.equal(runQueue(['enqueue', '--queue', fxU09.controlDir, '--job', jU09, '--request-id', 'u09-enq', '--json']).status, 0);
  const popU09 = JSON.parse(runQueue(['pop-burst', '--queue', fxU09.controlDir, '--max-slots', '1', '--executor', 'dot', '--json']).stdout);
  const stgU09 = JSON.parse(runQueue(['stage', '--queue', fxU09.controlDir, '--attempt', popU09.attemptId, '--rev', String(popU09.rev), '--json']).stdout);
  assert.equal(stgU09.ok, true);
  // Now mutate the needle file with a DIFFERENT needle of identical count (1) -> permit MUST fail closed!
  writeFileSync(u09Needles, `${JSON.stringify({ id: 'W2', encoding: 'utf8', in: 'needle-replaced-222222' })}\n`, 'utf8');
  const permU09Bad = runQueue(['permit', '--queue', fxU09.controlDir, '--attempt', popU09.attemptId, '--rev', String(stgU09.rev), '--request-id', 'u09-perm-bad', '--json']);
  assert.equal(permU09Bad.status, 2, permU09Bad.stdout + permU09Bad.stderr);
  assert.match(permU09Bad.stderr, /witness-receipt-unverified/);

  // 6) U-11: cleanupOwnedStageArtifacts MUST skip items with null dev/ino AND abort before unlinking if parent dir identity mismatched!
  const u11Base = path.join(scratchRoot, 'w4b-u11-cleanup');
  const dirA = path.join(u11Base, 'dir-a');
  const dirB = path.join(u11Base, 'dir-b');
  mkdirSync(dirA, { recursive: true });
  mkdirSync(dirB, { recursive: true });
  const fileNullId = path.join(dirA, 'keep-null.txt');
  writeFileSync(fileNullId, 'do-not-delete\n', 'utf8');
  const dirAStat = lstatSync(dirA, { bigint: true });
  const resNull = cleanupOwnedStageArtifacts(dirA, { dev: dirAStat.dev, ino: dirAStat.ino }, [{ path: fileNullId, dev: null, ino: null }]);
  assert.equal(resNull.unlinked, 0, 'Items with null dev/ino MUST never be unlinked');
  assert.equal(existsSync(fileNullId), true);

  const fileInReplaced = path.join(dirB, 'keep-replaced.txt');
  writeFileSync(fileInReplaced, 'winner-file\n', 'utf8');
  const fileBStat = lstatSync(fileInReplaced, { bigint: true });
  // Pass dirA's (dev, ino) while targeting dirB -> parent dir mismatch MUST abort BEFORE unlinking child!
  const resMismatch = cleanupOwnedStageArtifacts(
    dirB,
    { dev: dirAStat.dev, ino: dirAStat.ino },
    [{ path: fileInReplaced, dev: fileBStat.dev.toString(), ino: fileBStat.ino.toString() }],
  );
  assert.equal(resMismatch.unlinked, 0, 'Mismatched parent stageOutDir identity MUST abort before unlinking any child');
  assert.equal(existsSync(fileInReplaced), true);
});
