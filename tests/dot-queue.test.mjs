// START_MODULE_CONTRACT
// PURPOSE: Automated unit, concurrency, and adversarial tests for scripts/dot-queue.mjs (SQLite WAL queue & decision store).
// SCOPE: Control-plane OS defaults (XDG/macOS/Windows) & legacy migration guard, read-only DB opener (never auto-creates), policySha256 tamper rejection, strict enqueue schema/projection/full-payload secret screening, manifest-bound Witness Firewall Layer 3 receipts, requiredWidth enforcement, per-job multi-slice file isolation, concurrent 2-process pop-burst race, UNKNOWN_DELIVERY replay refusal (sendAllowed=false, exit 5), per-slice batch_valid digests, consumer-owned ack without COALESCE fabrication, cancel refusal on FINISHED attempts, and per-command CLI flag validation.
// DEPENDS: node:test, node:assert/strict, node:child_process, node:fs, node:os, node:path, ../scripts/dot-queue.mjs, ../scripts/stage-dot-pack.mjs.
// LINKS: ../scripts/dot-queue.mjs; ../scripts/stage-dot-pack.mjs.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { after } from 'node:test';
import { fileURLToPath } from 'node:url';

import { computeDedupKey, defaultControlDirForRepo, loadPolicy, openQueueDb, withImmediateTx } from '../scripts/dot-queue.mjs';
import { stageDotPack } from '../scripts/stage-dot-pack.mjs';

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
  const bvOk = runQueue(['receipt', '--queue', fx.controlDir, '--attempt', pop.attemptId, '--event', 'batch_valid', '--slice-digests', digestsReversedJson, '--rev', String(unkJson.rev), '--request-id', 'bv-ok', '--json']);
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
  const bvDc1 = JSON.parse(runQueue(['receipt', '--queue', fxConsumers.controlDir, '--attempt', dc1.attemptId, '--event', 'batch_valid', '--slice-digests', JSON.stringify([{ output: dc1.slices[0].expectedOutput, sha256: shaDc1 }]), '--rev', String(accDc1.rev), '--request-id', 'dc-bv1', '--json']).stdout);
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
  const earlyBv = JSON.parse(runQueue(['receipt', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--event', 'batch_valid', '--sha256', 'd'.repeat(64), '--rev', String(earlySr.rev), '--request-id', 'bv-sm-1', '--json']).stdout);
  assert.equal(earlyBv.resultState, 'BATCH_VALID');
  const replayAfterBv = JSON.parse(runQueue(['permit', '--queue', fxSingleMode.controlDir, '--attempt', popDir.attemptId, '--rev', String(stgDir.rev), '--request-id', 'p-sm-1', '--json']).stdout);
  assert.equal(replayAfterBv.sendAllowed, false);
  assert.equal(replayAfterBv.resultState, 'BATCH_VALID');

  // Two large-task jobs (~1,500 B each) do NOT coalesce into an >4,096 B compact prompt — pop-burst selects 1 slice cleanly and stages exit 0!
  const fxPromptBudget = makeEnv('prompt-budget');
  assert.equal(runQueue(['init', '--control-dir', fxPromptBudget.controlDir, '--repo', fxPromptBudget.repo, '--local-out', fxPromptBudget.localOut, '--json']).status, 0);
  const bigTask = 'Audit boundary conditions carefully. '.repeat(35);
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
