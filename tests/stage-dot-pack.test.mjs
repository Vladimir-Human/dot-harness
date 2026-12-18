// START_MODULE_CONTRACT
// PURPOSE: Automated unit, CLI, and adversarial tests for scripts/stage-dot-pack.mjs and scripts/install-skill.mjs.
// SCOPE: Secret refusal & redaction, blocked-filename vs content-secret distinction, binary/special/invalid-UTF-8/symlink/cycle gates, bom-strip transform, sharding, physical pack SHAs, 6-mode prompt consistency, --out disjointness in all modes, git diff & immutable --git-tree with strict cat-file --batch parser, 3-layer Witness Firewall & manifest-bound witness receipt, non-destructive --clip handling, and copy-safe install-skill.
// DEPENDS: node:test, node:assert/strict, node:child_process, node:crypto, node:fs, node:os, node:path, ../scripts/stage-dot-pack.mjs, ../scripts/install-skill.mjs.
// LINKS: ../scripts/stage-dot-pack.mjs; ../scripts/install-skill.mjs; ../bin/dot-harness.mjs.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { after } from 'node:test';
import { fileURLToPath } from 'node:url';

import { installSkill } from '../scripts/install-skill.mjs';
import {
  END_OF_REPORT_MARKER,
  MAX_COMPACT_PROMPT_BYTES,
  MODE_EFFORT_POLICY,
  VALID_MODES,
  estimateTokens,
  extractContinuousDiffHunkViews,
  parseArgs as parseStageArgs,
  parseGitCatFileBatch,
  shardFiles,
  stageDotPack,
} from '../scripts/stage-dot-pack.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const STAGE_CLI = path.join(REPO_ROOT, 'scripts', 'stage-dot-pack.mjs');
const HARNESS_BIN = path.join(REPO_ROOT, 'bin', 'dot-harness.mjs');
const NULL_DEV = process.platform === 'win32' ? 'NUL' : '/dev/null';

const scratchRoot = mkdtempSync(path.join(os.tmpdir(), 'dot-harness-stage-test-'));
after(() => rmSync(scratchRoot, { recursive: true, force: true }));

function runStage(args, { cwd = scratchRoot, env = process.env } = {}) {
  return spawnSync(process.execPath, [STAGE_CLI, ...args], {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    env,
  });
}

function gitIsolated(repoDir, args) {
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: NULL_DEV,
    GIT_CONFIG_SYSTEM: NULL_DEV,
    GIT_TERMINAL_PROMPT: '0',
    GIT_NO_LAZY_FETCH: '1',
  };
  for (const k of [
    'GIT_DIR',
    'GIT_WORK_TREE',
    'GIT_INDEX_FILE',
    'GIT_OBJECT_DIRECTORY',
    'GIT_ALTERNATE_OBJECT_DIRECTORIES',
    'GIT_COMMON_DIR',
  ]) {
    delete env[k];
  }
  return execFileSync('git', [
    '-C', repoDir,
    '-c', 'commit.gpgsign=false',
    '-c', `core.hooksPath=${NULL_DEV}`,
    '-c', 'user.email=test@example.com',
    '-c', 'user.name=Test',
    ...args,
  ], {
    encoding: 'utf8',
    windowsHide: true,
    env,
  });
}

function sha256(text) {
  return createHash('sha256').update(text.replace(/\r\n?/g, '\n'), 'utf8').digest('hex');
}

test('refuses secret literals with exit 2 and zero echo, supports --redact, and allows clean function-call assignments', () => {
  const dir = path.join(scratchRoot, 'secrets-fixture');
  mkdirSync(dir, { recursive: true });

  const skSecret = ['sk', 'proj', 'TestSecretValue0123456789ABCDEF'].join('-');
  const pemHeader = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('');
  const pemFooter = ['-----END ', 'RSA PRIVATE KEY-----'].join('');
  const pemBody = 'MIIEowIBAAKCAQEA7vFAKEKEYBODY9876543210';
  const uuidCred = ['12345678-1234-1234-1234-1234567890ab', 'abcdef01234567890123'].join(':');

  const cases = [
    { name: 'sk-token.js', secret: skSecret, content: `export const key = "${skSecret}";\n` },
    { name: 'pem-inline.txt', secret: pemBody, content: `${pemHeader}\n${pemBody}\n${pemFooter}\n` },
    { name: 'uuid-cred.txt', secret: uuidCred, content: `API_CRED=${uuidCred}\n` },
    { name: 'openai-env.txt', secret: 'super_secret_openai_val_9988', content: 'OPENAI_API_KEY=super_secret_openai_val_9988\n' },
  ];

  for (const tc of cases) {
    const filePath = path.join(dir, tc.name);
    const outDir = path.join(scratchRoot, `out-sec-${tc.name}`);
    writeFileSync(filePath, tc.content, 'utf8');

    const res = runStage(['--files', filePath, '--out', outDir]);
    assert.equal(res.status, 2, `Expected exit 2 for ${tc.name}, got ${res.status}: ${res.stderr}`);
    assert.equal(`${res.stdout}\n${res.stderr}`.includes(tc.secret), false, `Secret leaked for ${tc.name}`);
    assert.equal(JSON.parse(res.stderr).reason, 'secret-detected');
    assert.equal(existsSync(path.join(outDir, 'pack-1.txt')), false);
  }

  // Clean file with function-call token generation MUST stage cleanly without false positives!
  const cleanCode = path.join(dir, 'clean-calls.mjs');
  writeFileSync(cleanCode, [
    "import { randomBytes } from 'node:crypto';",
    "export const ownerToken = randomBytes(16).toString('hex');",
    'export const cfg = { token: generate_token() };',
    'export const session_token = run_security_http_probes(8080);',
  ].join('\n'), 'utf8');
  const cleanOut = path.join(scratchRoot, 'out-clean-calls');
  const cleanRes = runStage(['--files', cleanCode, '--out', cleanOut]);
  assert.equal(cleanRes.status, 0, `Clean code tripped false positive: ${cleanRes.stderr}`);

  // --redact scrubs secret file cleanly and records transform including redacted.
  const redOut = path.join(scratchRoot, 'out-redacted');
  const redRes = runStage(['--files', path.join(dir, 'sk-token.js'), '--redact', '--out', redOut]);
  assert.equal(redRes.status, 0, redRes.stderr);
  const redManifest = JSON.parse(readFileSync(JSON.parse(redRes.stdout).manifestPath, 'utf8'));
  assert.equal(redManifest.files[0].redacted, true);
  assert.match(redManifest.files[0].transform, /redacted/);
  assert.equal(readFileSync(path.join(redOut, 'pack-1.txt'), 'utf8').includes(skSecret), false);
});

test('distinguishes blocked-filename from secret-detected, blocks binary/invalid-UTF-8/symlink escapes, and records bom-strip transform', () => {
  const dir = path.join(scratchRoot, 'blocked-fixture');
  mkdirSync(dir, { recursive: true });

  for (const name of ['.env', '.env.local', 'auth.json', 'settings.json', 'mcp_config.json', 'tls.key']) {
    const fp = path.join(dir, name);
    writeFileSync(fp, 'harmless-canary-body\n', 'utf8');
    const res = runStage(['--files', fp, '--out', path.join(scratchRoot, `out-blk-${name}`)]);
    assert.equal(res.status, 2, `Expected exit 2 for ${name}`);
    const errJson = JSON.parse(res.stderr);
    assert.equal(errJson.reason, 'blocked-filename', `Expected blocked-filename for ${name}, got ${errJson.reason}`);
    assert.ok(errJson.policyRule, `Expected policyRule for ${name}`);
    assert.equal(res.stderr.includes('harmless-canary-body'), false);
  }

  // Binary null-byte and invalid UTF-8 files refused exit 2.
  const binFile = path.join(dir, 'payload.txt');
  writeFileSync(binFile, Buffer.from([0x68, 0x65, 0x00, 0x6c]));
  assert.equal(runStage(['--files', binFile, '--out', path.join(scratchRoot, 'out-bin')]).status, 2);

  const badUtf8 = path.join(dir, 'bad-utf8.txt');
  writeFileSync(badUtf8, Buffer.from([0x61, 0xff, 0xfe, 0x0a]));
  assert.equal(runStage(['--files', badUtf8, '--out', path.join(scratchRoot, 'out-badutf8')]).status, 2);

  // UTF-8 BOM + CRLF records explicit bom-strip+lf-norm transform and exact raw vs packed SHA-256!
  const bomCrlfRaw = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('export const x = 1;\r\n', 'utf8')]);
  const bomFile = path.join(dir, 'bom-crlf.js');
  writeFileSync(bomFile, bomCrlfRaw);
  const bomOut = path.join(scratchRoot, 'out-bom');
  const bomRes = stageDotPack({ files: [bomFile], out: bomOut });
  const bomEntry = bomRes.manifest.files[0];
  assert.equal(bomEntry.transform, 'bom-strip+lf-norm');
  assert.equal(bomEntry.rawSha256, createHash('sha256').update(bomCrlfRaw).digest('hex'));
  assert.equal(bomEntry.packedSha256, createHash('sha256').update('export const x = 1;\n', 'utf8').digest('hex'));
  assert.match(readFileSync(path.join(bomOut, 'pack-1.txt'), 'utf8'), /1 \| export const x = 1;/);

  // BOM + LF records bom-strip and exact raw vs packed SHA-256!
  const bomLfRaw = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('export const y = 2;\n', 'utf8')]);
  const bomLfFile = path.join(dir, 'bom-lf.js');
  writeFileSync(bomLfFile, bomLfRaw);
  const bomLfOut = path.join(scratchRoot, 'out-bom-lf');
  const bomLfRes = stageDotPack({ files: [bomLfFile], out: bomLfOut });
  const bomLfEntry = bomLfRes.manifest.files[0];
  assert.equal(bomLfEntry.transform, 'bom-strip');
  assert.equal(bomLfEntry.rawSha256, createHash('sha256').update(bomLfRaw).digest('hex'));
  assert.equal(bomLfEntry.packedSha256, createHash('sha256').update('export const y = 2;\n', 'utf8').digest('hex'));
  assert.match(readFileSync(path.join(bomLfOut, 'pack-1.txt'), 'utf8'), /1 \| export const y = 2;/);

  // Symlink / junction escape refused exit 2.
  const rootDir = path.join(scratchRoot, 'esc-root');
  const outSide = path.join(scratchRoot, 'esc-outside');
  mkdirSync(rootDir, { recursive: true });
  mkdirSync(outSide, { recursive: true });
  writeFileSync(path.join(rootDir, 'ok.mjs'), 'export const a = 1;\n', 'utf8');
  writeFileSync(path.join(outSide, 'secret.txt'), 'OUTSIDE_CANARY\n', 'utf8');
  symlinkSync(outSide, path.join(rootDir, 'linked'), process.platform === 'win32' ? 'junction' : 'dir');
  const escRes = runStage(['--files', rootDir, '--out', path.join(scratchRoot, 'out-esc')]);
  assert.equal(escRes.status, 2);
  assert.equal(escRes.stderr.includes('OUTSIDE_CANARY'), false);
});

test('enforces --out disjointness from source roots in all modes, validates CLI flags, and keeps full/compact mode effort consistent', () => {
  const proj = path.join(scratchRoot, 'proj-modes');
  mkdirSync(path.join(proj, 'src'), { recursive: true });
  writeFileSync(path.join(proj, 'src', 'a.mjs'), 'export const a = 1;\nexport const a2 = 2;\n', 'utf8');
  writeFileSync(path.join(proj, 'src', 'b.mjs'), 'export const b = 3;\nexport const b2 = 4;\n', 'utf8');

  // --out inside staged directory MUST be refused even in default cloud-chat mode!
  const overlapOut = runStage(['--files', proj, '--out', path.join(proj, 'nested-pack')]);
  assert.equal(overlapOut.status, 2, `Expected exit 2 for --out overlapping target root, got ${overlapOut.status}`);
  assert.equal(JSON.parse(overlapOut.stderr).reason, 'out-overlaps-target-root');

  // --paths without --git-tree MUST fail closed with exit 1 BEFORE touching disk!
  const badPaths = runStage(['--files', proj, '--paths', 'src/a.mjs', '--out', path.join(scratchRoot, 'out-badpaths')]);
  assert.equal(badPaths.status, 1);
  assert.match(badPaths.stderr, /--paths can only be used together with --git-tree/i);

  // Missing scalar flag operand (e.g. --base --out foo) MUST fail with exit 1!
  assert.throws(() => parseStageArgs(['--diff', proj, '--base', '--out', 'x']), /requires a non-flag value/);
  assert.throws(() => parseStageArgs(['--files', proj, '--deny-glob', ',,,']), /requires at least one non-empty glob/);

  // Independent 6-mode contract fixture (avoids tautological self-reference to exported VALID_MODES / MODE_EFFORT_POLICY).
  const expectedModeEfforts = {
    direct: 'standard',
    light: 'low',
    deep: 'high',
    persistent: 'high',
    sharded: 'max',
    ultra: 'max',
  };
  assert.deepEqual([...VALID_MODES].sort(), Object.keys(expectedModeEfforts).sort());
  assert.equal(END_OF_REPORT_MARKER, '<!-- END_OF_REPORT -->');
  assert.equal(MAX_COMPACT_PROMPT_BYTES, 4096);

  for (const [mode, expectedEffort] of Object.entries(expectedModeEfforts)) {
    assert.equal(MODE_EFFORT_POLICY[mode].effort, expectedEffort);
    const fullRes = stageDotPack({
      files: [path.join(proj, 'src', 'a.mjs'), path.join(proj, 'src', 'b.mjs')],
      root: proj,
      mode,
      slices: (mode === 'sharded' || mode === 'ultra') ? 2 : 1,
      task: `Audit ${mode}`,
      exitCriterion: mode === 'persistent' ? 'all tests pass' : '',
      out: path.join(scratchRoot, `out-full-${mode}`),
    });
    const compactRes = stageDotPack({
      files: [path.join(proj, 'src', 'a.mjs'), path.join(proj, 'src', 'b.mjs')],
      root: proj,
      mode,
      slices: (mode === 'sharded' || mode === 'ultra') ? 2 : 1,
      compactPrompt: true,
      task: `Audit ${mode}`,
      exitCriterion: mode === 'persistent' ? 'all tests pass' : '',
      out: path.join(scratchRoot, `out-compact-${mode}`),
    });
    const fullPrompt = readFileSync(fullRes.promptPath, 'utf8');
    const compactPrompt = readFileSync(compactRes.promptPath, 'utf8');
    assert.ok(Buffer.byteLength(compactPrompt, 'utf8') <= 4096);
    assert.ok(fullPrompt.includes('<!-- END_OF_REPORT -->'));
    assert.ok(compactPrompt.includes('<!-- END_OF_REPORT -->'));
    assert.ok(fullPrompt.includes(`effort \`${expectedEffort}\``), `full ${mode} missing effort ${expectedEffort}`);
    assert.ok(compactPrompt.includes(`effort \`${expectedEffort}\``), `compact ${mode} missing effort ${expectedEffort}`);
    assert.equal(fullPrompt.includes('local bridge'), false);
    assert.equal(compactPrompt.includes('local bridge'), false);
    // Physical pack SHA-256 must match exact raw bytes on disk (no line-ending normalization).
    for (const pk of fullRes.manifest.packs) {
      assert.match(pk.sha256, /^[0-9a-f]{64}$/);
      const diskSha = createHash('sha256').update(readFileSync(path.join(fullRes.outDir, pk.file))).digest('hex');
      assert.equal(pk.sha256, diskSha);
    }
  }

  // Explicit --effort override updates both prompt and manifest.effort!
  const overrideRes = stageDotPack({
    files: [path.join(proj, 'src', 'a.mjs')],
    root: proj,
    mode: 'deep',
    effort: 'max',
    task: 'Deep max override',
    out: path.join(scratchRoot, 'out-effort-max'),
  });
  assert.equal(overrideRes.manifest.effort, 'max');
  assert.ok(readFileSync(overrideRes.promptPath, 'utf8').includes('effort `max`'));
  const effortCli = runStage([
    '--files', path.join(proj, 'src', 'a.mjs'),
    '--root', proj,
    '--mode', 'deep',
    '--effort', 'low',
    '--out', path.join(scratchRoot, 'out-effort-cli'),
  ]);
  assert.equal(effortCli.status, 0, effortCli.stderr);
  assert.equal(JSON.parse(effortCli.stdout).effort, 'low');
});

test('supports --diff and --git-tree with GPG-isolated git, strict cat-file --batch validation, and Witness Firewall receipt', () => {
  const repo = path.join(scratchRoot, 'git-repo');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  gitIsolated(repo, ['init', '-b', 'main']);
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 1;\n', 'utf8');
  writeFileSync(path.join(repo, 'src', 'b.mjs'), 'export const b = 2;\n', 'utf8');
  gitIsolated(repo, ['add', '.']);
  gitIsolated(repo, ['commit', '-m', 'initial']);
  const headOid = gitIsolated(repo, ['rev-parse', 'HEAD']).trim();

  // Modify a.mjs and add untracked c.mjs
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 10;\n', 'utf8');
  writeFileSync(path.join(repo, 'src', 'c.mjs'), 'export const c = 3;\n', 'utf8');

  const diffRes = stageDotPack({
    diff: repo,
    out: path.join(scratchRoot, 'out-diff'),
  });
  const diffRels = diffRes.manifest.files.map((f) => f.rel);
  assert.ok(diffRels.includes('src/a.mjs'));
  assert.ok(diffRels.includes('src/c.mjs'));
  assert.ok(diffRels.includes('__git_diff__.patch'));

  // --git-tree reads immutable HEAD snapshot (committed bytes a = 1, NOT live a = 10; unfiltered tree also excludes untracked c.mjs!).
  const committedABytes = 'export const a = 1;\n';
  const committedASha = createHash('sha256').update(committedABytes, 'utf8').digest('hex');
  const needlePath = path.join(scratchRoot, 'witness-needles.jsonl');
  const canaryNeedle = ['WITNESS', 'CANARY', 'TOKEN', '445566'].join('_');
  writeFileSync(needlePath, `${JSON.stringify({ input_utf8: canaryNeedle })}\n`, 'utf8');

  const treeRes = stageDotPack({
    gitTree: headOid,
    gitRepo: repo,
    paths: ['src/a.mjs'],
    needleFiles: [needlePath],
    out: path.join(scratchRoot, 'out-gittree'),
  });
  assert.deepEqual(treeRes.manifest.files.map((f) => f.rel), ['src/a.mjs']);
  assert.equal(treeRes.manifest.files[0].sha256, committedASha, 'git-tree must stage committed bytes, not live worktree edits');
  const treePackText = readFileSync(path.join(treeRes.outDir, 'pack-1.txt'), 'utf8');
  assert.match(treePackText, /1 \| export const a = 1;/);
  assert.equal(treePackText.includes('export const a = 10;'), false);

  // Unfiltered --git-tree stages committed a.mjs and b.mjs and excludes untracked c.mjs!
  const fullTreeRes = stageDotPack({
    gitTree: headOid,
    gitRepo: repo,
    out: path.join(scratchRoot, 'out-gittree-full'),
  });
  assert.deepEqual(fullTreeRes.manifest.files.map((f) => f.rel).sort(), ['src/a.mjs', 'src/b.mjs']);
  assert.equal(fullTreeRes.manifest.files.find((f) => f.rel === 'src/a.mjs').sha256, committedASha);

  // Independent digest oracle for manifest-bound witnessFirewallReceipt on disk!
  const diskManifestSha = createHash('sha256').update(readFileSync(treeRes.manifestPath)).digest('hex');
  assert.match(diskManifestSha, /^[0-9a-f]{64}$/);
  assert.equal(treeRes.manifestSha256, diskManifestSha);
  assert.ok(treeRes.witnessFirewallReceipt, 'Must emit manifest-bound witnessFirewallReceipt when --needle-file is set');
  assert.equal(treeRes.witnessFirewallReceipt.verified, true);
  assert.equal(treeRes.witnessFirewallReceipt.manifestSha256, diskManifestSha);
  assert.equal(treeRes.witnessFirewallReceipt.needleCount, 5);
  assert.equal(treeRes.witnessFirewallReceipt.needleFileCount, 1);
  assert.equal(existsSync(treeRes.witnessReceiptPath), true);
  const diskReceipt = JSON.parse(readFileSync(treeRes.witnessReceiptPath, 'utf8'));
  assert.equal(diskReceipt.verified, true);
  assert.equal(diskReceipt.manifestSha256, diskManifestSha);
  assert.equal(diskReceipt.needleCount, 5);
  assert.equal(diskReceipt.needleFileCount, 1);

  // Strict parseGitCatFileBatch rejects mismatched OID, wrong type, missing trailing LF, and trailing garbage!
  const goodOid = 'a'.repeat(40);
  const goodEntry = [{ rel: 'a.txt', oid: goodOid }];
  assert.equal(parseGitCatFileBatch(Buffer.from(`${goodOid} blob 3\nabc\n`), goodEntry)[0].buf.toString(), 'abc');
  assert.throws(() => parseGitCatFileBatch(Buffer.from(`${'b'.repeat(40)} blob 3\nabc\n`), goodEntry), /Unexpected git OID/);
  assert.throws(() => parseGitCatFileBatch(Buffer.from(`${goodOid} tree 3\nabc\n`), goodEntry), /Expected git blob/);
  assert.throws(() => parseGitCatFileBatch(Buffer.from(`${goodOid} blob 3\nabcX`), goodEntry), /Missing LF delimiter/);
  assert.throws(() => parseGitCatFileBatch(Buffer.from(`${goodOid} blob 3\nabc\nextra`), goodEntry), /Unexpected trailing bytes/);

  // Non-empty --out dir is refused (out-dir-not-empty) while empty existing --out is allowed.
  const nonEmptyOut = path.join(scratchRoot, 'non-empty-out');
  mkdirSync(nonEmptyOut, { recursive: true });
  writeFileSync(path.join(nonEmptyOut, 'stray.txt'), 'stale\n', 'utf8');
  assert.throws(
    () => stageDotPack({ files: [path.join(repo, 'src', 'b.mjs')], out: nonEmptyOut }),
    (err) => err.reason === 'out-dir-not-empty',
  );

  // Empty --needle-file is refused fail-closed (empty-needle-file).
  const emptyNeedle = path.join(scratchRoot, 'empty-needle.jsonl');
  writeFileSync(emptyNeedle, '\n   \n', 'utf8');
  assert.throws(
    () => stageDotPack({ files: [path.join(repo, 'src', 'b.mjs')], needleFiles: [emptyNeedle], out: path.join(scratchRoot, 'out-empty-needle') }),
    (err) => err.reason === 'empty-needle-file',
  );

  // D1: encoding: "hex" and encoding: "repeat" + pattern_hex witness needles decode to exact raw bytes and block leakage!
  const hexRepeatNeedles = path.join(scratchRoot, 'hex-repeat-needles.jsonl');
  const hexPayload = 'HEX_WITNESS_42';
  const hexEncoded = Buffer.from(hexPayload, 'utf8').toString('hex');
  const repEncoded = Buffer.from('AB', 'utf8').toString('hex');
  writeFileSync(
    hexRepeatNeedles,
    `${JSON.stringify({ encoding: 'hex', in: hexEncoded })}\n${JSON.stringify({ encoding: 'repeat', pattern_hex: repEncoded, count: 6 })}\n`,
    'utf8',
  );
  const leakHexFile = path.join(scratchRoot, 'leak-hex.js');
  writeFileSync(leakHexFile, `export const v = "${hexPayload}";\n`, 'utf8');
  assert.throws(
    () => stageDotPack({ files: [leakHexFile], needleFiles: [hexRepeatNeedles], out: path.join(scratchRoot, 'out-leak-hex') }),
    (err) => err.reason === 'witness-needle-detected',
  );
  const leakRepFile = path.join(scratchRoot, 'leak-rep.js');
  writeFileSync(leakRepFile, `export const r = "${'AB'.repeat(6)}";\n`, 'utf8');
  assert.throws(
    () => stageDotPack({ files: [leakRepFile], needleFiles: [hexRepeatNeedles], out: path.join(scratchRoot, 'out-leak-rep') }),
    (err) => err.reason === 'witness-needle-detected',
  );

  // D1: CLI --expected-output wires into manifest.delivery.expectedOutputs under local-disk and is refused under cloud-chat.
  const customSink = path.join(scratchRoot, 'custom-exp-sink');
  mkdirSync(customSink, { recursive: true });
  const expCli = runStage([
    '--files', path.join(repo, 'src', 'b.mjs'),
    '--root', repo,
    '--delivery', 'local-disk',
    '--local-out', customSink,
    '--expected-output', 'pilot-a__r1.md',
    '--out', path.join(scratchRoot, 'out-custom-exp'),
  ]);
  assert.equal(expCli.status, 0, expCli.stderr);
  const expManifest = JSON.parse(readFileSync(JSON.parse(expCli.stdout).manifestPath, 'utf8'));
  assert.deepEqual(expManifest.delivery.expectedOutputs, ['pilot-a__r1.md']);
  const expCloudCli = runStage([
    '--files', path.join(repo, 'src', 'b.mjs'),
    '--delivery', 'cloud-chat',
    '--expected-output', 'pilot-a__r1.md',
    '--out', path.join(scratchRoot, 'out-custom-exp-cloud'),
  ]);
  assert.equal(expCloudCli.status, 1);

  // Invalid explicit sliceFileAssignments refused cleanly before sharding.
  assert.throws(
    () => stageDotPack({ files: [path.join(repo, 'src', 'b.mjs')], sliceFileAssignments: [[]], out: path.join(scratchRoot, 'out-bad-assign') }),
    /sliceFileAssignments/i,
  );

  // Aggregate witness needle decoded-byte ceiling rejects abusive repeat expansions, and invalid repeat byte (>255) is refused!
  const hugeNeedle = path.join(scratchRoot, 'huge-needle.jsonl');
  writeFileSync(hugeNeedle, `${JSON.stringify({ repeat: { count: 500_000, str: 'A'.repeat(100) } })}\n`, 'utf8');
  assert.throws(
    () => stageDotPack({ files: [path.join(repo, 'src', 'b.mjs')], needleFiles: [hugeNeedle], out: path.join(scratchRoot, 'out-huge-needle') }),
    /exceeds.*byte ceiling/i,
  );
  const badByteNeedle = path.join(scratchRoot, 'bad-byte-needle.jsonl');
  writeFileSync(badByteNeedle, `${JSON.stringify({ repeat: { byte: 300, count: 4 } })}\n`, 'utf8');
  assert.throws(
    () => stageDotPack({ files: [path.join(repo, 'src', 'b.mjs')], needleFiles: [badByteNeedle], out: path.join(scratchRoot, 'out-bad-byte') }),
    (err) => err.reason === 'invalid-needle-record',
  );

  // Leading-double-dot directory name (..config/a.js) preserves relative path instead of dropping to basename!
  const dotdotRepo = path.join(scratchRoot, 'dotdot-repo');
  mkdirSync(path.join(dotdotRepo, '..config'), { recursive: true });
  writeFileSync(path.join(dotdotRepo, '..config', 'a.js'), 'export const cfg = 1;\n', 'utf8');
  const dotdotRes = stageDotPack({ files: [path.join(dotdotRepo, '..config', 'a.js')], root: dotdotRepo, out: path.join(scratchRoot, 'out-dotdot') });
  assert.deepEqual(dotdotRes.manifest.files.map((f) => f.rel), ['..config/a.js']);

  // NFC/NFD canonically equivalent expectedOutputs collide and are refused!
  const nfcSink = path.join(scratchRoot, 'nfc-sink');
  mkdirSync(nfcSink, { recursive: true });
  assert.throws(
    () => stageDotPack({
      files: [path.join(repo, 'src', 'a.mjs'), path.join(repo, 'src', 'b.mjs')],
      root: repo,
      mode: 'sharded',
      slices: 2,
      delivery: 'local-disk',
      localOut: nfcSink,
      expectedOutputs: ['caf\u00e9.md', 'cafe\u0301.md'],
      out: path.join(scratchRoot, 'out-nfc'),
    }),
    /Duplicate expectedOutput/i,
  );
});

test('non-destructive --clip handling, self-contained symlink invocation, oversized file splitting, and copy-safe install-skill', () => {
  const dir = path.join(scratchRoot, 'misc-fixture');
  mkdirSync(dir, { recursive: true });
  const sampleFile = path.join(dir, 'sample.mjs');
  writeFileSync(sampleFile, 'export const ping = "pong";\n', 'utf8');

  // 1. --clip failure returns staged artifact paths non-destructively (clipped: false + clipboardError).
  const clipFail = stageDotPack({
    files: [sampleFile],
    clip: true,
    out: path.join(scratchRoot, 'out-clip-fail'),
  }, {
    clipboardFn: () => { throw new Error('clipboard unavailable'); },
  });
  assert.equal(clipFail.clipped, false);
  assert.match(clipFail.clipboardError, /clipboard unavailable/i);
  assert.equal(existsSync(clipFail.promptPath), true);
  assert.equal(existsSync(clipFail.manifestPath), true);

  // Headless Linux clipboard skip returns staged files + actionable error message immediately.
  const headlessRes = stageDotPack({
    files: [sampleFile],
    clip: true,
    out: path.join(scratchRoot, 'out-clip-headless'),
  }, {
    clipboardPlatform: 'linux',
    clipboardEnv: {},
  });
  assert.equal(headlessRes.clipped, false);
  assert.match(headlessRes.clipboardError, /Headless Linux/i);
  assert.equal(existsSync(headlessRes.promptPath), true);

  // 2. Self-contained temp directory junction/symlink invocation tests isMainModule() using an explicit scratchRoot --out (never deleting untrusted paths)!
  const linkedScripts = path.join(scratchRoot, 'linked-repo');
  symlinkSync(REPO_ROOT, linkedScripts, process.platform === 'win32' ? 'junction' : 'dir');
  const linkedStage = path.join(linkedScripts, 'scripts', 'stage-dot-pack.mjs');
  const symExplicitOut = path.join(scratchRoot, 'out-symlink-smoke');
  const symCli = spawnSync(process.execPath, [linkedStage, '--files', sampleFile, '--task', 'Smoke symlink', '--out', symExplicitOut], {
    encoding: 'utf8',
    windowsHide: true,
  });
  assert.equal(symCli.status, 0, symCli.stderr);
  const symOut = JSON.parse(symCli.stdout);
  assert.equal(existsSync(symOut.manifestPath), true);
  assert.equal(
    (realpathSync.native || realpathSync)(symOut.outDir),
    (realpathSync.native || realpathSync)(symExplicitOut),
  );

  // 3. Oversized single file splits across packs cleanly, preserving EVERY line 1..120 without gaps/overlap and obeying byte/token ceilings!
  const hugeLineArr = Array.from({ length: 120 }, (_, i) => `export const line_${i + 1} = "${'x'.repeat(80)}";`);
  const hugeLines = hugeLineArr.join('\n');
  const hugeObj = {
    rel: 'src/huge.txt',
    content: hugeLines,
    lines: 120,
    bytes: Buffer.byteLength(hugeLines, 'utf8'),
    sha256: sha256(hugeLines),
    sha256Short: sha256(hugeLines).slice(0, 12),
    estTokens: estimateTokens(hugeLines),
    redacted: false,
  };
  const { packs: splitPacks } = shardFiles([hugeObj], { slices: 1, maxPackBytes: 6000, maxPackTokens: 1800 });
  assert.ok(splitPacks.length >= 2);
  const reconstructed = [];
  for (const pk of splitPacks) {
    assert.ok(pk.bytes <= 6000, `Pack ${pk.file} exceeded 6000 B: ${pk.bytes}`);
    assert.ok(pk.estTokens <= 1800, `Pack ${pk.file} exceeded 1800 tokens: ${pk.estTokens}`);
    for (const line of pk.content.split('\n')) {
      const lm = /^\s*(\d+) \| (.*)$/.exec(line);
      if (lm) reconstructed.push({ num: Number(lm[1]), text: lm[2] });
    }
  }
  assert.equal(reconstructed.length, 120, `Expected all 120 lines preserved across split packs, got ${reconstructed.length}`);
  for (let i = 0; i < 120; i += 1) {
    assert.equal(reconstructed[i].num, i + 1, `Gap or reorder at line ${i + 1}`);
    assert.equal(reconstructed[i].text, hugeLineArr[i], `Line ${i + 1} content altered during split`);
  }

  // 4. Copy-safe transactional install-skill: installs with ownership marker, refuses foreign dirs on --force/--uninstall, preflights --host all, supports flat-bundle layout, and uninstalls cleanly!
  const destDir = path.join(scratchRoot, 'installed-skill');
  const inst1 = installSkill({ dest: destDir });
  assert.equal(inst1.ok, true);
  assert.equal(existsSync(path.join(destDir, 'SKILL.md')), true);
  assert.equal(existsSync(path.join(destDir, '.dot-harness-install.json')), true);
  assert.equal(existsSync(path.join(destDir, 'lib', 'findings.mjs')), true);
  assert.equal(existsSync(path.join(destDir, 'scripts', 'stage-dot-pack.mjs')), true);
  assert.throws(() => installSkill({ dest: destDir }), /Target already exists/);
  const instForce = installSkill({ dest: destDir, force: true });
  assert.equal(instForce.ok, true);

  // Flat-bundle layout (installed copy with root SKILL.md) can install into another destination!
  const flatDest = path.join(scratchRoot, 'installed-from-flat');
  const instFlat = installSkill({ dest: flatDest, pkgRoot: destDir });
  assert.equal(instFlat.ok, true);
  assert.equal(existsSync(path.join(flatDest, '.dot-harness-install.json')), true);
  assert.equal(installSkill({ dest: flatDest, uninstall: true }).results[0].action, 'uninstalled');

  // Foreign directory containing an unrelated SKILL.md (no .dot-harness-install.json) MUST be refused by both --uninstall and --force!
  const foreignDir = path.join(scratchRoot, 'foreign-skill');
  mkdirSync(foreignDir, { recursive: true });
  writeFileSync(path.join(foreignDir, 'SKILL.md'), '# unrelated skill\n', 'utf8');
  assert.throws(() => installSkill({ dest: foreignDir, uninstall: true }), /not a dot-harness managed install/i);
  assert.throws(() => installSkill({ dest: foreignDir, force: true }), /foreign directory/i);
  assert.equal(existsSync(path.join(foreignDir, 'SKILL.md')), true);

  // --host all preflight refuses before mutating ANY host if one host already exists without --force!
  const multiHostCwd = path.join(scratchRoot, 'multi-host-preflight');
  mkdirSync(path.join(multiHostCwd, '.cursor', 'skills', 'dot-harness'), { recursive: true });
  assert.throws(() => installSkill({ host: 'all', scope: 'project', cwd: multiHostCwd }), /Target already exists/);
  assert.equal(existsSync(path.join(multiHostCwd, '.claude', 'skills', 'dot-harness')), false);

  // Symlinked outer workspace prefix (analogous to macOS /var -> /private/var) preserves exact relative paths for BOTH dir & file args!
  const realOuter = path.join(scratchRoot, 'real-outer-parent');
  const linkOuter = path.join(scratchRoot, 'link-outer-parent');
  mkdirSync(path.join(realOuter, 'repo', 'src'), { recursive: true });
  writeFileSync(path.join(realOuter, 'repo', 'src', 'a.mjs'), 'export const a = 1;\n', 'utf8');
  symlinkSync(realOuter, linkOuter, process.platform === 'win32' ? 'junction' : 'dir');
  const outerDirStage = stageDotPack({
    files: [path.join(linkOuter, 'repo')],
    root: path.join(linkOuter, 'repo'),
    out: path.join(scratchRoot, 'out-outer-dir'),
  });
  assert.deepEqual(outerDirStage.manifest.files.map((f) => f.rel), ['src/a.mjs']);
  const outerFileStage = stageDotPack({
    files: [path.join(linkOuter, 'repo', 'src', 'a.mjs')],
    root: path.join(linkOuter, 'repo'),
    out: path.join(scratchRoot, 'out-outer-file'),
  });
  assert.deepEqual(outerFileStage.manifest.files.map((f) => f.rel), ['src/a.mjs']);

  // --dest ~/... expands tilde against homedir before path validation!
  const fakeHome = path.join(scratchRoot, 'fake-home');
  mkdirSync(fakeHome, { recursive: true });
  const tildeRes = installSkill({ dest: '~/custom-dot-skill', homedir: fakeHome, cwd: scratchRoot, dryRun: true });
  assert.equal(tildeRes.ok, true);
  assert.equal(tildeRes.results[0].targetDir, path.join((realpathSync.native || realpathSync)(fakeHome), 'custom-dot-skill'));

  // Unmanaged extra file (notes.md) OR modified managed file inside an installed skill dir MUST block BOTH --uninstall and --force AND preserve exact user bytes!
  const notesPath = path.join(destDir, 'notes.md');
  const notesBuf = Buffer.from('user local notes — must survive refusal\n', 'utf8');
  writeFileSync(notesPath, notesBuf);
  assert.throws(() => installSkill({ dest: destDir, uninstall: true }), /unmanaged.*notes\.md/i);
  assert.equal(Buffer.compare(readFileSync(notesPath), notesBuf), 0, 'Rejected --uninstall must preserve exact unmanaged file bytes');
  assert.throws(() => installSkill({ dest: destDir, force: true }), /unmanaged.*notes\.md/i);
  assert.equal(Buffer.compare(readFileSync(notesPath), notesBuf), 0, 'Rejected --force must preserve exact unmanaged file bytes');
  rmSync(notesPath, { force: true });

  const skillMdPath = path.join(destDir, 'SKILL.md');
  const origSkillBuf = readFileSync(skillMdPath);
  const editedSkillBuf = Buffer.concat([origSkillBuf, Buffer.from('\n# local tweak — must survive refusal\n', 'utf8')]);
  writeFileSync(skillMdPath, editedSkillBuf);
  assert.throws(() => installSkill({ dest: destDir, uninstall: true }), /modified managed file.*SKILL\.md/i);
  assert.equal(Buffer.compare(readFileSync(skillMdPath), editedSkillBuf), 0, 'Rejected --uninstall must preserve exact modified SKILL.md bytes');
  assert.throws(() => installSkill({ dest: destDir, force: true }), /modified managed file.*SKILL\.md/i);
  assert.equal(Buffer.compare(readFileSync(skillMdPath), editedSkillBuf), 0, 'Rejected --force must preserve exact modified SKILL.md bytes');
  writeFileSync(skillMdPath, origSkillBuf);

  // Concurrent local edit saved AFTER preflight (during staging / before move) MUST abort and restore exact user bytes on BOTH --force and --uninstall!
  const concurrentNotePath = path.join(destDir, 'mid-stage-note.md');
  const concurrentBuf = Buffer.from('saved while staging ran\n', 'utf8');
  assert.throws(
    () => installSkill({
      dest: destDir,
      force: true,
      onBeforeMove: () => { writeFileSync(concurrentNotePath, concurrentBuf); },
    }),
    /changed during staging|unmanaged.*mid-stage-note\.md/i,
  );
  assert.equal(Buffer.compare(readFileSync(concurrentNotePath), concurrentBuf), 0, 'Concurrent local edit must survive aborted --force upgrade');
  rmSync(concurrentNotePath, { force: true });

  assert.throws(
    () => installSkill({
      dest: destDir,
      uninstall: true,
      onBeforeMove: () => { writeFileSync(concurrentNotePath, concurrentBuf); },
    }),
    /changed after preflight|unmanaged.*mid-stage-note\.md/i,
  );
  assert.equal(Buffer.compare(readFileSync(concurrentNotePath), concurrentBuf), 0, 'Concurrent local edit must survive aborted --uninstall');
  rmSync(concurrentNotePath, { force: true });

  // Directory named SKILL.md in a crafted package root MUST be refused (not treated as a regular file)!
  const badPkgRoot = path.join(scratchRoot, 'bad-pkg-skill-dir');
  mkdirSync(path.join(badPkgRoot, 'SKILL.md'), { recursive: true });
  assert.throws(
    () => installSkill({ dest: path.join(scratchRoot, 'bad-pkg-dest'), pkgRoot: badPkgRoot }),
    /SKILL\.md must be a regular file/i,
  );

  const uninst = installSkill({ dest: destDir, uninstall: true });
  assert.equal(uninst.results[0].action, 'uninstalled');
  assert.equal(existsSync(destDir), false);

  // Unified bin --version & install-skill --dry-run CLI smoke
  const verCli = spawnSync(process.execPath, [HARNESS_BIN, '--version'], { encoding: 'utf8', windowsHide: true });
  assert.equal(verCli.status, 0);
  assert.match(verCli.stdout, /dot-harness 0\.2\.0/);
  const dryCli = spawnSync(
    process.execPath,
    [HARNESS_BIN, 'install-skill', '--dest', path.join(scratchRoot, 'cli-dry-dest'), '--dry-run', '--json'],
    { encoding: 'utf8', windowsHide: true },
  );
  assert.equal(dryCli.status, 0, dryCli.stderr);
  assert.equal(JSON.parse(dryCli.stdout).results[0].action, 'would-install');
  assert.equal(existsSync(path.join(scratchRoot, 'cli-dry-dest')), false);
});

test('pub-w26 regressions: --root with --diff refusal, compact prompt --root/persistent stop rule, disjoint sliceFileAssignments, screening wording, blocked --needle-file names, and CLI help', () => {
  const repo = path.join(scratchRoot, 'w26-repo');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 1;\n', 'utf8');
  writeFileSync(path.join(repo, 'src', 'b.mjs'), 'export const b = 2;\n', 'utf8');
  gitIsolated(repo, ['init', '-b', 'main']);
  gitIsolated(repo, ['config', 'user.email', 'test@example.com']);
  gitIsolated(repo, ['config', 'user.name', 'Test User']);
  gitIsolated(repo, ['add', '.']);
  gitIsolated(repo, ['commit', '-m', 'init']);
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 10;\n', 'utf8');

  // [P1-3] Reject --root combined with --diff alone (exit 1 UsageError), while allowing --diff alone.
  const diffRootCli = runStage([
    '--diff', repo,
    '--root', repo,
    '--out', path.join(scratchRoot, 'out-diff-root-refused'),
  ]);
  assert.equal(diffRootCli.status, 1, diffRootCli.stdout + diffRootCli.stderr);
  assert.match(diffRootCli.stderr, /--root does not scope --diff/i);
  assert.equal(existsSync(path.join(scratchRoot, 'out-diff-root-refused')), false);

  const diffOnlyRes = stageDotPack({
    diff: repo,
    out: path.join(scratchRoot, 'out-diff-only-ok'),
  });
  assert.ok(diffOnlyRes.manifest.files.length >= 1);

  // [P1-5] Compact audit-findings-v2 prompts include --root <repo> in HOST WILL RUN and stay <= 4096 bytes.
  const sink = path.join(scratchRoot, 'w26-sink');
  mkdirSync(sink, { recursive: true });
  const compactLocal = stageDotPack({
    files: [path.join(repo, 'src', 'a.mjs')],
    root: repo,
    mode: 'sharded',
    slices: 1,
    delivery: 'local-disk',
    localOut: sink,
    compactPrompt: true,
    out: path.join(scratchRoot, 'out-compact-local'),
  });
  const compactLocalText = readFileSync(compactLocal.promptPath, 'utf8');
  assert.ok(Buffer.byteLength(compactLocalText, 'utf8') <= MAX_COMPACT_PROMPT_BYTES);
  assert.match(compactLocalText, /dot-triage --report-dir <local-out> --manifest manifest\.json --root <repo> --strict/);

  const compactCloud = stageDotPack({
    files: [path.join(repo, 'src', 'a.mjs')],
    root: repo,
    mode: 'deep',
    delivery: 'cloud-chat',
    compactPrompt: true,
    out: path.join(scratchRoot, 'out-compact-cloud'),
  });
  const compactCloudText = readFileSync(compactCloud.promptPath, 'utf8');
  assert.ok(Buffer.byteLength(compactCloudText, 'utf8') <= MAX_COMPACT_PROMPT_BYTES);
  assert.match(compactCloudText, /dot-triage --report <reply\.md> --manifest manifest\.json --root <repo> --strict/);

  // [P2-1] Compact persistent prompt includes bounded stop rule (with and without --exit-criterion) and stays <= 4096 bytes.
  const compactPersDefault = stageDotPack({
    files: [path.join(repo, 'src', 'a.mjs')],
    root: repo,
    mode: 'persistent',
    compactPrompt: true,
    out: path.join(scratchRoot, 'out-compact-pers-default'),
  });
  const compactPersDefaultText = readFileSync(compactPersDefault.promptPath, 'utf8');
  assert.ok(Buffer.byteLength(compactPersDefaultText, 'utf8') <= MAX_COMPACT_PROMPT_BYTES);
  assert.match(compactPersDefaultText, /\[SPECIFY EXIT CRITERION\]\. Stop once criterion holds or after 3 failed hypotheses\./);

  const compactPersCustom = stageDotPack({
    files: [path.join(repo, 'src', 'a.mjs')],
    root: repo,
    mode: 'persistent',
    exitCriterion: 'npm test exits 0',
    compactPrompt: true,
    out: path.join(scratchRoot, 'out-compact-pers-custom'),
  });
  const compactPersCustomText = readFileSync(compactPersCustom.promptPath, 'utf8');
  assert.ok(Buffer.byteLength(compactPersCustomText, 'utf8') <= MAX_COMPACT_PROMPT_BYTES);
  assert.match(compactPersCustomText, /exit criterion: npm test exits 0\. Stop once criterion holds or after 3 failed hypotheses\./);

  // [P2-2] Overlapping explicit sliceFileAssignments refused fail-closed with slice-assignment-overlap (exit 2).
  assert.throws(
    () => stageDotPack({
      files: [path.join(repo, 'src', 'a.mjs'), path.join(repo, 'src', 'b.mjs')],
      root: repo,
      mode: 'sharded',
      slices: 2,
      sliceFileAssignments: [['src/a.mjs'], ['src']],
      out: path.join(scratchRoot, 'out-slice-overlap'),
    }),
    (err) => err.exitCode === 2 && err.reason === 'slice-assignment-overlap' && err.target === 'src/a.mjs',
  );

  // [P2-3] Full prompt screening wording accurately qualifies redaction on manifest.redacted.
  const fullPromptText = readFileSync(diffOnlyRes.promptPath, 'utf8');
  assert.match(fullPromptText, /pre-screened against supported secret patterns \(and redacted only when manifest\.redacted is true\)/);
  assert.doesNotMatch(fullPromptText, /pre-screened and secret-scrubbed/);

  // [P2-4] Blocked credential filenames on --needle-file fail closed exit 2 before reading.
  const blockedNeedleDir = path.join(scratchRoot, 'blocked-needles');
  mkdirSync(blockedNeedleDir, { recursive: true });
  for (const badName of ['auth.json', '.env']) {
    const badPath = path.join(blockedNeedleDir, badName);
    writeFileSync(badPath, 'super-secret-needle-value\n', 'utf8');
    const cliRes = runStage([
      '--files', path.join(repo, 'src', 'b.mjs'),
      '--root', repo,
      '--needle-file', badPath,
      '--out', path.join(scratchRoot, `out-bad-needle-${badName.replace(/[^a-z]/g, '')}`),
    ]);
    assert.equal(cliRes.status, 2, `Expected exit 2 for --needle-file ${badName}, got ${cliRes.status}: ${cliRes.stderr}`);
    const errJson = JSON.parse(cliRes.stderr);
    assert.equal(errJson.reason, 'blocked-filename');
    assert.equal(errJson.target, '<needle-file>');
    assert.doesNotMatch(cliRes.stderr, /super-secret-needle-value/);
  }

  // [P2-5] CLI --help reflects updated flag contracts.
  const helpCli = runStage(['--help']);
  assert.equal(helpCli.status, 0);
  assert.match(helpCli.stdout, /synthetic unified diff when tracked diffs exist/);
  assert.match(helpCli.stdout, /not used by --diff/);
  assert.match(helpCli.stdout, /not created by standalone dot-stage/);
  assert.match(helpCli.stdout, /count must match actual staged slices/);
  assert.match(helpCli.stdout, /actual count bounded by staged files/);
});

test('DOT-01/DOT-07/SB-02 regressions: Witness Firewall repeat+in hex tail, local-disk concrete staged outDir paths, and heal-v2 explicit --expected-output', () => {
  const repo = path.join(scratchRoot, 'dot01-07-repo');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  const cleanFile = path.join(repo, 'src', 'clean.mjs');
  writeFileSync(cleanFile, 'export const clean = 42;\n', 'utf8');

  // [DOT-01] SpecBank encoding:"repeat" with optional hex "in" tail: buf = pattern_hex.repeat(count) || hex(in).
  const needlePath = path.join(scratchRoot, 'repeat-tail-witness.jsonl');
  writeFileSync(
    needlePath,
    `${JSON.stringify({ id: 'H1', encoding: 'repeat', in: 'deadbeef', repeat: { pattern_hex: '4142', count: 5 } })}\n`,
    'utf8',
  );
  const trueBuf = Buffer.concat([Buffer.alloc(10, Buffer.from('4142', 'hex')), Buffer.from('deadbeef', 'hex')]);
  const trueSha = createHash('sha256').update(trueBuf).digest('hex');
  const trueHex = trueBuf.toString('hex');
  for (const [label, payload] of [
    ['trueSha', `Leaked digest: ${trueSha}\n`],
    ['trueHex', `Leaked hex: ${trueHex}\n`],
  ]) {
    const leakRepo = path.join(scratchRoot, `leak-${label}`);
    mkdirSync(leakRepo, { recursive: true });
    const leakFile = path.join(leakRepo, 'leak.txt');
    writeFileSync(leakFile, payload, 'utf8');
    assert.throws(
      () => stageDotPack({
        files: [leakFile],
        root: leakRepo,
        needleFiles: [needlePath],
        out: path.join(scratchRoot, `out-leak-${label}`),
      }),
      (err) => err.exitCode === 2 && err.reason === 'witness-needle-detected',
      `DOT-01: Witness Firewall must block ${label} of repeat+in tail`,
    );
    assert.equal(existsSync(path.join(scratchRoot, `out-leak-${label}`)), false, 'Refused staging must not create outDir');
  }

  // Empty pattern_hex with count > 0 must fail closed (matching SpecBank pilot.rs:334-342).
  const badRepeatNeedle = path.join(scratchRoot, 'bad-repeat-empty-pat.jsonl');
  writeFileSync(
    badRepeatNeedle,
    `${JSON.stringify({ id: 'H-BAD', encoding: 'repeat', in: 'deadbeef', repeat: { pattern_hex: '', count: 3 } })}\n`,
    'utf8',
  );
  assert.throws(
    () => stageDotPack({
      files: [cleanFile],
      root: repo,
      needleFiles: [badRepeatNeedle],
      out: path.join(scratchRoot, 'out-bad-repeat'),
    }),
    (err) => err.exitCode === 2 && err.reason === 'invalid-needle-record',
  );

  // count: 0 with non-empty hex "in" tail is valid and blocks the tail digest.
  const zeroRepeatNeedle = path.join(scratchRoot, 'zero-repeat-tail.jsonl');
  writeFileSync(
    zeroRepeatNeedle,
    `${JSON.stringify({ id: 'H-ZERO', encoding: 'repeat', in: 'cafebabe01020304', repeat: { pattern_hex: '41', count: 0 } })}\n`,
    'utf8',
  );
  const tailOnlySha = createHash('sha256').update(Buffer.from('cafebabe01020304', 'hex')).digest('hex');
  const tailLeakRepo = path.join(scratchRoot, 'leak-tail-only');
  mkdirSync(tailLeakRepo, { recursive: true });
  writeFileSync(path.join(tailLeakRepo, 'tail.txt'), `sha=${tailOnlySha}\n`, 'utf8');
  assert.throws(
    () => stageDotPack({
      files: [path.join(tailLeakRepo, 'tail.txt')],
      root: tailLeakRepo,
      needleFiles: [zeroRepeatNeedle],
      out: path.join(scratchRoot, 'out-leak-tail-only'),
    }),
    (err) => err.exitCode === 2 && err.reason === 'witness-needle-detected',
  );

  // [DOT-07] --delivery local-disk prompts (full AND compact) emit concrete staged outDir paths and zero "attached" prose.
  const sink = path.join(scratchRoot, 'dot07-sink');
  mkdirSync(sink, { recursive: true });
  for (const compactPrompt of [false, true]) {
    const stgDir = path.join(scratchRoot, `out-dot07-${compactPrompt ? 'compact' : 'full'}`);
    const stg = stageDotPack({
      files: [cleanFile],
      root: repo,
      mode: 'deep',
      delivery: 'local-disk',
      localOut: sink,
      compactPrompt,
      out: stgDir,
    });
    const promptTxt = readFileSync(stg.promptPath, 'utf8');
    assert.ok(promptTxt.includes(stg.manifestPath), `Expected exact staged manifestPath in prompt (compact=${compactPrompt})`);
    assert.ok(promptTxt.includes(stg.packPaths[0]), `Expected exact staged packPath in prompt (compact=${compactPrompt})`);
    assert.doesNotMatch(promptTxt, /attached packs|attached staged|attached files|unattached/i);
    if (compactPrompt) {
      assert.ok(Buffer.byteLength(promptTxt, 'utf8') <= MAX_COMPACT_PROMPT_BYTES);
    }
  }

  // [SB-02 + DOT-A-#17] --contract heal-v2 requires --needle-file AND under --delivery local-disk requires explicit --expected-output!
  const healNeedleFile = path.join(scratchRoot, 'sb02-needles.jsonl');
  writeFileSync(healNeedleFile, `${JSON.stringify({ id: 'SB02', encoding: 'utf8', in: 'sb02-hidden-witness-never-leak' })}\n`, 'utf8');

  const a17Refused = runStage([
    '--files', cleanFile,
    '--root', repo,
    '--contract', 'heal-v2',
    '--delivery', 'local-disk',
    '--local-out', sink,
    '--expected-output', 'ru-price-normalizer__r1.md',
    '--out', path.join(scratchRoot, 'out-a17-refused'),
  ]);
  assert.equal(a17Refused.status, 2, a17Refused.stdout + a17Refused.stderr);
  assert.match(a17Refused.stderr, /missing-witness-needle-files/i);
  assert.equal(existsSync(path.join(scratchRoot, 'out-a17-refused')), false);

  const sb02Cli = runStage([
    '--files', cleanFile,
    '--root', repo,
    '--contract', 'heal-v2',
    '--needle-file', healNeedleFile,
    '--delivery', 'local-disk',
    '--local-out', sink,
    '--out', path.join(scratchRoot, 'out-sb02-refused'),
  ]);
  assert.equal(sb02Cli.status, 1, sb02Cli.stdout + sb02Cli.stderr);
  assert.match(sb02Cli.stderr, /--expected-output/i);
  assert.equal(existsSync(path.join(scratchRoot, 'out-sb02-refused')), false);

  const healOk = stageDotPack({
    files: [cleanFile],
    root: repo,
    contract: 'heal-v2',
    needleFiles: [healNeedleFile],
    delivery: 'local-disk',
    localOut: sink,
    expectedOutputs: ['ru-price-normalizer__r1.md'],
    out: path.join(scratchRoot, 'out-sb02-ok'),
  });
  const healPrompt = readFileSync(healOk.promptPath, 'utf8');
  assert.match(healPrompt, /SPECBANK_CANDIDATE_BEGIN/);
  assert.match(healPrompt, /Block 1 \(ALWAYS required\)/);
  assert.deepEqual(healOk.manifest.delivery.expectedOutputs, ['ru-price-normalizer__r1.md']);
  assert.equal(healOk.witnessFirewallReceipt.schemaVersion, 2);
  assert.deepEqual(healOk.witnessFirewallReceipt.coveragePhases, ['raw-input', 'normalized-input', 'final-emitted']);
});

test('Wave-2 regressions (M2-S1-P1-08, P2-02, P2-03, P2-08): --root+--files+--diff mismatch refused, compact 4096B post-expansion gate, --requested-model, and EOF wording', () => {
  const repo = path.join(scratchRoot, 'w2-stage-repo');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  const aFile = path.join(repo, 'src', 'a.mjs');
  writeFileSync(aFile, 'export const v = 1;\n', 'utf8');
  assert.equal(spawnSync('git', ['-C', repo, 'init'], { encoding: 'utf8', windowsHide: true }).status, 0);
  assert.equal(spawnSync('git', ['-C', repo, '-c', 'user.email=t@e.invalid', '-c', 'user.name=T', 'add', '.'], { encoding: 'utf8', windowsHide: true }).status, 0);
  assert.equal(spawnSync('git', ['-C', repo, '-c', 'user.email=t@e.invalid', '-c', 'user.name=T', 'commit', '--no-gpg-sign', '-m', 'init'], { encoding: 'utf8', windowsHide: true }).status, 0);
  writeFileSync(aFile, 'export const v = 2;\n', 'utf8');

  // [M2-S1-P1-08] --root <subdir> + --files + --diff <repo> must fail closed (root differs from git toplevel).
  const mismatchCli = runStage([
    '--root', path.join(repo, 'src'),
    '--files', aFile,
    '--diff', repo,
    '--out', path.join(scratchRoot, 'w2-root-diff-mismatch'),
  ]);
  assert.equal(mismatchCli.status, 1, mismatchCli.stdout + mismatchCli.stderr);
  assert.match(mismatchCli.stderr, /--root does not scope --diff/i);
  assert.equal(existsSync(path.join(scratchRoot, 'w2-root-diff-mismatch')), false);

  // Matching --root <repo> + --files + --diff <repo> succeeds cleanly.
  const matchCli = runStage([
    '--root', repo,
    '--files', aFile,
    '--diff', repo,
    '--out', path.join(scratchRoot, 'w2-root-diff-match'),
  ]);
  assert.equal(matchCli.status, 0, matchCli.stdout + matchCli.stderr);

  // [M2-S1-P2-03 & M2-S1-P2-08] --requested-model persists in manifest and prompts; EOF wording permits optional single trailing LF.
  const sink = path.join(scratchRoot, 'w2-stage-sink');
  mkdirSync(sink, { recursive: true });
  for (const compactPrompt of [false, true]) {
    const res = stageDotPack({
      files: [aFile],
      root: repo,
      mode: 'deep',
      effort: 'max',
      requestedModel: 'gpt-6.3-astra',
      delivery: 'local-disk',
      localOut: sink,
      compactPrompt,
      out: path.join(scratchRoot, `w2-model-${compactPrompt ? 'compact' : 'full'}`),
    });
    assert.equal(res.manifest.requestedModel, 'gpt-6.3-astra');
    const txt = readFileSync(res.promptPath, 'utf8');
    assert.match(txt, /gpt-6\.3-astra/);
    assert.match(txt, /optional single trailing LF/i);
  }
  const defaultModelRes = stageDotPack({
    files: [aFile],
    root: repo,
    mode: 'deep',
    requestedModel: 'default',
    out: path.join(scratchRoot, 'w2-model-default'),
  });
  assert.equal(defaultModelRes.manifest.requestedModel, undefined);

  // [M2-S1-P2-02] Compact local-disk prompt enforces 4096 B ceiling AFTER concrete stageOutDir path expansion.
  const longTask = 'Verify strict boundary checks across staged slices. '.repeat(68);
  assert.throws(
    () => stageDotPack({
      files: [aFile],
      root: repo,
      mode: 'deep',
      delivery: 'local-disk',
      localOut: sink,
      compactPrompt: true,
      task: longTask,
      out: path.join(scratchRoot, 'w2-long-out-dir-segment-for-compact-budget-overflow-test'),
    }),
    /Compact prompt exceeded 4096 UTF-8 byte/i,
  );
  assert.equal(existsSync(path.join(scratchRoot, 'w2-long-out-dir-segment-for-compact-budget-overflow-test')), false);
});

test('Wave-4 regressions (DOT-P0-1, DOT-A-#17, SB-P2-6, A-O-11): multiline Witness Firewall BEFORE line numbering, heal-v2 mandatory needles, malformed JSONL needle rejection, and non-empty compact slices_completed', () => {
  const base = path.join(scratchRoot, 'w4-stage');
  const repo = path.join(base, 'repo');
  const sink = path.join(base, 'sink');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  mkdirSync(sink, { recursive: true });

  const multilineLf = 'W4_SECRET_LINE_ALPHA\nW4_SECRET_LINE_BETA';
  const needlePath = path.join(base, 'w4-needles.jsonl');
  writeFileSync(needlePath, `${JSON.stringify({ id: 'ML1', encoding: 'utf8', in: multilineLf })}\n`, 'utf8');

  const lfFile = path.join(repo, 'src', 'leak_lf.c');
  writeFileSync(lfFile, `const char *s = "${multilineLf}";\n`, 'utf8');
  const outLf = path.join(base, 'out-lf');
  assert.throws(
    () => stageDotPack({
      files: [lfFile],
      root: repo,
      contract: 'heal-v2',
      needleFiles: [needlePath],
      delivery: 'local-disk',
      localOut: sink,
      expectedOutputs: ['pilot__lf.md'],
      out: outLf,
    }),
    (err) => err.reason === 'witness-needle-detected' && !String(err.message).includes('W4_SECRET_LINE_ALPHA'),
  );
  assert.equal(existsSync(outLf), false);

  const crlfFile = path.join(repo, 'src', 'leak_crlf.c');
  writeFileSync(crlfFile, 'const char *s = "W4_SECRET_LINE_ALPHA\r\nW4_SECRET_LINE_BETA";\r\n', 'utf8');
  assert.throws(
    () => stageDotPack({
      files: [crlfFile],
      root: repo,
      contract: 'heal-v2',
      needleFiles: [needlePath],
      delivery: 'local-disk',
      localOut: sink,
      expectedOutputs: ['pilot__crlf.md'],
      out: path.join(base, 'out-crlf'),
    }),
    (err) => err.reason === 'witness-needle-detected',
  );

  const badJsonNeedle = path.join(base, 'bad-json.jsonl');
  writeFileSync(badJsonNeedle, '{"id":"BAD", broken_json\n', 'utf8');
  const cleanSrc = path.join(repo, 'src', 'clean.c');
  writeFileSync(cleanSrc, 'int ok(void) { return 42; }\n', 'utf8');
  assert.throws(
    () => stageDotPack({
      files: [cleanSrc],
      root: repo,
      contract: 'heal-v2',
      needleFiles: [badJsonNeedle],
      delivery: 'local-disk',
      localOut: sink,
      expectedOutputs: ['pilot__badj.md'],
      out: path.join(base, 'out-badj'),
    }),
    (err) => err.reason === 'invalid-needle-record',
  );

  const compactStg = stageDotPack({
    files: [cleanSrc],
    root: repo,
    mode: 'deep',
    delivery: 'local-disk',
    localOut: sink,
    compactPrompt: true,
    out: path.join(base, 'out-compact-a11'),
  });
  const compactPromptText = readFileSync(compactStg.promptPath, 'utf8');
  assert.match(compactPromptText, /execution_meta\.slices_completed:\s*\[<assigned-sliceId>\]/);
  assert.doesNotMatch(compactPromptText, /slices_completed["']?:\s*\[\]/);
});

test('Wave-4b regressions (U-05 [P0], U-09): diff hunk scanner tracks @@ line counts across ---/+++ lines and policyBindingSha256 binds policy content', () => {
  const base = path.join(scratchRoot, 'w4b-stage');
  const repo = path.join(base, 'repo');
  const sink = path.join(base, 'sink');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  mkdirSync(sink, { recursive: true });

  const trickyPatch = [
    'diff --git a/src/doc.sql b/src/doc.sql',
    '--- a/src/doc.sql',
    '+++ b/src/doc.sql',
    '@@ -1,4 +1,4 @@',
    ' SELECT 1;',
    '--- deleted SQL comment header',
    '+++ added C++ prefix line',
    '-SECRET_LINE_ONE',
    '-SECRET_LINE_TWO',
    '+NEW_LINE_ONE',
    '+NEW_LINE_TWO',
    ' SELECT 2;',
  ].join('\n');
  const views = extractContinuousDiffHunkViews(trickyPatch);
  assert.ok(views.some((v) => v.includes('SECRET_LINE_ONE\nSECRET_LINE_TWO')));
  assert.ok(views.some((v) => v.includes('NEW_LINE_ONE\nNEW_LINE_TWO')));
  assert.throws(
    () => extractContinuousDiffHunkViews('@@ -1,3 +1,1 @@\n only one line\n'),
    (err) => err.reason === 'malformed-diff-hunk',
  );

  const cleanFile = path.join(repo, 'src', 'clean.c');
  writeFileSync(cleanFile, 'int ok(void) { return 7; }\n', 'utf8');
  const nfA = path.join(base, 'needles-a.jsonl');
  const nfB = path.join(base, 'needles-b.jsonl');
  writeFileSync(nfA, `${JSON.stringify({ id: 'NA', encoding: 'utf8', in: 'needle-alpha-11111111' })}\n`, 'utf8');
  writeFileSync(nfB, `${JSON.stringify({ id: 'NB', encoding: 'utf8', in: 'needle-bravo-22222222' })}\n`, 'utf8');

  const stgA = stageDotPack({
    files: [cleanFile], root: repo, contract: 'heal-v2', needleFiles: [nfA], denyGlobs: ['**/secret-a/**'],
    delivery: 'local-disk', localOut: sink, expectedOutputs: ['pilot__a.md'], out: path.join(base, 'out-u09-a'),
  });
  const stgB = stageDotPack({
    files: [cleanFile], root: repo, contract: 'heal-v2', needleFiles: [nfB], denyGlobs: ['**/secret-a/**'],
    delivery: 'local-disk', localOut: sink, expectedOutputs: ['pilot__b.md'], out: path.join(base, 'out-u09-b'),
  });
  assert.notEqual(stgA.witnessFirewallReceipt.policyBindingSha256, stgB.witnessFirewallReceipt.policyBindingSha256);
});
