// START_MODULE_CONTRACT
// PURPOSE: Fast cross-OS repo-only verification entrypoint for dot-harness (Node/SQLite floor, zero-dep policy, bin entries, SKILL.md frontmatter, LF fixtures, 5 plugin manifests, and hygiene/secret-literal gate).
// SCOPE: Read-only repository checks using Node.js built-ins only; excluded from published npm tarball and skill ZIP.
// DEPENDS: node:assert/strict, node:child_process, node:fs, node:path, node:url, ../lib/node-version.mjs.
// LINKS: ../package.json; ../.github/workflows/ci.yml; ../CONTRIBUTING.md.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkNodeVersion } from '../lib/node-version.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// START_BLOCK_RUNTIME
function checkRuntime() {
  const { version } = checkNodeVersion();
  const probe = spawnSync(
    process.execPath,
    ['-e', "import('node:sqlite').then((m) => { if (typeof m.DatabaseSync !== 'function') process.exit(1); })"],
    { encoding: 'utf8' },
  );
  assert.ifError(probe.error);
  assert.equal(probe.status, 0, `node:sqlite import probe failed (exit ${probe.status}): ${probe.stderr || ''}`);
  const stderrText = (probe.stderr || '').trim();
  assert.equal(stderrText.length, 0, `Unexpected stderr importing node:sqlite: ${stderrText}`);
  return version.raw;
}
// END_BLOCK_RUNTIME

// START_BLOCK_MANIFESTS
function checkPackageAndManifests(rootDir) {
  const pkg = JSON.parse(readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@vladimir-human/dot-harness', 'package.json name mismatch');

  // Enforce strict zero-dependency policy across all npm dependency metadata fields.
  assert.ok(
    Object.hasOwn(pkg, 'dependencies') && isPlainObject(pkg.dependencies) && Object.keys(pkg.dependencies).length === 0,
    'package.json must explicitly declare "dependencies": {}',
  );
  for (const field of ['devDependencies', 'optionalDependencies', 'peerDependencies']) {
    if (Object.hasOwn(pkg, field) && pkg[field] !== undefined) {
      assert.ok(
        isPlainObject(pkg[field]) && Object.keys(pkg[field]).length === 0,
        `package.json "${field}" must be absent or {} (zero-dependency policy), got: ${JSON.stringify(pkg[field])}`,
      );
    }
  }
  for (const field of ['bundledDependencies', 'bundleDependencies']) {
    if (Object.hasOwn(pkg, field) && pkg[field] !== undefined) {
      const val = pkg[field];
      const emptyObj = isPlainObject(val) && Object.keys(val).length === 0;
      const emptyArr = Array.isArray(val) && val.length === 0;
      assert.ok(
        emptyObj || emptyArr,
        `package.json "${field}" must be absent or {} (zero-dependency policy), got: ${JSON.stringify(val)}`,
      );
    }
  }

  // Enforce exact bin keys and verify each target file exists inside the repo.
  assert.ok(isPlainObject(pkg.bin), 'package.json "bin" must be an object');
  assert.deepEqual(
    Object.keys(pkg.bin).sort(),
    ['dot-harness', 'dot-queue', 'dot-stage', 'dot-triage', 'dot-watch'],
    'package.json "bin" keys mismatch',
  );
  for (const [binName, relTarget] of Object.entries(pkg.bin)) {
    assert.ok(typeof relTarget === 'string' && relTarget.length > 0, `Invalid bin target for ${binName}`);
    const absTarget = path.resolve(rootDir, relTarget);
    const relFromRoot = path.relative(rootDir, absTarget);
    assert.ok(
      relFromRoot.length > 0 && !relFromRoot.startsWith('..') && !path.isAbsolute(relFromRoot),
      `Bin target escapes repository root for ${binName}: ${relTarget}`,
    );
    assert.ok(existsSync(absTarget) && statSync(absTarget).isFile(), `Missing bin entry file for ${binName}: ${relTarget}`);
  }

  // Validate SKILL.md strict full-line YAML frontmatter.
  const skill = readFileSync(path.join(rootDir, 'skills/dot-harness/SKILL.md'), 'utf8');
  const fm = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(skill);
  assert.ok(fm, 'SKILL.md missing strict full-line YAML frontmatter delimiters');
  const seenKeys = new Map();
  for (const rawLine of fm[1].split(/\r?\n/)) {
    if (!rawLine.trim()) continue;
    const kv = /^([A-Za-z0-9_-]+):\s*(.+)$/.exec(rawLine);
    assert.ok(kv, `Invalid frontmatter mapping line: ${rawLine}`);
    assert.equal(seenKeys.has(kv[1]), false, `Duplicate frontmatter key: ${kv[1]}`);
    seenKeys.set(kv[1], kv[2].trim());
  }
  assert.equal(seenKeys.get('name'), 'dot-harness', 'SKILL.md name must equal dot-harness');
  const desc = seenKeys.get('description') || '';
  assert.ok(desc.length > 10 && desc.length <= 1024, 'SKILL.md description invalid length');

  // Enforce strict LF on distributed offline demo fixtures so smoke and quiz see identical bytes.
  for (const fx of ['examples/offline-roundtrip/canned-report.md', 'examples/offline-roundtrip/canned-tampered.md']) {
    assert.equal(readFileSync(path.join(rootDir, fx)).includes(0x0D), false, `${fx} must not contain CR bytes`);
  }

  // Enforce version parity across all 5 host/plugin manifests.
  const directVersionManifests = [
    'gemini-extension.json',
    '.claude-plugin/plugin.json',
    '.codex-plugin/plugin.json',
    '.cursor-plugin/plugin.json',
  ];
  for (const manifestRel of directVersionManifests) {
    const obj = JSON.parse(readFileSync(path.join(rootDir, manifestRel), 'utf8'));
    assert.equal(obj.name, 'dot-harness', manifestRel);
    assert.equal(obj.version, pkg.version, `${manifestRel} missing or mismatched version`);
  }
  const mkt = JSON.parse(readFileSync(path.join(rootDir, '.claude-plugin/marketplace.json'), 'utf8'));
  assert.equal(mkt.name, 'dot-harness', '.claude-plugin/marketplace.json');
  assert.ok(Array.isArray(mkt.plugins) && mkt.plugins.length === 1, 'marketplace.json plugins invalid');
  assert.equal(mkt.plugins[0].name, 'dot-harness', 'marketplace.json plugin name mismatch');
  assert.equal(mkt.plugins[0].version, pkg.version, 'marketplace.json plugin version mismatch');

  return pkg.version;
}
// END_BLOCK_MANIFESTS

// START_BLOCK_HYGIENE
function checkHygiene(rootDir) {
  const secretRes = [
    new RegExp(['AK', 'IA[0-9A-Z]{16}'].join('')),
    new RegExp(['-----BEGIN [A-Z ]*PRI', 'VATE KEY-----'].join('')),
    new RegExp(['\\bghp', '_[A-Za-z0-9]{36}\\b'].join('')),
    new RegExp(['\\bgithub_pat', '_[A-Za-z0-9_]{20,}\\b'].join('')),
    new RegExp(['\\bsk-proj', '-[A-Za-z0-9_-]{20,}\\b'].join('')),
    new RegExp(['\\bAI', 'za[0-9A-Za-z_-]{35}\\b'].join('')),
  ];
  const personalHomeRe = /(?:^|[\s'"`(=])(?:[A-Za-z]:\\Users\\(?!u\\|you\\|yourname\\|user\\|runner\\|alice\\|bob\\)|\/Users\/(?!u\/|you\/|yourname\/|user\/|runner\/|alice\/|bob\/)|\/home\/(?!u\/|you\/|yourname\/|user\/|runner\/|alice\/|bob\/))[A-Za-z0-9._-]{2,}[\\/]/;

  const hits = [];
  let scanned = 0;
  let excluded = 0;
  const unexamined = [];

  function walk(dir) {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === '.git' || ent.name === 'node_modules') {
        excluded += 1;
        continue;
      }
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
        continue;
      }
      if (/\.(png|jpg|jpeg|webp|ico)$/i.test(ent.name)) {
        excluded += 1;
        continue;
      }
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      const st = statSync(full);
      if (st.size > 2 * 1024 * 1024) {
        unexamined.push(`${rel} (${st.size} B)`);
        continue;
      }
      scanned += 1;
      const txt = readFileSync(full, 'utf8');
      if (personalHomeRe.test(txt)) {
        hits.push(`${rel}: personal home path`);
      }
      for (const re of secretRes) {
        if (re.test(txt)) {
          hits.push(`${rel}: literal secret pattern`);
        }
      }
    }
  }

  walk(rootDir);
  if (unexamined.length > 0) {
    throw new Error(`Unexamined oversized text files (>2 MiB): ${unexamined.join(', ')}`);
  }
  if (hits.length > 0) {
    throw new Error(`Hygiene gate failed:\n${hits.join('\n')}`);
  }
  return { scanned, excluded };
}
// END_BLOCK_HYGIENE

export function runFastChecks(rootDir = REPO_ROOT) {
  const nodeVersion = checkRuntime();
  const pkgVersion = checkPackageAndManifests(rootDir);
  const hygiene = checkHygiene(rootDir);
  return { nodeVersion, pkgVersion, ...hygiene };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const summary = runFastChecks(REPO_ROOT);
  console.log(
    `check-fast PASSED (node=v${summary.nodeVersion}, version=${summary.pkgVersion}, scanned=${summary.scanned}, excluded=${summary.excluded}, unexamined=0, bannedHits=0, secretPatternHits=0)`,
  );
}
