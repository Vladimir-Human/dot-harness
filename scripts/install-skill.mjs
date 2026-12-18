#!/usr/bin/env node
// START_MODULE_CONTRACT
// PURPOSE: Copy-safe, transactional Agent Skill installer for dot-harness supporting project/user scopes, custom --dest targets, --dry-run, --force, and --uninstall.
// SCOPE: Copies physical skill files (SKILL.md, bin/, lib/, scripts/, LICENSE, package.json) plus ownership marker .dot-harness-install.json without symlinks; preflights all targets before mutation; swaps atomically with backup/rollback on --force; refuses modifying or deleting foreign directories lacking a valid ownership marker.
// DEPENDS: Node.js built-ins; ../lib/node-version.mjs; ../lib/paths.mjs.
// LINKS: ../bin/dot-harness.mjs; ../skills/dot-harness/SKILL.md.
// END_MODULE_CONTRACT

import { createHash, randomBytes } from 'node:crypto';
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkNodeVersion } from '../lib/node-version.mjs';
import { inspectNoReparsePath, pathKey } from '../lib/paths.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(HERE, '..');
const VALID_HOSTS = Object.freeze(['claude', 'codex', 'cursor', 'agents', 'all']);
const VALID_SCOPES = Object.freeze(['project', 'user']);
export const INSTALL_MARKER_FILENAME = '.dot-harness-install.json';
export const INSTALL_PRODUCT_ID = '@vladimir-human/dot-harness';

const REQUIRED_BIN_FILES = Object.freeze(['bin/dot-harness.mjs']);
const REQUIRED_LIB_FILES = Object.freeze(['lib/findings.mjs', 'lib/heal-v2.mjs', 'lib/node-version.mjs', 'lib/paths.mjs']);
const REQUIRED_SCRIPT_FILES = Object.freeze([
  'scripts/dot-queue.mjs',
  'scripts/dot-watch.mjs',
  'scripts/install-skill.mjs',
  'scripts/stage-dot-pack.mjs',
  'scripts/triage-dot-output.mjs',
]);
const REQUIRED_ROOT_FILES = Object.freeze(['LICENSE', 'package.json']);

function isWithinOrEqual(candidatePath, basePath) {
  const rel = path.relative(basePath, candidatePath);
  if (!rel) return true;
  return !rel.startsWith('..') && !path.isAbsolute(rel);
}

function resolvePayloadLayout(pkgRoot = PKG_ROOT) {
  const canonicalPkgRoot = inspectNoReparsePath(pkgRoot, {
    label: 'package root',
    allowMissingTail: false,
    expectKind: 'dir',
  });
  const rootDir = canonicalPkgRoot.ok ? canonicalPkgRoot.canonicalPath : path.resolve(pkgRoot);
  const nestedSkillDir = path.join(rootDir, 'skills', 'dot-harness');
  const flatSkillMd = path.join(rootDir, 'SKILL.md');
  const nestedSkillMd = path.join(nestedSkillDir, 'SKILL.md');

  let layout = null;
  let skillDir = null;
  if (existsSync(nestedSkillMd)) {
    const st = lstatSync(nestedSkillMd);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new Error('Bundled skills/dot-harness/SKILL.md must be a regular file');
    }
    layout = 'repo';
    skillDir = nestedSkillDir;
  } else if (existsSync(flatSkillMd)) {
    const st = lstatSync(flatSkillMd);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new Error('Bundled SKILL.md must be a regular file');
    }
    layout = 'flat-bundle';
    skillDir = rootDir;
  } else {
    throw new Error('Bundled SKILL.md not found in package (checked skills/dot-harness/SKILL.md and SKILL.md)');
  }

  const missing = [];
  for (const rel of [...REQUIRED_BIN_FILES, ...REQUIRED_LIB_FILES, ...REQUIRED_SCRIPT_FILES, ...REQUIRED_ROOT_FILES]) {
    const abs = path.join(rootDir, rel);
    if (!existsSync(abs)) {
      missing.push(rel);
      continue;
    }
    const st = lstatSync(abs);
    if (!st.isFile()) missing.push(`${rel} (not a regular file)`);
  }
  if (missing.length > 0) {
    throw new Error(`Incomplete dot-harness package payload; missing required file(s): ${missing.join(', ')}`);
  }

  let version = '0.0.0';
  try {
    const pkg = JSON.parse(readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
    if (typeof pkg?.version !== 'string' || !pkg.version.trim()) {
      throw new Error('package.json missing non-empty version');
    }
    version = pkg.version.trim();
  } catch (err) {
    throw new Error(`Invalid package.json in package payload: ${err?.message || String(err)}`);
  }

  return { rootDir, skillDir, layout, version };
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function collectOwnedFileDigests(rootDir) {
  const entries = [];
  const walk = (dir, relPrefix) => {
    const names = readdirSync(dir).sort();
    for (const name of names) {
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (!relPrefix && name === INSTALL_MARKER_FILENAME) continue;
      const abs = path.join(dir, name);
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) {
        throw new Error(`Refused symlink inside staged skill payload: ${rel}`);
      }
      if (st.isDirectory()) {
        walk(abs, rel);
      } else if (st.isFile()) {
        entries.push([rel, sha256File(abs)]);
      } else {
        throw new Error(`Refused non-regular entry inside staged skill payload: ${rel}`);
      }
    }
  };
  walk(rootDir, '');
  const ownedFiles = {};
  for (const [rel, digest] of entries) {
    ownedFiles[rel] = digest;
  }
  return ownedFiles;
}

function isValidOwnedFilesMap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const keys = Object.keys(raw);
  if (keys.length === 0) return false;
  for (const rel of keys) {
    if (
      !rel
      || rel === INSTALL_MARKER_FILENAME
      || rel.includes('\\')
      || rel.startsWith('/')
      || rel.split('/').some((seg) => !seg || seg === '.' || seg === '..')
    ) {
      return false;
    }
    if (typeof raw[rel] !== 'string' || !SHA256_HEX_RE.test(raw[rel])) {
      return false;
    }
  }
  return true;
}

function verifyManagedTargetClean(targetDir, marker) {
  if (!isValidOwnedFilesMap(marker?.ownedFiles)) {
    return {
      ok: false,
      reason: 'invalid-marker-inventory',
      detail: `${INSTALL_MARKER_FILENAME} is missing a valid per-file SHA-256 ownedFiles inventory`,
    };
  }
  const ownedFiles = marker.ownedFiles;
  const ownedAncestors = new Set();
  for (const rel of Object.keys(ownedFiles)) {
    const parts = rel.split('/');
    for (let i = 1; i < parts.length; i += 1) {
      ownedAncestors.add(parts.slice(0, i).join('/'));
    }
  }

  const issues = [];
  const walk = (dir, relPrefix) => {
    const names = readdirSync(dir).sort();
    for (const name of names) {
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (!relPrefix && name === INSTALL_MARKER_FILENAME) continue;
      const abs = path.join(dir, name);
      let st;
      try {
        st = lstatSync(abs);
      } catch (err) {
        issues.push(`unreadable entry "${rel}" (${err?.code || 'IO_ERROR'})`);
        continue;
      }
      if (st.isSymbolicLink()) {
        issues.push(`unmanaged symlink "${rel}"`);
        continue;
      }
      if (st.isDirectory()) {
        if (!ownedAncestors.has(rel)) {
          issues.push(`unmanaged directory "${rel}"`);
          continue;
        }
        walk(abs, rel);
        continue;
      }
      if (!st.isFile()) {
        issues.push(`unmanaged entry "${rel}"`);
        continue;
      }
      if (!Object.prototype.hasOwnProperty.call(ownedFiles, rel)) {
        issues.push(`unmanaged file "${rel}"`);
        continue;
      }
      let actualSha;
      try {
        actualSha = sha256File(abs);
      } catch (err) {
        issues.push(`unreadable file "${rel}" (${err?.code || 'IO_ERROR'})`);
        continue;
      }
      if (actualSha !== ownedFiles[rel]) {
        issues.push(`modified managed file "${rel}"`);
      }
    }
  };

  walk(targetDir, '');
  if (issues.length > 0) {
    const shown = issues.slice(0, 5).join(', ');
    const extra = issues.length > 5 ? ` (+${issues.length - 5} more)` : '';
    return {
      ok: false,
      reason: 'unmanaged-or-modified-files',
      detail: `unmanaged or locally modified content present: ${shown}${extra}`,
    };
  }
  return { ok: true };
}

function readValidInstallMarker(targetDir) {
  const markerPath = path.join(targetDir, INSTALL_MARKER_FILENAME);
  if (!existsSync(markerPath)) {
    return { ok: false, reason: 'missing-marker', detail: `missing ${INSTALL_MARKER_FILENAME} ownership marker` };
  }
  let lst;
  try {
    lst = lstatSync(markerPath);
  } catch (err) {
    return { ok: false, reason: 'unreadable-marker', detail: err?.message || 'unable to stat marker' };
  }
  if (!lst.isFile() || lst.isSymbolicLink()) {
    return { ok: false, reason: 'invalid-marker', detail: `${INSTALL_MARKER_FILENAME} must be a regular file` };
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(markerPath, 'utf8'));
  } catch {
    return { ok: false, reason: 'invalid-marker', detail: `${INSTALL_MARKER_FILENAME} is not valid JSON` };
  }
  if (
    !parsed
    || typeof parsed !== 'object'
    || parsed.product !== INSTALL_PRODUCT_ID
    || parsed.schemaVersion !== 1
    || !Array.isArray(parsed.ownedPaths)
    || !isValidOwnedFilesMap(parsed.ownedFiles)
  ) {
    return {
      ok: false,
      reason: 'foreign-marker',
      detail: `${INSTALL_MARKER_FILENAME} does not belong to ${INSTALL_PRODUCT_ID} or lacks a valid ownedFiles inventory`,
    };
  }
  return { ok: true, marker: parsed };
}

function resolveHostTargets({ host, scope, cwd, homedir }) {
  const base = scope === 'project' ? cwd : homedir;
  const map = {
    claude: path.join(base, '.claude', 'skills', 'dot-harness'),
    codex: path.join(base, '.codex', 'skills', 'dot-harness'),
    cursor: path.join(base, '.cursor', 'skills', 'dot-harness'),
    agents: path.join(base, '.agents', 'skills', 'dot-harness'),
  };
  if (host === 'all') {
    return Object.entries(map).map(([name, targetDir]) => ({ host: name, targetDir }));
  }
  return [{ host, targetDir: map[host] }];
}

function copyTreeSafe(srcDir, dstDir) {
  cpSync(srcDir, dstDir, {
    recursive: true,
    dereference: true,
    force: true,
    errorOnExist: false,
  });
}

function stagePayloadToTemp(stageDir, payload) {
  mkdirSync(stageDir, { recursive: true, mode: 0o755 });
  if (payload.layout === 'repo') {
    copyTreeSafe(payload.skillDir, stageDir);
  } else {
    cpSync(path.join(payload.skillDir, 'SKILL.md'), path.join(stageDir, 'SKILL.md'), {
      dereference: true,
      force: true,
    });
  }
  for (const sub of ['bin', 'lib', 'scripts']) {
    copyTreeSafe(path.join(payload.rootDir, sub), path.join(stageDir, sub));
  }
  for (const file of REQUIRED_ROOT_FILES) {
    cpSync(path.join(payload.rootDir, file), path.join(stageDir, file), {
      dereference: true,
      force: true,
    });
  }
  const ownedFiles = collectOwnedFileDigests(stageDir);
  const marker = {
    schemaVersion: 1,
    product: INSTALL_PRODUCT_ID,
    version: payload.version,
    ownedPaths: ['SKILL.md', 'bin', 'lib', 'scripts', 'LICENSE', 'package.json', INSTALL_MARKER_FILENAME],
    ownedFiles,
  };
  writeFileSync(path.join(stageDir, INSTALL_MARKER_FILENAME), `${JSON.stringify(marker, null, 2)}\n`, 'utf8');

  // Verify required staged artifacts exist as regular non-symlink files before swapping into place.
  for (const rel of ['SKILL.md', INSTALL_MARKER_FILENAME, ...REQUIRED_BIN_FILES, ...REQUIRED_LIB_FILES, ...REQUIRED_SCRIPT_FILES, ...REQUIRED_ROOT_FILES]) {
    const abs = path.join(stageDir, rel);
    if (!existsSync(abs)) {
      throw new Error(`Staged install verification failed: missing ${rel}`);
    }
    const st = lstatSync(abs);
    if (!st.isFile() || st.isSymbolicLink()) {
      throw new Error(`Staged install verification failed: ${rel} is not a regular file`);
    }
  }
}

function removeDirWithRetry(dirPath, maxAttempts = 3) {
  let lastErr = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      rmSync(dirPath, { recursive: true, force: true });
      return { removed: true, error: null };
    } catch (err) {
      lastErr = err;
      if (attempt < maxAttempts) {
        try {
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25 * attempt);
        } catch { /* ignore */ }
      }
    }
  }
  return { removed: false, error: lastErr };
}

function verifyDisplacedDirMatchesPreflight(dirPath, { preflightMarker, preflightMarkerSha, preflightEmpty }) {
  if (preflightEmpty) {
    const entries = readdirSync(dirPath);
    if (entries.length > 0) {
      return { ok: false, detail: `concurrently populated directory (${entries.slice(0, 5).join(', ')})` };
    }
    return { ok: true };
  }
  const markerCheck = readValidInstallMarker(dirPath);
  if (!markerCheck.ok) {
    return { ok: false, detail: `ownership marker changed during operation (${markerCheck.detail})` };
  }
  const actualMarkerSha = sha256File(path.join(dirPath, INSTALL_MARKER_FILENAME));
  if (preflightMarkerSha && actualMarkerSha !== preflightMarkerSha) {
    return { ok: false, detail: `${INSTALL_MARKER_FILENAME} changed after preflight` };
  }
  const cleanCheck = verifyManagedTargetClean(dirPath, preflightMarker || markerCheck.marker);
  if (!cleanCheck.ok) {
    return { ok: false, detail: cleanCheck.detail };
  }
  return { ok: true };
}

function uninstallTargetTransactional(item, { onBeforeMove = null } = {}) {
  const { targetDir } = item;
  const parentDir = path.dirname(targetDir);
  const suffix = `${process.pid}-${randomBytes(6).toString('hex')}`;
  const backupDir = path.join(parentDir, `.dot-harness-uninst-${suffix}`);
  if (typeof onBeforeMove === 'function') onBeforeMove(targetDir);
  renameSync(targetDir, backupDir);
  let restored = false;
  try {
    const displacedCheck = verifyDisplacedDirMatchesPreflight(backupDir, item);
    if (!displacedCheck.ok) {
      throw new Error(`Refused uninstall of "${targetDir}": directory changed after preflight (${displacedCheck.detail})`);
    }
  } catch (err) {
    let rollbackErr = null;
    if (!existsSync(targetDir) && existsSync(backupDir)) {
      try {
        renameSync(backupDir, targetDir);
        restored = true;
      } catch (rbErr) {
        rollbackErr = rbErr;
      }
    }
    if (rollbackErr) {
      const combined = new Error(
        `${err?.message || String(err)}; rollback of "${backupDir}" to "${targetDir}" failed (${rollbackErr?.message || String(rollbackErr)}); restore manually from "${backupDir}"`,
      );
      combined.cause = err;
      throw combined;
    }
    if (!restored && existsSync(backupDir)) {
      const combined = new Error(
        `${err?.message || String(err)}; displaced copy retained at "${backupDir}" because "${targetDir}" already exists`,
      );
      combined.cause = err;
      throw combined;
    }
    throw err;
  }
  const cleanup = removeDirWithRetry(backupDir, 3);
  if (!cleanup.removed) {
    return {
      cleanupWarning: `Uninstalled "${targetDir}", but temporary directory "${backupDir}" could not be removed (${cleanup.error?.message || 'unknown error'}); delete it manually`,
      retainedBackupDir: backupDir,
    };
  }
  return { cleanupWarning: null, retainedBackupDir: null };
}

function installTargetTransactional(item, payload, { onBeforeMove = null } = {}) {
  const { targetDir, existed } = item;
  const parentDir = path.dirname(targetDir);
  mkdirSync(parentDir, { recursive: true });
  const suffix = `${process.pid}-${randomBytes(6).toString('hex')}`;
  const stageDir = path.join(parentDir, `.dot-harness-stage-${suffix}`);
  const backupDir = path.join(parentDir, `.dot-harness-bak-${suffix}`);
  let movedExistingToBackup = false;
  let swappedStageIntoTarget = false;
  try {
    stagePayloadToTemp(stageDir, payload);
    if (typeof onBeforeMove === 'function') onBeforeMove(targetDir);
    if (existed) {
      renameSync(targetDir, backupDir);
      movedExistingToBackup = true;
      const displacedCheck = verifyDisplacedDirMatchesPreflight(backupDir, item);
      if (!displacedCheck.ok) {
        throw new Error(`Refused --force overwrite of "${targetDir}": directory changed during staging (${displacedCheck.detail})`);
      }
    }
    renameSync(stageDir, targetDir);
    swappedStageIntoTarget = true;
  } catch (err) {
    let rollbackErr = null;
    if (movedExistingToBackup && !swappedStageIntoTarget && !existsSync(targetDir) && existsSync(backupDir)) {
      try {
        renameSync(backupDir, targetDir);
      } catch (rbErr) {
        rollbackErr = rbErr;
      }
    }
    try { rmSync(stageDir, { recursive: true, force: true }); } catch { /* ignore */ }
    if (rollbackErr) {
      const combined = new Error(
        `Transactional install failed (${err?.message || String(err)}) and rollback of backup "${backupDir}" to "${targetDir}" failed (${rollbackErr?.message || String(rollbackErr)}); restore manually from "${backupDir}"`,
      );
      combined.cause = err;
      throw combined;
    }
    throw err;
  }

  if (movedExistingToBackup) {
    const cleanup = removeDirWithRetry(backupDir, 3);
    if (!cleanup.removed) {
      return {
        cleanupWarning: `Installed successfully, but temporary backup "${backupDir}" could not be removed (${cleanup.error?.message || 'unknown error'}); delete it manually`,
        retainedBackupDir: backupDir,
      };
    }
  }
  return { cleanupWarning: null, retainedBackupDir: null };
}

export function installSkill({
  host = 'agents',
  scope = 'project',
  dest = null,
  dryRun = false,
  force = false,
  uninstall = false,
  cwd = process.cwd(),
  homedir = os.homedir(),
  pkgRoot = PKG_ROOT,
  onBeforeMove = null,
} = {}) {
  const hostNorm = String(host || 'agents').toLowerCase();
  if (!dest && !VALID_HOSTS.includes(hostNorm)) {
    throw new Error(`Invalid --host "${hostNorm}". Allowed: ${VALID_HOSTS.join(', ')}`);
  }
  const scopeNorm = String(scope || 'project').toLowerCase();
  if (!dest && !VALID_SCOPES.includes(scopeNorm)) {
    throw new Error(`Invalid --scope "${scopeNorm}". Allowed: ${VALID_SCOPES.join(', ')}`);
  }

  // Decouple --uninstall from source payload completeness; validate full payload upfront for installs.
  const payload = uninstall ? null : resolvePayloadLayout(pkgRoot);

  const rawTargets = dest
    ? [{ host: 'custom', targetDir: String(dest) }]
    : resolveHostTargets({ host: hostNorm, scope: scopeNorm, cwd, homedir });

  // Preflight EVERY target before mutating any directory on disk (atomic all-or-nothing preflight).
  const seenKeys = new Set();
  const plan = [];
  for (const t of rawTargets) {
    const check = inspectNoReparsePath(t.targetDir, {
      label: '--dest',
      cwd,
      homedir,
      allowMissingTail: true,
      allowTilde: true,
      expectKind: 'dir',
    });
    if (!check.ok) {
      throw new Error(`Refused unsafe target directory for ${t.host}: ${check.detail}`);
    }
    const targetDir = check.canonicalPath;
    const tKey = pathKey(targetDir);
    if (seenKeys.has(tKey)) {
      throw new Error(`Duplicate resolved target directory: ${targetDir}`);
    }
    seenKeys.add(tKey);

    if (payload) {
      if (
        isWithinOrEqual(targetDir, payload.rootDir)
        || isWithinOrEqual(payload.rootDir, targetDir)
        || isWithinOrEqual(targetDir, payload.skillDir)
        || isWithinOrEqual(payload.skillDir, targetDir)
      ) {
        throw new Error(`Refused target directory overlapping package source: ${targetDir}`);
      }
    }

    const existed = existsSync(targetDir);
    if (existed) {
      const lst = lstatSync(targetDir);
      if (lst.isSymbolicLink() || !lst.isDirectory()) {
        throw new Error(`Refused non-directory or symlink target: ${targetDir}`);
      }
    }

    if (uninstall) {
      let preflightMarker = null;
      let preflightMarkerSha = null;
      if (existed) {
        const markerCheck = readValidInstallMarker(targetDir);
        if (!markerCheck.ok) {
          throw new Error(`Refused uninstall: "${targetDir}" is not a dot-harness managed install (${markerCheck.detail})`);
        }
        const cleanCheck = verifyManagedTargetClean(targetDir, markerCheck.marker);
        if (!cleanCheck.ok) {
          throw new Error(`Refused uninstall of "${targetDir}": ${cleanCheck.detail}`);
        }
        preflightMarker = markerCheck.marker;
        preflightMarkerSha = sha256File(path.join(targetDir, INSTALL_MARKER_FILENAME));
      }
      plan.push({ host: t.host, targetDir, existed, preflightMarker, preflightMarkerSha, preflightEmpty: false });
      continue;
    }

    let preflightMarker = null;
    let preflightMarkerSha = null;
    let preflightEmpty = false;
    if (existed) {
      if (!force) {
        throw new Error(`Target already exists: ${targetDir} (re-run with --force to overwrite)`);
      }
      const existingEntries = readdirSync(targetDir);
      if (existingEntries.length === 0) {
        preflightEmpty = true;
      } else {
        const markerCheck = readValidInstallMarker(targetDir);
        if (!markerCheck.ok) {
          throw new Error(`Refused --force overwrite of non-empty foreign directory "${targetDir}" (${markerCheck.detail})`);
        }
        const cleanCheck = verifyManagedTargetClean(targetDir, markerCheck.marker);
        if (!cleanCheck.ok) {
          throw new Error(`Refused --force overwrite of "${targetDir}": ${cleanCheck.detail}`);
        }
        preflightMarker = markerCheck.marker;
        preflightMarkerSha = sha256File(path.join(targetDir, INSTALL_MARKER_FILENAME));
      }
    }
    plan.push({ host: t.host, targetDir, existed, preflightMarker, preflightMarkerSha, preflightEmpty });
  }

  const results = [];
  for (const item of plan) {
    if (uninstall) {
      if (!item.existed) {
        results.push({ host: item.host, targetDir: item.targetDir, action: 'absent', dryRun });
        continue;
      }
      let uninstMeta = { cleanupWarning: null, retainedBackupDir: null };
      if (!dryRun) {
        uninstMeta = uninstallTargetTransactional(item, { onBeforeMove });
      }
      results.push({
        host: item.host,
        targetDir: item.targetDir,
        action: dryRun ? 'would-uninstall' : 'uninstalled',
        dryRun,
        ...(uninstMeta.cleanupWarning ? { cleanupWarning: uninstMeta.cleanupWarning, retainedBackupDir: uninstMeta.retainedBackupDir } : {}),
      });
      continue;
    }

    let swapMeta = { cleanupWarning: null, retainedBackupDir: null };
    if (!dryRun) {
      swapMeta = installTargetTransactional(item, payload, { onBeforeMove });
    }
    results.push({
      host: item.host,
      targetDir: item.targetDir,
      action: dryRun ? 'would-install' : 'installed',
      dryRun,
      ...(swapMeta.cleanupWarning ? { cleanupWarning: swapMeta.cleanupWarning, retainedBackupDir: swapMeta.retainedBackupDir } : {}),
    });
  }

  return { ok: true, op: uninstall ? 'uninstall-skill' : 'install-skill', dryRun, results };
}

export function parseArgs(argv) {
  const opts = {
    host: 'agents',
    scope: 'project',
    dest: null,
    dryRun: false,
    force: false,
    uninstall: false,
    json: false,
    help: false,
  };
  let i = 0;
  const needVal = (flag) => {
    if (i + 1 >= argv.length) throw new Error(`${flag} requires a value`);
    const v = argv[++i];
    if (typeof v !== 'string' || !v.trim() || v.startsWith('--')) {
      throw new Error(`${flag} requires a non-flag value`);
    }
    return v;
  };
  for (; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') { opts.help = true; continue; }
    if (arg === '--dry-run') { opts.dryRun = true; continue; }
    if (arg === '--force') { opts.force = true; continue; }
    if (arg === '--uninstall') { opts.uninstall = true; continue; }
    if (arg === '--json') { opts.json = true; continue; }
    if (arg === '--host') { opts.host = needVal('--host'); continue; }
    if (arg === '--scope') { opts.scope = needVal('--scope'); continue; }
    if (arg === '--dest' || arg === '--target') { opts.dest = needVal(arg); continue; }
    throw new Error(`Unknown argument: ${arg}`);
  }
  return opts;
}

function usageText() {
  return [
    'Usage: dot-harness install-skill [options]',
    '',
    'Options:',
    '  --host <name>     claude | codex | cursor | agents (default) | all',
    '  --scope <scope>   project (default) | user',
    '  --dest <dir>      Install into an explicit custom skill directory (copy-safe, no symlinks)',
    '  --dry-run         Preview target path(s) without writing or deleting files',
    '  --force           Allow transactionally updating an existing dot-harness managed skill directory',
    '  --uninstall       Remove a previously installed dot-harness managed skill directory',
    '  --json            Emit JSON output',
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
    if (opts.help) {
      process.stdout.write(`${usageText()}\n`);
      return 0;
    }
    checkNodeVersion();
    const res = installSkill(opts);
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      for (const r of res.results) {
        process.stdout.write(`[install-skill] ${r.action} (${r.host}): ${r.targetDir}\n`);
        if (r.cleanupWarning) {
          process.stderr.write(`Warning: ${r.cleanupWarning}\n`);
        }
      }
    }
    return 0;
  } catch (err) {
    process.stderr.write(`Error: ${err?.message || String(err)}\n`);
    return 1;
  }
}

if (isMainModule()) {
  process.exitCode = runCli(process.argv.slice(2));
}
