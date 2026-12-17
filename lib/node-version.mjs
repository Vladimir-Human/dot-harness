// START_MODULE_CONTRACT
// PURPOSE: Startup Node.js version guard (>= 24.15.0) and lazy synchronous node:sqlite loader for dot-harness.
// SCOPE: Pure runtime capability checks; zero third-party dependencies, zero network or filesystem writes.
// DEPENDS: Node.js built-ins (node:module).
// LINKS: ../scripts/dot-queue.mjs; ../bin/dot-harness.mjs.
// END_MODULE_CONTRACT

import { createRequire } from 'node:module';

export const MIN_NODE_MAJOR = 24;
export const MIN_NODE_MINOR = 15;
export const MIN_NODE_PATCH = 0;
export const MIN_NODE_VERSION = `${MIN_NODE_MAJOR}.${MIN_NODE_MINOR}.${MIN_NODE_PATCH}`;

let cachedSqlite = null;

export function parseNodeVersion(versionStr = process.versions.node) {
  const raw = String(versionStr || '').replace(/^v/i, '').trim();
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(raw);
  if (!m) {
    return { major: 0, minor: 0, patch: 0, prerelease: null, raw: raw || 'unknown' };
  }
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] || null,
    raw,
  };
}

export function checkNodeVersion({
  versionStr = process.versions.node,
} = {}) {
  const parsed = parseNodeVersion(versionStr);
  const belowMin = parsed.major < MIN_NODE_MAJOR
    || (parsed.major === MIN_NODE_MAJOR && parsed.minor < MIN_NODE_MINOR)
    || (parsed.major === MIN_NODE_MAJOR && parsed.minor === MIN_NODE_MINOR && parsed.patch < MIN_NODE_PATCH)
    || (
      parsed.major === MIN_NODE_MAJOR
      && parsed.minor === MIN_NODE_MINOR
      && parsed.patch === MIN_NODE_PATCH
      && Boolean(parsed.prerelease)
    );
  if (belowMin) {
    const err = new Error(
      `dot-harness requires Node.js >= ${MIN_NODE_VERSION} (detected v${parsed.raw}). Upgrade Node.js to v${MIN_NODE_VERSION} or newer.`,
    );
    err.code = 'ERR_NODE_VERSION_UNSUPPORTED';
    throw err;
  }
  return { ok: true, version: parsed, belowRecommendedMinor: false, warning: null };
}

export function loadNodeSqlite({ versionStr = process.versions.node, requireFn = null } = {}) {
  checkNodeVersion({ versionStr });
  if (!requireFn && cachedSqlite) return cachedSqlite;

  const loader = typeof requireFn === 'function' ? requireFn : createRequire(import.meta.url);
  let mod;
  try {
    mod = loader('node:sqlite');
  } catch (cause) {
    const err = new Error(
      `Built-in node:sqlite (DatabaseSync) is unavailable in Node.js v${parseNodeVersion(versionStr).raw}. Install Node.js >= ${MIN_NODE_VERSION} with SQLite support.`,
    );
    err.code = 'ERR_SQLITE_UNAVAILABLE';
    err.cause = cause;
    throw err;
  }
  if (!mod || typeof mod.DatabaseSync !== 'function') {
    const err = new Error(
      `Built-in node:sqlite module did not expose DatabaseSync in Node.js v${parseNodeVersion(versionStr).raw}.`,
    );
    err.code = 'ERR_SQLITE_UNAVAILABLE';
    throw err;
  }
  if (!requireFn) cachedSqlite = mod;
  return mod;
}
