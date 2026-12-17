// START_MODULE_CONTRACT
// PURPOSE: Shared cross-platform path validation, macOS depth-1 system symlink handling, native ancestor symlink/junction rejection, and portable output filename validation.
// SCOPE: Local filesystem metadata inspection (read-only); zero writes, zero network, zero third-party dependencies.
// DEPENDS: Node.js built-ins (node:fs, node:os, node:path).
// LINKS: ../scripts/stage-dot-pack.mjs; ../scripts/dot-watch.mjs; ../scripts/dot-queue.mjs; ../scripts/triage-dot-output.mjs.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// realPathNative / pathKey / isWithinRoot: Canonical realpath and platform-aware containment checks.
// splitNativeSegments: Split resolved paths using native platform separators only (preserving literal backslashes in POSIX filenames).
// resolveMacOsFirmLinkRoot: Safely handle macOS depth-1 OS firm links (/var -> /private/var, /tmp -> /private/tmp, /etc -> /private/etc) while strictly rejecting all user symlinks below depth 1.
// inspectNoReparsePath: Walk native segments from root down to deepest existing ancestor (or regular file), rejecting symlinks/junctions and unsafe path syntax.
// validatePortableOutputFilename / isValidFlatMdFilename: Single unified cross-platform filename validator enforcing Win32 reserved names (incl. superscripts), trailing dots/spaces, and optional .md extension.
// END_MODULE_MAP

import { lstatSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Covers ASCII CON/PRN/AUX/NUL/COM1..9/LPT1..9 plus Windows superscript device aliases COM¹²³ / LPT¹²³.
export const WIN_RESERVED_NAME_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])(?:\.|$)/i;
export const WIN_INVALID_FILENAME_RE = /[<>:"/\\|?*\x00-\x1f\x7f]/;
export const MACOS_DEPTH1_FIRM_LINKS = Object.freeze(new Set(['var', 'tmp', 'etc']));

export function realPathNative(p) {
  return (realpathSync.native || realpathSync)(p);
}

export function pathKey(p, platform = process.platform) {
  const pathImpl = platform === process.platform
    ? path
    : (platform === 'win32' ? path.win32 : path.posix);
  const norm = pathImpl.resolve(p);
  return platform === 'win32' ? norm.toLowerCase() : norm;
}

export function isWithinRoot(targetPath, rootPath, platform = process.platform) {
  const tKey = pathKey(targetPath, platform);
  const rKey = pathKey(rootPath, platform);
  if (tKey === rKey) return true;
  const sep = platform === 'win32' ? '\\' : '/';
  const prefix = rKey.endsWith(sep) ? rKey : `${rKey}${sep}`;
  return tKey.startsWith(prefix);
}

export function splitNativeSegments(resolvedPath, rootDir, platform = process.platform) {
  const rel = resolvedPath.slice(rootDir.length);
  if (!rel) return [];
  const sepRe = platform === 'win32' ? /[\\/]+/ : /\/+/;
  return rel.split(sepRe).filter(Boolean);
}

export function validatePortableOutputFilename(raw, { requireMd = true, maxLen = 132, maxUtf8Bytes = 180 } = {}) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.trim().length === 0) {
    return { ok: false, reason: 'empty-expected-output', detail: 'Filename is empty or non-string' };
  }
  if (raw !== raw.trim()) {
    return { ok: false, reason: 'invalid-expected-output', detail: 'Filename has leading or trailing whitespace' };
  }
  if (raw.length > maxLen) {
    return { ok: false, reason: 'invalid-expected-output', detail: `Filename exceeds ${maxLen} characters` };
  }
  if (Buffer.byteLength(raw, 'utf8') > maxUtf8Bytes) {
    return { ok: false, reason: 'invalid-expected-output', detail: `Filename exceeds ${maxUtf8Bytes} UTF-8 bytes` };
  }
  if (/[\x00-\x1f\x7f]/.test(raw)) {
    return { ok: false, reason: 'invalid-expected-output', detail: 'Filename contains NUL or control characters' };
  }
  if (/[\/\\:]/.test(raw) || raw === '.' || raw.includes('..')) {
    return {
      ok: false,
      reason: 'traversal-expected-output',
      detail: `Filename "${raw}" contains forbidden traversal or path separator (/, \\, .., :)`,
    };
  }
  if (WIN_INVALID_FILENAME_RE.test(raw) || WIN_RESERVED_NAME_RE.test(raw) || /[. ]$/.test(raw)) {
    return {
      ok: false,
      reason: 'invalid-expected-output',
      detail: `Filename "${raw}" is a Windows reserved or invalid filename`,
    };
  }
  if (requireMd && !/\.md$/i.test(raw)) {
    return {
      ok: false,
      reason: 'invalid-expected-output',
      detail: `Filename "${raw}" must end with .md`,
    };
  }
  return { ok: true, name: raw };
}

export function isValidFlatMdFilename(name) {
  return validatePortableOutputFilename(name, { requireMd: true, maxLen: 132 }).ok;
}

export function resolveMacOsFirmLinkRoot(rootDir, segments, {
  platform = process.platform,
  lstatFn = lstatSync,
  readlinkFn = readlinkSync,
  realpathFn = realPathNative,
} = {}) {
  if (platform !== 'darwin' || rootDir !== '/' || segments.length === 0) {
    return { walkRoot: rootDir, walkSegments: segments, rewrittenFromFirmLink: false };
  }
  const first = segments[0];
  if (!MACOS_DEPTH1_FIRM_LINKS.has(first)) {
    return { walkRoot: rootDir, walkSegments: segments, rewrittenFromFirmLink: false };
  }
  const topPath = `/${first}`;
  let lst;
  try {
    lst = lstatFn(topPath);
  } catch {
    return { walkRoot: rootDir, walkSegments: segments, rewrittenFromFirmLink: false };
  }
  if (!lst.isSymbolicLink()) {
    return { walkRoot: rootDir, walkSegments: segments, rewrittenFromFirmLink: false };
  }
  const expectedRel = `private/${first}`;
  const expectedAbs = `/private/${first}`;
  let target;
  let canonical;
  try {
    target = readlinkFn(topPath);
    canonical = realpathFn(topPath);
  } catch {
    return { walkRoot: rootDir, walkSegments: segments, rewrittenFromFirmLink: false };
  }
  if ((target === expectedRel || target === expectedAbs) && canonical === expectedAbs) {
    return {
      walkRoot: expectedAbs,
      walkSegments: segments.slice(1),
      rewrittenFromFirmLink: true,
    };
  }
  return { walkRoot: rootDir, walkSegments: segments, rewrittenFromFirmLink: false };
}

export function inspectNoReparsePath(rawPath, {
  label = 'path',
  cwd = process.cwd(),
  homedir = os.homedir(),
  allowMissingTail = true,
  allowTilde = false,
  checkPortableSegments = false,
  expectKind = 'dir',
  maxFileBytes = null,
  platform = process.platform,
  lstatFn = lstatSync,
  statFn = statSync,
  readlinkFn = readlinkSync,
  realpathFn = realPathNative,
} = {}) {
  if (typeof rawPath !== 'string' || rawPath.length === 0 || rawPath.trim().length === 0) {
    return { ok: false, reason: 'invalid-path', detail: `Empty ${label} path` };
  }
  if (rawPath !== rawPath.trim()) {
    return { ok: false, reason: 'invalid-path', detail: `Refused ${label} with leading or trailing whitespace` };
  }
  if (/[\x00-\x1f\x7f]/.test(rawPath) || /^(?:\\\\|\/\/)/.test(rawPath)) {
    return { ok: false, reason: 'invalid-path', detail: `Refused UNC, device, or control-char path for ${label}` };
  }
  if (platform === 'win32' && /^[A-Za-z]:(?![\\/])/.test(rawPath)) {
    return { ok: false, reason: 'invalid-path', detail: `Refused drive-relative path for ${label}` };
  }
  const withoutDrive = platform === 'win32' ? rawPath.replace(/^[A-Za-z]:/, '') : rawPath;
  if (withoutDrive.includes(':')) {
    return { ok: false, reason: 'invalid-path', detail: `Refused colon/ADS path for ${label}` };
  }

  const pathImpl = platform === 'win32' ? path.win32 : (platform === process.platform ? path : path.posix);
  let expanded = rawPath;
  if (allowTilde) {
    if (rawPath === '~') {
      expanded = homedir;
    } else if (rawPath.startsWith('~/') || (platform === 'win32' && rawPath.startsWith('~\\'))) {
      expanded = pathImpl.join(homedir, rawPath.slice(2));
    }
  }

  const resolved = pathImpl.resolve(cwd, expanded);
  const parsed = pathImpl.parse(resolved);
  const rootDir = parsed.root;
  const rawSegments = splitNativeSegments(resolved, rootDir, platform);

  if (checkPortableSegments) {
    for (const seg of rawSegments) {
      if (seg.includes(':') || WIN_RESERVED_NAME_RE.test(seg) || /[. ]$/.test(seg)) {
        return { ok: false, reason: 'invalid-path', detail: `Refused invalid/reserved segment in ${label}: ${seg}` };
      }
    }
  }

  const { walkRoot, walkSegments } = resolveMacOsFirmLinkRoot(rootDir, rawSegments, {
    platform,
    lstatFn,
    readlinkFn,
    realpathFn,
  });

  if (expectKind === 'file' && walkSegments.length === 0) {
    return { ok: false, reason: 'not-regular-file', detail: `Refused directory root for ${label}` };
  }

  let deepestExisting = walkRoot;
  let firstMissingIdx = walkSegments.length;

  for (let i = 0; i < walkSegments.length; i += 1) {
    const prefix = pathImpl.join(walkRoot, ...walkSegments.slice(0, i + 1));
    let lst;
    try {
      lst = lstatFn(prefix);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        if (allowMissingTail && expectKind !== 'file') {
          firstMissingIdx = i;
          break;
        }
        return {
          ok: false,
          reason: 'not-found',
          detail: `Path not found for ${label}: ${pathImpl.basename(resolved)}`,
        };
      }
      return {
        ok: false,
        reason: 'unreadable-path',
        detail: `Cannot inspect ${label} ancestor: ${walkSegments[i]}`,
      };
    }

    if (lst.isSymbolicLink()) {
      return {
        ok: false,
        reason: 'reparse-point',
        detail: `Refused symlink/junction segment in ${label}: ${walkSegments[i]}`,
      };
    }

    const isLast = i === walkSegments.length - 1;
    if (expectKind === 'file' && isLast) {
      if (!lst.isFile()) {
        return {
          ok: false,
          reason: 'not-regular-file',
          detail: `Refused non-regular file for ${label}: ${walkSegments[i]}`,
        };
      }
      if (typeof maxFileBytes === 'number' && lst.size > maxFileBytes) {
        return {
          ok: false,
          reason: 'oversized-file',
          detail: `Refused ${label} exceeding ${maxFileBytes} byte cap`,
        };
      }
    } else if (!lst.isDirectory()) {
      return {
        ok: false,
        reason: 'not-a-directory',
        detail: `Non-directory segment in ${label}: ${walkSegments[i]}`,
      };
    }
    deepestExisting = prefix;
  }

  let canonicalAncestor;
  try {
    canonicalAncestor = realpathFn(deepestExisting);
  } catch {
    return {
      ok: false,
      reason: 'reparse-point',
      detail: `Failed to canonicalize ${label}`,
    };
  }

  if (expectKind !== 'file') {
    let st;
    try {
      st = statFn(canonicalAncestor);
    } catch {
      return { ok: false, reason: 'unreadable-path', detail: `Cannot stat ${label}` };
    }
    if (!st.isDirectory()) {
      return { ok: false, reason: 'not-a-directory', detail: `${label} ancestor is not a directory` };
    }
  }

  const tail = walkSegments.slice(firstMissingIdx);
  const canonicalPath = tail.length > 0 ? pathImpl.join(canonicalAncestor, ...tail) : canonicalAncestor;
  return {
    ok: true,
    canonicalPath,
    resolvedPath: resolved,
    deepestExisting,
    existed: firstMissingIdx === walkSegments.length,
  };
}
