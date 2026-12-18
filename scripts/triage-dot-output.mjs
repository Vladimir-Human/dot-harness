#!/usr/bin/env node
// START_MODULE_CONTRACT
// PURPOSE: Locally verify saved markdown report(s) against staged manifest.json — single-file (--report) and batch local-disk (--report-dir) modes with strict literal END_OF_REPORT sentinel, open-handle O_NOFOLLOW + nlink===1n + pre/post (dev,ino,size), raw-byte BOM/CR/post-sentinel/size/reparse gates, contract-aware slice validation (audit-findings-v2/design-md/heal-v2), separated deliveryOk vs taskDisposition, safe --separate-drift (exit 3 only on pure drift), conflict-aware cross-file citation verification, redaction-aware bounded workspace drift checks, and UNSAT/SPEC_CONFLICT recognition.
// SCOPE: Read-only local verification; zero network, zero writes, zero browser interaction.
// DEPENDS: Node.js built-ins; ../lib/findings.mjs; ../lib/paths.mjs; ../lib/node-version.mjs; ./stage-dot-pack.mjs (redactContent, VALID_CONTRACTS).
// LINKS: ../skills/dot-harness/SKILL.md; stage-dot-pack.mjs; dot-watch.mjs; dot-queue.mjs.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// detectTruncation / checkStrictPostSentinel: Require literal <!-- END_OF_REPORT --> as the standalone final non-empty line outside fenced code blocks; in batch mode also enforce exact spacing and zero stray post-sentinel bytes.
// hasUtf8BomBytes / hasBareCrBytes / hasCrBytes / readBoundedUtf8RegularFile / readBoundedRegularFile / verifySliceFileHandle: Enforce O_NOFOLLOW + open-handle nlink===1n, pre/post (dev,ino,size), bounded strict UTF-8 reads, flat containment without reparse points, raw-byte BOM/CR/NUL checks, and contract-specific validation (audit-findings-v2, design-md, heal-v2).
// extractUnsatBlocks / extractCheckedHeader / extractProseCitations / extractStructuredFindings: Stateful fence-aware parsing of UNSAT/SPEC_CONFLICT blocks, checked/not-checked headers, prose/table citations, and structured JSON findings.
// inspectWorkspaceFile / evaluateCitation / aggregateEvaluatedCitations / computeDriftSummary: Verify live workspace drift with bounded reads (distinguishing ENOENT from EACCES/EPERM), validate every citation without pre-dedup, preserve exact POSIX path casing, flag conflicting SHAs, and compute strict pure-drift separation.
// triageDotOutput / triageDotReportDir: Single-file and batch --report-dir verification engines with independent deliveryOk, taskDisposition, and host-derived evidenceSummary fields.
// evaluateRootEvidenceFromTriage / buildEvidenceSummary / formatMarkdownReport / parseArgs / runCli: Summarize local-host evidence basis, render safely escaped Markdown or JSON validation output, and handle CLI flags (--report, --report-dir, --manifest, --root, --contract, --separate-drift, --allow-crlf, --format, --json, --strict).
// END_MODULE_MAP

import { createHash } from 'node:crypto';
import { closeSync, constants as fsConstants, existsSync, fstatSync, lstatSync, openSync, readSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalizeFilePath,
  createKnownFiles,
  isSafeRelativeFilePath,
  parseFindings,
  stripUnsafeChars,
  validateAuditFindingsV2,
} from '../lib/findings.mjs';
import {
  HEAL_V2_MAX_BYTES,
  parseHealV2Reply,
} from '../lib/heal-v2.mjs';
import { checkNodeVersion } from '../lib/node-version.mjs';
import {
  inspectNoReparsePath,
  isWithinRoot,
  pathKey,
  realPathNative,
  validatePortableOutputFilename,
} from '../lib/paths.mjs';
import { GateRefusalError, VALID_CONTRACTS, redactContent } from './stage-dot-pack.mjs';

export const END_OF_REPORT_MARKER = '<!-- END_OF_REPORT -->';
export const MAX_REPORT_FILE_BYTES = 16 * 1024 * 1024; // 16 MiB
export const MAX_HEAL_V2_BYTES = 1024 * 1024; // 1 MiB
const MAX_WORKSPACE_FILE_BYTES = 64 * 1024 * 1024; // 64 MiB
const MAX_EXPECTED_OUTPUTS = 64;
const END_MARKER_LINE_RE = /^<!--\s*END_OF_REPORT\s*-->$/;
const END_MARKER_ANY_RE = /<!--\s*END_OF_REPORT\s*-->/;
const FULL_SHA256_RE = /^[0-9a-f]{64}$/i;
const STRUCTURED_SHA_RE = /^(?:[0-9a-f]{12}|[0-9a-f]{64})$/i;
const FLEXIBLE_SHA_RE = /^[0-9a-f]{6,64}$/i;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const O_NOFOLLOW_FLAG = typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
const O_NONBLOCK_FLAG = typeof fsConstants.O_NONBLOCK === 'number' ? fsConstants.O_NONBLOCK : 0;
// On Windows, sharing violations may surface as EACCES/EPERM; on POSIX, EACCES/EPERM are permanent permission denials.
const TRANSIENT_OPEN_LOCK_CODES = process.platform === 'win32'
  ? new Set(['EBUSY', 'EAGAIN', 'EACCES', 'EPERM'])
  : new Set(['EBUSY', 'EAGAIN']);
const TRANSIENT_STAT_LOCK_CODES = process.platform === 'win32'
  ? new Set(['EBUSY', 'EAGAIN', 'EACCES', 'EPERM'])
  : new Set(['EBUSY', 'EAGAIN']);

// START_BLOCK_TRUNCATION_AND_PARSING
export function detectTruncation(reportText) {
  const text = String(reportText || '').replace(/\r\n?/g, '\n');
  const lines = text.split('\n');

  let openFence = null;
  const lineInFence = new Array(lines.length).fill(false);
  let lastNonEmptyIdx = -1;
  let anyOutsideMarker = false;
  let anyInsideFenceMarker = false;
  let lastOutsideMarkerLineIdx = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trim();
    if (trimmed.length > 0) lastNonEmptyIdx = i;

    const fenceMatch = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (!openFence) {
      if (fenceMatch) {
        const marker = fenceMatch[1];
        const info = fenceMatch[2] || '';
        // Backtick info strings cannot contain backticks in CommonMark.
        if (marker[0] !== '`' || !info.includes('`')) {
          openFence = { ch: marker[0], len: marker.length };
          lineInFence[i] = true;
          if (END_MARKER_ANY_RE.test(line)) anyInsideFenceMarker = true;
          continue;
        }
      }
      lineInFence[i] = false;
      if (END_MARKER_ANY_RE.test(line)) {
        anyOutsideMarker = true;
        lastOutsideMarkerLineIdx = i;
      }
    } else {
      lineInFence[i] = true;
      if (END_MARKER_ANY_RE.test(line)) anyInsideFenceMarker = true;
      const closeRe = openFence.ch === '`' ? /^ {0,3}(`{3,})\s*$/ : /^ {0,3}(~{3,})\s*$/;
      const closeMatch = closeRe.exec(line);
      if (closeMatch && closeMatch[1].length >= openFence.len) {
        openFence = null;
      }
    }
  }

  const unclosedFence = Boolean(openFence);
  const endMarkerAtEnd = !unclosedFence
    && lastNonEmptyIdx >= 0
    && !lineInFence[lastNonEmptyIdx]
    && END_MARKER_LINE_RE.test(lines[lastNonEmptyIdx].trim());

  const endMarkerFound = anyOutsideMarker;
  const markerInFenceOnly = !anyOutsideMarker && anyInsideFenceMarker;
  const trailingTextAfterMarker = anyOutsideMarker && !endMarkerAtEnd;
  const truncated = !endMarkerAtEnd || unclosedFence;

  let trailingBytesAfterMarker = 0;
  if (lastOutsideMarkerLineIdx >= 0) {
    const markerLine = lines[lastOutsideMarkerLineIdx];
    const idx = markerLine.lastIndexOf('END_OF_REPORT');
    const closeIdx = markerLine.indexOf('-->', idx);
    const sameLineTrail = closeIdx >= 0 ? markerLine.slice(closeIdx + 3) : '';
    const nextLinesTrail = lines.slice(lastOutsideMarkerLineIdx + 1).join('\n');
    const combinedTrail = `${sameLineTrail}\n${nextLinesTrail}`.trim();
    trailingBytesAfterMarker = Buffer.byteLength(combinedTrail, 'utf8');
  }

  let malformedReason = null;
  if (unclosedFence) malformedReason = 'unclosed-code-fence';
  else if (markerInFenceOnly) malformedReason = 'marker-inside-fence-only';
  else if (trailingTextAfterMarker) malformedReason = 'trailing-or-inline-text-around-marker';
  else if (!endMarkerAtEnd) malformedReason = 'missing-end-marker';

  return {
    endMarkerFound,
    endMarkerAtEnd,
    markerInFenceOnly,
    trailingTextAfterMarker,
    unclosedFence,
    truncated,
    malformedReason,
    trailingBytesAfterMarker,
    lastOutsideMarkerLineIdx,
  };
}

export function hasUtf8BomBytes(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
}

export function hasBareCrBytes(buf) {
  if (!Buffer.isBuffer(buf)) return false;
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] === 0x0d && (i + 1 >= buf.length || buf[i + 1] !== 0x0a)) {
      return true;
    }
  }
  return false;
}

export function hasCrlfBytes(buf) {
  if (!Buffer.isBuffer(buf)) return false;
  for (let i = 0; i < buf.length - 1; i += 1) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a) return true;
  }
  return false;
}

export function checkStrictPostSentinel(rawText, truncation, { allowCrlf = false } = {}) {
  if (!truncation || truncation.lastOutsideMarkerLineIdx < 0) {
    return { ok: !truncation?.truncated, strayPostSentinelBytes: false, nonLiteralMarker: false, reason: null, detail: '' };
  }
  if (truncation.trailingTextAfterMarker) {
    return {
      ok: false,
      strayPostSentinelBytes: true,
      nonLiteralMarker: false,
      reason: 'stray-post-sentinel-bytes',
      detail: 'Found inline or trailing text around/after <!-- END_OF_REPORT -->',
    };
  }
  const src = String(rawText || '');
  const markerRe = /<!--\s*END_OF_REPORT\s*-->/g;
  let lastMatch = null;
  let m;
  while ((m = markerRe.exec(src)) !== null) {
    lastMatch = m;
  }
  if (!lastMatch) {
    return { ok: false, strayPostSentinelBytes: false, nonLiteralMarker: false, reason: 'missing-end-marker', detail: 'Missing <!-- END_OF_REPORT --> sentinel' };
  }
  if (lastMatch[0] !== END_OF_REPORT_MARKER) {
    return {
      ok: false,
      strayPostSentinelBytes: false,
      nonLiteralMarker: true,
      reason: 'malformed-end-marker',
      detail: `Sentinel "${lastMatch[0]}" must match literal "${END_OF_REPORT_MARKER}" with exact single spaces`,
    };
  }
  if (lastMatch.index > 0 && src[lastMatch.index - 1] !== '\n') {
    return {
      ok: false,
      strayPostSentinelBytes: true,
      nonLiteralMarker: false,
      reason: 'stray-post-sentinel-bytes',
      detail: 'Sentinel line contains stray leading bytes before <!-- END_OF_REPORT -->',
    };
  }
  const tail = src.slice(lastMatch.index + lastMatch[0].length);
  const tailOk = tail === '' || tail === '\n' || (allowCrlf && tail === '\r\n');
  if (!tailOk) {
    return {
      ok: false,
      strayPostSentinelBytes: true,
      nonLiteralMarker: false,
      reason: 'stray-post-sentinel-bytes',
      detail: 'Found stray post-sentinel bytes after <!-- END_OF_REPORT -->',
    };
  }
  return { ok: true, strayPostSentinelBytes: false, nonLiteralMarker: false, reason: null, detail: '' };
}

export function extractUnsatBlocks(reportText, reportFile = null) {
  const text = String(reportText || '').replace(/\r\n?/g, '\n');
  const lines = text.split('\n');
  const blocks = [];

  let openFence = null;
  let fenceKind = null;
  let fenceTag = '';
  let fenceBody = [];
  let fenceStartLine = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!openFence) {
      const fenceMatch = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
      if (fenceMatch) {
        const marker = fenceMatch[1];
        const info = (fenceMatch[2] || '').trim();
        if (marker[0] !== '`' || !info.includes('`')) {
          openFence = { ch: marker[0], len: marker.length };
          const tag = info.split(/\s+/)[0].toUpperCase();
          fenceTag = tag;
          if (tag === 'UNSAT' || tag === 'SPEC_CONFLICT') {
            fenceKind = tag;
          } else if (tag === 'JSON' || tag === 'JSONC' || tag === '') {
            fenceKind = 'JSON_MAYBE';
          } else if (tag === 'TEXT' || tag === 'TXT') {
            fenceKind = 'TEXT_MAYBE';
          } else {
            fenceKind = null;
          }
          fenceBody = [];
          fenceStartLine = i + 1;
          continue;
        }
      }
      // Recognize standalone non-fenced UNSAT: / SPEC_CONFLICT: / ## UNSAT / ## SPEC_CONFLICT lines.
      const lineMatch = /^(?:#{1,6}\s+)?(UNSAT|SPEC_CONFLICT)\s*(?::\s*(.*)|)$/i.exec(line.trim());
      if (lineMatch) {
        const kind = lineMatch[1].toUpperCase();
        const body = (lineMatch[2] || '').trim();
        blocks.push({
          kind,
          format: 'line',
          line: i + 1,
          body,
          ...(reportFile ? { reportFile } : {}),
        });
      }
    } else {
      const closeRe = openFence.ch === '`' ? /^ {0,3}(`{3,})\s*$/ : /^ {0,3}(~{3,})\s*$/;
      const closeMatch = closeRe.exec(line);
      if (closeMatch && closeMatch[1].length >= openFence.len) {
        if (fenceKind === 'UNSAT' || fenceKind === 'SPEC_CONFLICT') {
          blocks.push({
            kind: fenceKind,
            format: 'fenced',
            line: fenceStartLine,
            body: fenceBody.join('\n').trim(),
            ...(reportFile ? { reportFile } : {}),
          });
        } else if (fenceKind === 'TEXT_MAYBE') {
          const firstNonEmpty = fenceBody.map((l) => l.trim()).find((l) => l.length > 0) || '';
          if (firstNonEmpty === 'UNSAT' || firstNonEmpty === 'SPEC_CONFLICT') {
            blocks.push({
              kind: firstNonEmpty,
              format: 'fenced',
              line: fenceStartLine,
              body: fenceBody.join('\n').trim(),
              ...(reportFile ? { reportFile } : {}),
            });
          }
        } else if (fenceKind === 'JSON_MAYBE') {
          const firstNonEmpty = fenceTag === ''
            ? (fenceBody.map((l) => l.trim()).find((l) => l.length > 0) || '')
            : '';
          if (firstNonEmpty === 'UNSAT' || firstNonEmpty === 'SPEC_CONFLICT') {
            blocks.push({
              kind: firstNonEmpty,
              format: 'fenced',
              line: fenceStartLine,
              body: fenceBody.join('\n').trim(),
              ...(reportFile ? { reportFile } : {}),
            });
          } else {
            try {
              const obj = JSON.parse(fenceBody.join('\n'));
              if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
                const statusVal = typeof obj.status === 'string' ? obj.status.trim().toUpperCase() : '';
                if (statusVal === 'UNSAT' || statusVal === 'SPEC_CONFLICT') {
                  const reason = typeof obj.reason === 'string'
                    ? obj.reason.trim()
                    : (typeof obj.detail === 'string' ? obj.detail.trim() : '');
                  blocks.push({
                    kind: statusVal,
                    format: 'json',
                    line: fenceStartLine,
                    body: reason,
                    ...(reportFile ? { reportFile } : {}),
                  });
                }
              }
            } catch { /* ignore non-JSON fences */ }
          }
        }
        openFence = null;
        fenceKind = null;
        fenceTag = '';
        fenceBody = [];
      } else if (fenceKind) {
        fenceBody.push(line);
      }
    }
  }

  return blocks;
}

export function extractCheckedHeader(reportText) {
  const text = String(reportText || '').replace(/\r\n?/g, '\n');
  const lines = text.split('\n');
  const checked = [];
  const notChecked = [];
  let openFence = null;

  for (const line of lines) {
    const fenceMatch = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (!openFence) {
      if (fenceMatch) {
        const marker = fenceMatch[1];
        const info = fenceMatch[2] || '';
        if (marker[0] !== '`' || !info.includes('`')) {
          openFence = { ch: marker[0], len: marker.length };
          continue;
        }
      }
      const trimmed = line.trim();
      const cm = /^(?:[-*]\s+)?(?:\*\*)?checked(?:\*\*)?\s*:\s*(.+)$/i.exec(trimmed);
      if (cm) {
        checked.push(cm[1].trim());
        continue;
      }
      const ncm = /^(?:[-*]\s+)?(?:\*\*)?not[\s_-]+checked(?:\*\*)?\s*:\s*(.+)$/i.exec(trimmed);
      if (ncm) {
        notChecked.push(ncm[1].trim());
      }
    } else {
      const closeRe = openFence.ch === '`' ? /^ {0,3}(`{3,})\s*$/ : /^ {0,3}(~{3,})\s*$/;
      const closeMatch = closeRe.exec(line);
      if (closeMatch && closeMatch[1].length >= openFence.len) {
        openFence = null;
      }
    }
  }
  return { checked, notChecked };
}

export function checkStrictOpeningCheckedHeaders(reportText) {
  const text = String(reportText || '').replace(/\r\n?/g, '\n');
  const lines = text.split('\n');
  let openFence = null;
  const openingNonEmpty = [];

  for (const line of lines) {
    const fenceMatch = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
    if (!openFence) {
      if (fenceMatch) {
        const marker = fenceMatch[1];
        const info = fenceMatch[2] || '';
        if (marker[0] !== '`' || !info.includes('`')) {
          openFence = { ch: marker[0], len: marker.length };
          continue;
        }
      }
      const trimmed = line.trim();
      if (!trimmed) continue;
      openingNonEmpty.push(trimmed);
      if (openingNonEmpty.length >= 2) break;
    } else {
      const closeRe = openFence.ch === '`' ? /^ {0,3}(`{3,})\s*$/ : /^ {0,3}(~{3,})\s*$/;
      const closeMatch = closeRe.exec(line);
      if (closeMatch && closeMatch[1].length >= openFence.len) {
        openFence = null;
      }
    }
  }

  if (openingNonEmpty.length < 2) {
    return {
      ok: false,
      detail: '--strict-schema audit-findings-v2 requires opening "checked: <value>" and "not checked: <value>" lines as the first two non-empty lines',
    };
  }
  const line1 = /^checked:\s*(.+)$/.exec(openingNonEmpty[0]);
  const line2 = /^not checked:\s*(.+)$/.exec(openingNonEmpty[1]);
  if (!line1 || !line1[1].trim() || !line2 || !line2[1].trim()) {
    return {
      ok: false,
      detail: '--strict-schema audit-findings-v2 requires literal opening "checked: <value>" (line 1) followed by "not checked: <value>" (line 2) outside code fences',
    };
  }
  return { ok: true, checked: line1[1].trim(), notChecked: line2[1].trim() };
}

function stripJsonFindingsBlocks(text) {
  // Remove fenced JSON blocks that contain "findings" via stateful CommonMark fence scanning so earlier non-JSON fences never mis-pair.
  const lines = String(text || '').split('\n');
  const out = [];
  let openFence = null;
  let isJsonCandidate = false;
  let buf = [];

  for (const line of lines) {
    if (!openFence) {
      const fenceMatch = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
      if (fenceMatch) {
        const marker = fenceMatch[1];
        const info = (fenceMatch[2] || '').trim();
        if (marker[0] !== '`' || !info.includes('`')) {
          openFence = { ch: marker[0], len: marker.length };
          const tag = info.split(/\s+/)[0].toLowerCase();
          isJsonCandidate = tag === '' || tag === 'json' || tag === 'jsonc';
          buf = [line];
          continue;
        }
      }
      out.push(line);
    } else {
      buf.push(line);
      const closeRe = openFence.ch === '`' ? /^ {0,3}(`{3,})\s*$/ : /^ {0,3}(~{3,})\s*$/;
      const closeMatch = closeRe.exec(line);
      if (closeMatch && closeMatch[1].length >= openFence.len) {
        const block = buf.join('\n');
        if (isJsonCandidate && block.includes('"findings"')) {
          out.push('');
        } else {
          for (const bLine of buf) out.push(bLine);
        }
        openFence = null;
        isJsonCandidate = false;
        buf = [];
      }
    }
  }
  for (const bLine of buf) out.push(bLine);
  return out.join('\n');
}

export function parseLineRange(raw) {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 1) return { start: 0, end: 0 };
    return { start: raw, end: raw };
  }
  const str = String(raw ?? '').trim();
  if (!str) return { start: 0, end: 0 };
  const m = /^(?:L)?([1-9]\d*)(?:\s*[-–—]\s*(?:L)?([1-9]\d*))?$/i.exec(str);
  if (!m) return { start: 0, end: 0 };
  const start = Number(m[1]);
  const end = m[2] ? Number(m[2]) : start;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start) {
    return { start: 0, end: 0 };
  }
  return { start, end };
}

function parseMarkdownTableCells(line) {
  const cells = [];
  let start = 0;
  for (let i = 0; i <= line.length; i += 1) {
    if (i === line.length || line[i] === '|') {
      const raw = line.slice(start, i);
      const trimmed = raw.trim();
      const backticked = /^`[^`]+`$/.test(trimmed);
      const val = backticked ? trimmed.slice(1, -1).trim() : trimmed;
      cells.push({ start, end: i, val, backticked });
      start = i + 1;
    }
  }
  return cells;
}

function detectShaHeaderColumns(line) {
  if (!line.includes('|')) return null;
  const cells = parseMarkdownTableCells(line);
  const cols = new Set();
  for (let i = 0; i < cells.length; i += 1) {
    const label = cells[i].val.toLowerCase();
    if (/^(?:sha(?:256)?|commit\s*sha|file\s*sha256?|hash)(?:\s*\([^)]*\))?$/.test(label)) {
      cols.add(i);
    }
  }
  return cols.size > 0 ? cols : null;
}

const TABLE_SEP_RE = /^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$/;

function extractSameLineSha(line, { citeMatchIndex = -1, shaCols = null } = {}) {
  // Capture the entire contiguous token first so an overlong hex string is never silently truncated to 64 chars.
  const labeled = /\bsha256\s*[:=]\s*`?([0-9A-Za-z_-]+)`?/i.exec(line);
  if (labeled) return labeled[1].toLowerCase();
  if (line.includes('|')) {
    const cells = parseMarkdownTableCells(line);
    const citeCellIdx = citeMatchIndex >= 0
      ? cells.findIndex((c) => citeMatchIndex >= c.start && citeMatchIndex < c.end)
      : -1;

    // 1. Dedicated SHA/SHA256 column declared by the table header accepts any FLEXIBLE_SHA_RE (6..64 hex).
    if (shaCols && shaCols.size > 0) {
      for (const colIdx of shaCols) {
        if (colIdx !== citeCellIdx && colIdx >= 0 && colIdx < cells.length) {
          const val = cells[colIdx].val;
          if (FLEXIBLE_SHA_RE.test(val)) return val.toLowerCase();
        }
      }
    }

    // 2. Cell immediately following the single citation cell accepts 6..64 hex if unambiguous
    //    (>=12 hex, hex containing both digit and a-f letter like "7ba3d2", or backticked hex with digit).
    if (citeCellIdx >= 0 && citeCellIdx + 1 < cells.length) {
      const next = cells[citeCellIdx + 1];
      if (FLEXIBLE_SHA_RE.test(next.val)) {
        if (
          next.val.length >= 12
          || /^(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,64}$/i.test(next.val)
          || (next.backticked && /^(?=[0-9a-f]*\d)[0-9a-f]{6,64}$/i.test(next.val))
        ) {
          return next.val.toLowerCase();
        }
      }
    }

    // 3. Fallback scan of remaining table cells (12..64 hex or 8..64 hex with at least one digit).
    for (let i = 0; i < cells.length; i += 1) {
      if (i === citeCellIdx) continue;
      const cell = cells[i].val;
      if (/^[0-9a-f]{12,64}$/i.test(cell)) return cell.toLowerCase();
      if (/^(?=[0-9a-f]*\d)[0-9a-f]{8,64}$/i.test(cell)) return cell.toLowerCase();
    }
  }
  return '';
}

export function extractProseCitations(reportText) {
  const cleaned = stripJsonFindingsBlocks(String(reportText || '').replace(/\r\n?/g, '\n'))
    // Blank out URLs so https://host:8080/a.js:12 does not create bogus citations.
    .replace(/\bhttps?:\/\/[^\s)>"'`]+/gi, ' ');

  const citations = [];
  // Matches:
  //   src/app.mjs:42
  //   src/app.mjs:42-55
  //   app.mjs:10
  //   src/app.mjs#L42-L55
  // Requires either a path separator '/' or a file extension '.ext' so timestamps/words like "Priority:1" are skipped.
  const re = /(?:^|[\s(`|\[,;])((?:[A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+(?:\.[A-Za-z0-9]{1,12}|\/[A-Za-z0-9_.-]+))(?::(\d+)(?:-(\d+))?|#L(\d+)(?:-L?(\d+))?)(?=$|[\s)`|\],;:.!?])/g;

  let pendingShaCols = null;
  let activeShaCols = null;

  for (const line of cleaned.split('\n')) {
    if (!line.includes('|')) {
      pendingShaCols = null;
      activeShaCols = null;
    } else if (TABLE_SEP_RE.test(line)) {
      activeShaCols = pendingShaCols;
      pendingShaCols = null;
      continue;
    } else {
      const hdrCols = detectShaHeaderColumns(line);
      if (hdrCols) {
        pendingShaCols = hdrCols;
      } else {
        pendingShaCols = null;
      }
    }

    const lineHits = [];
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(line)) !== null) {
      const rawFile = m[1];
      if (/^\d+(?:\.\d+)+$/.test(rawFile)) continue;
      if (!rawFile.includes('/') && !/\.[A-Za-z][A-Za-z0-9]{0,11}$/.test(rawFile)) continue;
      const start = parseInt(m[2] ?? m[4], 10);
      const end = parseInt(m[3] ?? m[5] ?? (m[2] ?? m[4]), 10);
      const fileOffset = m[0].indexOf(rawFile);
      lineHits.push({ rawFile, start, end, matchIndex: m.index + (fileOffset >= 0 ? fileOffset : 0) });
    }
    if (lineHits.length === 0) continue;
    // Attach a same-line SHA-256 anchor only when unambiguous (single citation on the line).
    const sameLineSha = lineHits.length === 1
      ? extractSameLineSha(line, { citeMatchIndex: lineHits[0].matchIndex, shaCols: activeShaCols })
      : '';
    for (const hit of lineHits) {
      citations.push({
        source: 'prose',
        rawFile: hit.rawFile,
        start: hit.start,
        end: hit.end,
        sha256: sameLineSha,
        priority: '',
        title: '',
      });
    }
  }
  return citations;
}

function extractDeclaredSlicesCompleted(parsed, executionMeta) {
  const hasTop = Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Object.prototype.hasOwnProperty.call(parsed, 'slices_completed'));
  const hasNested = Boolean(executionMeta && typeof executionMeta === 'object' && !Array.isArray(executionMeta) && Object.prototype.hasOwnProperty.call(executionMeta, 'slices_completed'));
  if (!hasTop && !hasNested) {
    return { present: false, valid: true, conflict: false, ids: [] };
  }
  const parseIdList = (raw) => {
    if (!Array.isArray(raw)) return null;
    const ids = [];
    for (const v of raw) {
      if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 1) return null;
      ids.push(v);
    }
    return ids;
  };
  const topIds = hasTop ? parseIdList(parsed.slices_completed) : null;
  const nestedIds = hasNested ? parseIdList(executionMeta.slices_completed) : null;
  if ((hasTop && topIds === null) || (hasNested && nestedIds === null)) {
    return { present: true, valid: false, conflict: false, ids: [] };
  }
  if (hasTop && hasNested) {
    const topSorted = [...new Set(topIds)].sort((a, b) => a - b);
    const nestedSorted = [...new Set(nestedIds)].sort((a, b) => a - b);
    const sameSet = topSorted.length === nestedSorted.length && topSorted.every((v, i) => v === nestedSorted[i]);
    if (!sameSet) {
      return { present: true, valid: true, conflict: true, ids: nestedIds };
    }
    return { present: true, valid: true, conflict: false, ids: nestedIds };
  }
  return { present: true, valid: true, conflict: false, ids: hasNested ? nestedIds : topIds };
}

function scanFindingsJsonFences(reportText) {
  const lines = String(reportText || '').replace(/\r\n?/g, '\n').split('\n');
  let openFence = null;
  let isJsonFence = false;
  let body = [];
  const fences = [];
  for (const line of lines) {
    if (!openFence) {
      const fenceMatch = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line);
      if (fenceMatch) {
        const marker = fenceMatch[1];
        const info = (fenceMatch[2] || '').trim();
        if (marker[0] !== '`' || !info.includes('`')) {
          openFence = { ch: marker[0], len: marker.length };
          const tag = info.split(/\s+/)[0].toLowerCase();
          isJsonFence = tag === 'json' || tag === 'jsonc' || tag === '';
          body = [];
        }
      }
    } else {
      const closeRe = openFence.ch === '`' ? /^ {0,3}(`{3,})\s*$/ : /^ {0,3}(~{3,})\s*$/;
      const closeMatch = closeRe.exec(line);
      if (closeMatch && closeMatch[1].length >= openFence.len) {
        if (isJsonFence) {
          const raw = body.join('\n').trim();
          if (/"findings"\s*:/.test(raw)) {
            let parsed = null;
            let malformedDetail = '';
            try {
              const obj = JSON.parse(raw);
              if (!obj || typeof obj !== 'object' || Array.isArray(obj) || !Array.isArray(obj.findings)) {
                malformedDetail = 'fenced JSON findings block does not contain an array "findings" property';
              } else {
                parsed = obj;
              }
            } catch {
              malformedDetail = 'fenced JSON findings block failed strict JSON.parse';
            }
            fences.push({ parsed, malformedDetail });
          }
        }
        openFence = null;
        isJsonFence = false;
        body = [];
      } else if (isJsonFence) {
        body.push(line);
      }
    }
  }
  return { fences };
}

function validateDeclaredSlicesCoverage(decl, {
  fileName,
  validSliceIds,
  expectedSliceId = null,
  hasUnsatOrConflict = false,
  claimedBySliceId = null,
}) {
  const errs = [];
  if (!decl || !decl.present) return errs;
  if (!decl.valid) {
    errs.push({
      file: fileName,
      reason: 'invalid-slices-completed',
      detail: `${fileName}: slices_completed must be an array of positive safe integers`,
    });
    return errs;
  }
  if (decl.conflict) {
    errs.push({
      file: fileName,
      reason: 'slice-coverage-mismatch',
      detail: `${fileName}: top-level slices_completed disagrees with execution_meta.slices_completed`,
    });
    return errs;
  }
  const seenInFile = new Set();
  let dupInFile = false;
  for (const id of decl.ids) {
    if (seenInFile.has(id)) dupInFile = true;
    seenInFile.add(id);
  }
  if (dupInFile) {
    errs.push({
      file: fileName,
      reason: 'slice-coverage-mismatch',
      detail: `${fileName}: slices_completed contains duplicate slice IDs (${JSON.stringify(decl.ids)})`,
    });
  }
  if (expectedSliceId !== null) {
    const foreignOrOutOfRange = decl.ids.filter((id) => !validSliceIds.has(id) || id !== expectedSliceId);
    if (foreignOrOutOfRange.length > 0) {
      errs.push({
        file: fileName,
        reason: 'slice-coverage-mismatch',
        detail: `${fileName}: slices_completed ${JSON.stringify(decl.ids)} does not match expected slice ${expectedSliceId}`,
      });
    }
    if (!seenInFile.has(expectedSliceId) && !(hasUnsatOrConflict && decl.ids.length === 0)) {
      errs.push({
        file: fileName,
        reason: 'slice-coverage-mismatch',
        detail: `${fileName}: slices_completed ${JSON.stringify(decl.ids)} omits expected slice ${expectedSliceId}`,
      });
    }
  } else {
    const foreignOrOutOfRange = decl.ids.filter((id) => !validSliceIds.has(id));
    if (foreignOrOutOfRange.length > 0) {
      errs.push({
        file: fileName,
        reason: 'slice-coverage-mismatch',
        detail: `${fileName}: slices_completed ${JSON.stringify(decl.ids)} contains slice ID(s) outside manifest slices ${JSON.stringify([...validSliceIds])}`,
      });
    }
    if (decl.ids.length === 0 && !hasUnsatOrConflict) {
      errs.push({
        file: fileName,
        reason: 'slice-coverage-mismatch',
        detail: `${fileName}: slices_completed [] declares non-completion without an UNSAT/SPEC_CONFLICT block`,
      });
    }
  }
  if (claimedBySliceId) {
    for (const id of seenInFile) {
      if (claimedBySliceId.has(id)) {
        errs.push({
          file: fileName,
          reason: 'duplicate-slice-coverage',
          detail: `${fileName}: slice ${id} already claimed by "${claimedBySliceId.get(id)}"`,
        });
      } else {
        claimedBySliceId.set(id, fileName);
      }
    }
  }
  return errs;
}

function extractStructuredFindings(reportText, { strictSchema = false } = {}) {
  const { fences } = scanFindingsJsonFences(reportText);
  let parsed = null;
  let sourceKind = 'none';
  if (fences.length > 0) {
    const malformed = fences.find((f) => f.malformedDetail);
    if (malformed) {
      return {
        parsed: null,
        sourceKind: 'fenced',
        unfencedFallbackRejected: false,
        citations: [],
        executionMeta: null,
        declaredSlicesCompleted: { present: false, valid: true, conflict: false, ids: [] },
        malformedFindingsJson: true,
        malformedFindingsDetail: malformed.malformedDetail,
      };
    }
    if (fences.length > 1) {
      return {
        parsed: null,
        sourceKind: 'fenced',
        unfencedFallbackRejected: false,
        citations: [],
        executionMeta: null,
        declaredSlicesCompleted: { present: false, valid: true, conflict: false, ids: [] },
        malformedFindingsJson: true,
        malformedFindingsDetail: `found ${fences.length} competing JSON findings fences; expected exactly 1`,
      };
    }
    parsed = fences[0].parsed;
    sourceKind = 'fenced';
  } else {
    const unfenced = parseFindings(reportText);
    if (strictSchema) {
      // A-#10 (A-O-01): strict-schema REQUIRES fenced JSON (sourceKind='fenced'); never silently fall back to unfenced JSON!
      return {
        parsed: null,
        sourceKind: unfenced ? 'unfenced' : 'none',
        unfencedFallbackRejected: Boolean(unfenced),
        citations: [],
        executionMeta: null,
        declaredSlicesCompleted: { present: false, valid: true, conflict: false, ids: [] },
        malformedFindingsJson: false,
        malformedFindingsDetail: '',
      };
    }
    // Legacy unfenced fallback only outside --strict-schema when no top-level JSON findings fence is present.
    parsed = unfenced;
    sourceKind = parsed ? 'unfenced' : 'none';
  }
  if (!parsed) {
    return {
      parsed: null,
      sourceKind,
      unfencedFallbackRejected: false,
      citations: [],
      executionMeta: null,
      declaredSlicesCompleted: { present: false, valid: true, conflict: false, ids: [] },
      malformedFindingsJson: false,
      malformedFindingsDetail: '',
    };
  }

  const citations = [];
  if (Array.isArray(parsed.findings)) {
    for (const item of parsed.findings) {
      if (!item || typeof item !== 'object') continue;
      const rawFile = typeof item.file === 'string' ? item.file.trim() : '';
      const { start, end } = parseLineRange(item.lines ?? item.line);
      const rawSha = typeof item.sha256 === 'string' ? item.sha256.trim().toLowerCase() : '';
      citations.push({
        source: 'json-finding',
        rawFile,
        start,
        end,
        sha256: rawSha,
        priority: typeof item.priority === 'string' ? item.priority.trim().toUpperCase() : '',
        title: typeof item.title === 'string' ? item.title.trim() : '',
      });
    }
  }

  const executionMeta = (parsed.execution_meta && typeof parsed.execution_meta === 'object' && !Array.isArray(parsed.execution_meta))
    ? parsed.execution_meta
    : null;

  return {
    parsed,
    sourceKind,
    unfencedFallbackRejected: false,
    citations,
    executionMeta,
    declaredSlicesCompleted: extractDeclaredSlicesCompleted(parsed, executionMeta),
    malformedFindingsJson: false,
    malformedFindingsDetail: '',
  };
}
// END_BLOCK_TRUNCATION_AND_PARSING

// START_BLOCK_VERIFICATION
function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function shasAreConsistent(a, b) {
  if (!a || !b) return true;
  if (!FLEXIBLE_SHA_RE.test(a) || !FLEXIBLE_SHA_RE.test(b)) return a === b;
  return a === b || a.startsWith(b) || b.startsWith(a);
}

function readBoundedRawRegularFile(filePath, {
  maxBytes = MAX_REPORT_FILE_BYTES,
  label = 'file',
  allowSymlink = false,
  requireSingleLink = false,
} = {}) {
  let targetPath = filePath;
  let expectedLst = null;
  if (!allowSymlink) {
    const check = inspectNoReparsePath(filePath, {
      label,
      allowMissingTail: false,
      allowTilde: false,
      checkPortableSegments: false,
      expectKind: 'file',
      maxFileBytes: maxBytes,
    });
    if (!check.ok) {
      if (check.reason === 'reparse-point') {
        throw new GateRefusalError('reparse-point', label, `Refused symlink/reparse point for ${label}`);
      }
      if (check.reason === 'oversized-file') {
        throw new GateRefusalError('oversized-report', label, `${label} exceeds ${maxBytes} byte limit`);
      }
      throw new Error(check.detail || `Invalid file for ${label}`);
    }
    targetPath = check.canonicalPath;
    expectedLst = lstatSync(targetPath, { bigint: true });
    if (expectedLst.isSymbolicLink() || !expectedLst.isFile()) {
      throw new GateRefusalError('not-regular-file', label, `Expected regular non-symlink file for ${label}`);
    }
  }

  let fd = null;
  try {
    const flags = fsConstants.O_RDONLY | O_NONBLOCK_FLAG | (allowSymlink ? 0 : O_NOFOLLOW_FLAG);
    fd = openSync(targetPath, flags);
    const fstPre = fstatSync(fd, { bigint: true });
    if (!fstPre.isFile()) {
      throw new GateRefusalError('not-regular-file', label, `Expected regular file for ${label}`);
    }
    if (expectedLst && (fstPre.dev !== expectedLst.dev || fstPre.ino !== expectedLst.ino)) {
      throw new GateRefusalError('toctou-mutated', label, `${label} identity changed during open`);
    }
    if (requireSingleLink && fstPre.nlink !== 1n) {
      throw new GateRefusalError('hardlink-refused', label, `Refused hardlinked ${label} (nlink=${fstPre.nlink.toString()})`);
    }
    if (fstPre.size > BigInt(maxBytes)) {
      throw new GateRefusalError('oversized-report', label, `${label} exceeds ${maxBytes} byte limit (${fstPre.size.toString()} bytes)`);
    }
    const chunks = [];
    let totalRead = 0;
    const chunkBuf = Buffer.allocUnsafe(65536);
    while (true) {
      const remainingCap = (maxBytes + 1) - totalRead;
      const toRead = Math.min(chunkBuf.length, remainingCap);
      const n = readSync(fd, chunkBuf, 0, toRead, null);
      if (n <= 0) break;
      totalRead += n;
      if (totalRead > maxBytes) {
        throw new GateRefusalError('oversized-report', label, `${label} grew past ${maxBytes} byte limit during read`);
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
    }
    const fstPost = fstatSync(fd, { bigint: true });
    if (fstPost.dev !== fstPre.dev || fstPost.ino !== fstPre.ino || fstPost.size !== BigInt(totalRead)) {
      throw new GateRefusalError('toctou-mutated', label, `${label} mutated during read`);
    }
    const buf = Buffer.concat(chunks, totalRead);
    const sha256 = createHash('sha256').update(buf).digest('hex');
    return {
      buf,
      bytes: totalRead,
      sha256,
      stat: {
        dev: fstPost.dev.toString(),
        ino: fstPost.ino.toString(),
        size: Number(fstPost.size),
      },
    };
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new GateRefusalError('reparse-point', label, `Refused symlink for ${label}`);
    }
    throw err;
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

export function readBoundedUtf8RegularFile(filePath, {
  maxBytes = MAX_REPORT_FILE_BYTES,
  label = 'file',
  allowSymlink = false,
} = {}) {
  const { buf, bytes } = readBoundedRawRegularFile(filePath, { maxBytes, label, allowSymlink });
  const text = UTF8_FATAL_DECODER.decode(buf);
  return { buf, text, bytes };
}

function inspectWorkspaceFile(rootDir, rel, entry, cache) {
  if (!rootDir || !rel || entry?.synthetic === true) return null;
  const cacheKey = `${rel}|${entry?.redacted ? 'redacted' : 'raw'}`;
  if (cache.has(cacheKey)) return cache.get(cacheKey);
  if (!isSafeRelativeFilePath(rel)) {
    const info = { exists: false, stale: true, reason: 'unsafe-relative-path' };
    cache.set(cacheKey, info);
    return info;
  }
  let realRoot;
  try {
    realRoot = realPathNative(path.resolve(rootDir));
  } catch {
    const info = { exists: false, stale: false, reason: 'workspace-unreadable' };
    cache.set(cacheKey, info);
    return info;
  }
  const abs = path.resolve(rootDir, rel);
  let lst;
  try {
    lst = lstatSync(abs);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      const info = { exists: false, stale: true, reason: 'missing-in-workspace' };
      cache.set(cacheKey, info);
      return info;
    }
    const info = { exists: false, stale: false, reason: 'workspace-unreadable' };
    cache.set(cacheKey, info);
    return info;
  }
  let realFile;
  try {
    realFile = realPathNative(abs);
  } catch (err) {
    const reason = err && err.code === 'ENOENT' ? 'missing-in-workspace' : 'workspace-unreadable';
    const info = { exists: false, stale: reason === 'missing-in-workspace', reason };
    cache.set(cacheKey, info);
    return info;
  }
  if (!isWithinRoot(realFile, realRoot)) {
    const info = { exists: false, stale: true, reason: 'escapes-workspace-root' };
    cache.set(cacheKey, info);
    return info;
  }
  if (!lst.isSymbolicLink() && !lst.isFile()) {
    const info = { exists: false, stale: false, reason: 'workspace-not-regular-file' };
    cache.set(cacheKey, info);
    return info;
  }
  let rawContent;
  try {
    const bounded = readBoundedUtf8RegularFile(realFile, {
      maxBytes: MAX_WORKSPACE_FILE_BYTES,
      label: rel,
      allowSymlink: true,
    });
    rawContent = bounded.text.replace(/\r\n?/g, '\n');
  } catch (err) {
    const reason = err && err.code === 'ENOENT' ? 'missing-in-workspace' : 'workspace-unreadable';
    const info = { exists: false, stale: reason === 'missing-in-workspace', reason };
    cache.set(cacheKey, info);
    return info;
  }
  let comparedContent = rawContent;
  let redactedCompared = false;
  if (entry?.redacted) {
    try {
      const scrubbed = redactContent(rawContent, rel);
      comparedContent = scrubbed.text;
      redactedCompared = true;
    } catch {
      const info = {
        exists: true,
        lines: rawContent.length === 0 ? 0 : rawContent.split('\n').length,
        sha256: '',
        redactedCompared: true,
        redactedCheckFailed: true,
      };
      cache.set(cacheKey, info);
      return info;
    }
  }
  const lines = comparedContent.length === 0 ? 0 : comparedContent.split('\n').length;
  const hash = sha256Hex(comparedContent);
  const info = { exists: true, lines, sha256: hash, redactedCompared };
  cache.set(cacheKey, info);
  return info;
}

function normalizeParsedFindingsForValidation(parsed) {
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.findings)) return parsed;
  return {
    ...parsed,
    findings: parsed.findings.map((f) => {
      if (!f || typeof f !== 'object' || Array.isArray(f)) return f;
      const rawLine = f.lines ?? f.line;
      const linesVal = rawLine !== undefined && rawLine !== null ? String(rawLine) : undefined;
      return {
        ...f,
        ...(f.priority === undefined && f.severity !== undefined ? { priority: f.severity } : {}),
        ...(f.lines === undefined && linesVal !== undefined ? { lines: linesVal } : {}),
        ...(f.scenario === undefined && typeof f.trigger === 'string' ? { scenario: f.trigger } : {}),
        ...(f.evidence === undefined && typeof f.trigger === 'string' ? { evidence: f.trigger } : {}),
      };
    }),
  };
}

function evaluateCitation(c, { manifestByRel, rootDir, workspaceCache, requireSha = true, allowedSliceFiles = null }) {
  const entry = manifestByRel.get(c.resolvedFile) || null;
  const normalizedSha = c.sha256 ? c.sha256.replace(/^0x/i, '').toLowerCase() : '';
  const fileLabel = entry ? entry.rel : c.rawFile;
  // Preserve exact manifest path casing on case-sensitive POSIX hosts so Foo.js and foo.js never collide.
  const anchorFileKey = process.platform === 'win32' ? fileLabel.toLowerCase() : fileLabel;
  const anchorKey = `${anchorFileKey}:${c.start}-${c.end}`;

  const baseRecord = {
    file: fileLabel,
    start: c.start,
    end: c.end,
    source: c.source,
    ...(c.reportFile ? { reportFile: c.reportFile } : {}),
    ...(c.priority ? { priority: c.priority } : {}),
    ...(c.title ? { title: c.title } : {}),
    ...(c.sha256 ? { citedSha256: normalizedSha } : {}),
  };

  if (!entry) {
    return {
      anchorKey,
      normalizedSha,
      bucket: 'unverified',
      record: {
        ...baseRecord,
        reason: 'file-not-in-manifest',
        detail: `Cited file "${c.rawFile}" is not present in manifest.json`,
      },
    };
  }

  if (allowedSliceFiles && !allowedSliceFiles.has(entry.rel)) {
    return {
      anchorKey,
      normalizedSha,
      bucket: 'unverified',
      record: {
        ...baseRecord,
        reason: 'out-of-slice-citation',
        detail: `Cited file "${entry.rel}" is outside this slice's assigned manifest files`,
      },
    };
  }

  if (!(c.start >= 1)) {
    return {
      anchorKey,
      normalizedSha,
      bucket: 'unverified',
      record: {
        ...baseRecord,
        reason: 'missing-line-number',
        maxLines: entry.lines,
        detail: `Citation for "${entry.rel}" is missing a valid positive line number`,
      },
    };
  }

  if (c.end < c.start || c.end > entry.lines) {
    return {
      anchorKey,
      normalizedSha,
      bucket: 'unverified',
      record: {
        ...baseRecord,
        reason: 'line-out-of-range',
        maxLines: entry.lines,
        detail: `Lines ${c.start}-${c.end} exceed "${entry.rel}" bounds (1..${entry.lines})`,
      },
    };
  }

  const sha256Provided = Boolean(normalizedSha);
  let sha256Matched = false;
  if (normalizedSha) {
    if (c.source === 'json-finding') {
      // Structured JSON findings enforce exact 12-hex or 64-hex SHA-256 anchors.
      if (!STRUCTURED_SHA_RE.test(normalizedSha)) {
        return {
          anchorKey,
          normalizedSha,
          bucket: 'unverified',
          record: {
            ...baseRecord,
            reason: 'sha256-invalid-length',
            expectedSha256: entry.sha256Short,
            detail: `Structured JSON finding sha256 "${c.sha256}" must be exact 12-hex or 64-hex (expected "${entry.sha256Short}")`,
          },
        };
      }
      if (!entry.sha256 || !entry.sha256.startsWith(normalizedSha)) {
        return {
          anchorKey,
          normalizedSha,
          bucket: 'unverified',
          record: {
            ...baseRecord,
            reason: 'sha256-mismatch',
            expectedSha256: entry.sha256Short,
            detail: `Cited sha256 "${c.sha256}" does not match manifest "${entry.sha256Short}" for "${entry.rel}"`,
          },
        };
      }
      sha256Matched = true;
    } else {
      // Flexible markdown prose/table citations accept 6..64 hex prefixes.
      if (!FLEXIBLE_SHA_RE.test(normalizedSha) || !entry.sha256 || !entry.sha256.startsWith(normalizedSha)) {
        return {
          anchorKey,
          normalizedSha,
          bucket: 'unverified',
          record: {
            ...baseRecord,
            reason: 'sha256-mismatch',
            expectedSha256: entry.sha256Short,
            detail: `Cited sha256 "${c.sha256}" does not match manifest "${entry.sha256Short}" for "${entry.rel}"`,
          },
        };
      }
      sha256Matched = true;
    }
  }

  let workspaceStatus = null;
  let workspaceHardError = null;
  let drifted = false;
  let missingInWorkspace = false;
  if (rootDir) {
    const ws = inspectWorkspaceFile(rootDir, entry.rel, entry, workspaceCache);
    if (ws && !ws.exists) {
      if (ws.reason === 'missing-in-workspace') {
        missingInWorkspace = true;
        drifted = true;
        workspaceStatus = { changedSinceStage: true, exists: false, reason: ws.reason };
      } else {
        workspaceHardError = ws.reason;
      }
    } else if (ws && ws.redactedCheckFailed) {
      workspaceHardError = 'redaction-check-failed';
    } else if (ws && ws.sha256 !== entry.sha256) {
      drifted = true;
      workspaceStatus = {
        changedSinceStage: true,
        exists: true,
        liveLines: ws.lines,
        ...(ws.sha256 ? { liveSha256Short: ws.sha256.slice(0, 12) } : {}),
        ...(ws.redactedCompared ? { redactedCompared: true } : {}),
      };
    } else if (ws) {
      workspaceStatus = {
        changedSinceStage: false,
        exists: true,
        liveLines: ws.lines,
        ...(ws.redactedCompared ? { redactedCompared: true } : {}),
      };
    }
  }

  if (workspaceHardError) {
    return {
      anchorKey,
      normalizedSha,
      bucket: 'unverified',
      record: {
        ...baseRecord,
        reason: workspaceHardError,
        detail: `Workspace check failed for "${entry.rel}" (${workspaceHardError})`,
      },
    };
  }

  const incompleteReasons = [];
  if (missingInWorkspace) incompleteReasons.push('missing-in-workspace');
  else if (drifted) incompleteReasons.push('stale-against-workspace');
  if (requireSha && !sha256Matched) incompleteReasons.push('missing-sha256');

  if (incompleteReasons.length > 0) {
    const primaryReason = incompleteReasons[0];
    const detailParts = [];
    if (missingInWorkspace) detailParts.push(`file "${entry.rel}" no longer exists in live workspace`);
    else if (drifted) detailParts.push(`live workspace file "${entry.rel}" drifted from manifest ${entry.sha256Short}${workspaceStatus.liveSha256Short ? ` to ${workspaceStatus.liveSha256Short}` : ''}`);
    if (requireSha && !sha256Matched) detailParts.push(`citation omits required non-empty sha256 anchor (expected ${entry.sha256Short})`);
    return {
      anchorKey,
      normalizedSha,
      bucket: 'staleOrIncomplete',
      drifted,
      missingSha: requireSha && !sha256Matched,
      record: {
        ...baseRecord,
        maxLines: entry.lines,
        manifestSha256: entry.sha256Short,
        sha256Provided,
        sha256Matched,
        reason: primaryReason,
        reasons: incompleteReasons,
        detail: detailParts.join('; '),
        ...(workspaceStatus ? { workspace: workspaceStatus } : {}),
      },
    };
  }

  return {
    anchorKey,
    normalizedSha,
    bucket: 'verified',
    record: {
      ...baseRecord,
      maxLines: entry.lines,
      manifestSha256: entry.sha256Short,
      sha256Provided,
      sha256Matched,
      ...(workspaceStatus ? { workspace: workspaceStatus } : {}),
    },
  };
}

function outcomeMergeKey(ev) {
  const r = ev.record;
  const reasonsKey = Array.isArray(r.reasons) ? r.reasons.join(',') : (r.reason || '');
  const shaKey = r.sha256Matched
    ? `ok:${r.manifestSha256 || ''}`
    : (r.sha256Provided === false ? 'omitted' : `raw:${ev.normalizedSha || ''}`);
  const driftKey = r.workspace ? String(Boolean(r.workspace.changedSinceStage)) : 'none';
  return `${ev.bucket}|${ev.anchorKey}|${reasonsKey}|${shaKey}|${driftKey}`;
}

function buildManifestIndex(manifest) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest) || !Array.isArray(manifest.files)) {
    throw new GateRefusalError('invalid-manifest', '<manifest>', 'Invalid manifest: expected object with files[] array');
  }
  if (manifest.schemaVersion !== undefined && manifest.schemaVersion !== 1) {
    throw new GateRefusalError('invalid-manifest', '<manifest>', `Unsupported manifest schemaVersion: ${String(manifest.schemaVersion)}`);
  }
  if (manifest.slices !== undefined) {
    if (!Array.isArray(manifest.slices)) {
      throw new GateRefusalError('invalid-manifest', '<manifest>', 'Invalid manifest: slices must be an array when present');
    }
    const seenSliceIds = new Set();
    for (let i = 0; i < manifest.slices.length; i += 1) {
      const sl = manifest.slices[i];
      if (!sl || typeof sl !== 'object' || Array.isArray(sl)) {
        throw new GateRefusalError('invalid-manifest', '<manifest>', `Invalid manifest.slices[${i}]: expected object`);
      }
      if (sl.sliceId !== undefined) {
        if (typeof sl.sliceId !== 'number' || !Number.isSafeInteger(sl.sliceId) || sl.sliceId < 1) {
          throw new GateRefusalError('invalid-manifest', '<manifest>', `Invalid manifest.slices[${i}].sliceId: expected positive safe integer`);
        }
        if (seenSliceIds.has(sl.sliceId)) {
          throw new GateRefusalError('invalid-manifest', '<manifest>', `Duplicate manifest sliceId: ${sl.sliceId}`);
        }
        seenSliceIds.add(sl.sliceId);
      }
    }
  }
  const manifestByRel = new Map();
  const knownList = [];
  for (let i = 0; i < manifest.files.length; i += 1) {
    const entry = manifest.files[i];
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) || typeof entry.rel !== 'string') {
      throw new GateRefusalError('invalid-manifest', `files[${i}]`, `Invalid manifest files[${i}]: expected object with string rel`);
    }
    if (entry.rel.includes('\\')) {
      throw new GateRefusalError('invalid-manifest', entry.rel, `Invalid manifest files[${i}]: rel "${entry.rel}" must use forward slashes`);
    }
    const rel = entry.rel.replace(/^(?:\.\/)+/, '');
    if (!isSafeRelativeFilePath(rel) || rel !== entry.rel || rel !== entry.rel.trim()) {
      throw new GateRefusalError('invalid-manifest', entry.rel || `files[${i}]`, `Invalid manifest files[${i}]: unsafe or non-canonical relative path "${entry.rel}"`);
    }
    if (manifestByRel.has(rel)) {
      throw new GateRefusalError('invalid-manifest', rel, `Invalid manifest files[${i}]: duplicate relative path "${rel}"`);
    }
    if (typeof entry.lines !== 'number' || !Number.isSafeInteger(entry.lines) || entry.lines < 0) {
      throw new GateRefusalError('invalid-manifest', rel, `Invalid manifest files[${i}] ("${rel}"): lines must be a non-negative safe integer`);
    }
    if (typeof entry.sha256 !== 'string' || !FULL_SHA256_RE.test(entry.sha256)) {
      throw new GateRefusalError('invalid-manifest', rel, `Invalid manifest files[${i}] ("${rel}"): sha256 must be a valid 64-hex digest`);
    }
    const sha256 = entry.sha256.toLowerCase();
    let sha256Short;
    if (entry.sha256Short !== undefined && entry.sha256Short !== null) {
      if (
        typeof entry.sha256Short !== 'string'
        || !FLEXIBLE_SHA_RE.test(entry.sha256Short)
        || !sha256.startsWith(entry.sha256Short.toLowerCase())
      ) {
        throw new GateRefusalError('invalid-manifest', rel, `Invalid manifest files[${i}] ("${rel}"): sha256Short must be a hex prefix of sha256`);
      }
      sha256Short = entry.sha256Short.toLowerCase();
    } else {
      sha256Short = sha256.slice(0, 12);
    }
    manifestByRel.set(rel, {
      ...entry,
      rel,
      lines: entry.lines,
      redacted: Boolean(entry.redacted),
      synthetic: Boolean(entry.synthetic),
      sha256,
      sha256Short,
    });
    knownList.push(rel);
  }
  return { manifestByRel, knownFiles: createKnownFiles(knownList) };
}

function aggregateEvaluatedCitations(evaluated, manifestByRel) {
  // Detect conflicting SHA-256 citations targeting the same path:lines across JSON, markdown, and slice files.
  const byAnchor = new Map();
  for (const ev of evaluated) {
    if (!byAnchor.has(ev.anchorKey)) byAnchor.set(ev.anchorKey, []);
    byAnchor.get(ev.anchorKey).push(ev);
  }

  const conflictedAnchors = new Map();
  for (const [anchorKey, group] of byAnchor.entries()) {
    const uniqueShas = [...new Set(group.map((g) => g.normalizedSha).filter(Boolean))];
    let hasConflict = false;
    for (let i = 0; i < uniqueShas.length && !hasConflict; i += 1) {
      for (let j = i + 1; j < uniqueShas.length; j += 1) {
        if (!shasAreConsistent(uniqueShas[i], uniqueShas[j])) {
          hasConflict = true;
          break;
        }
      }
    }
    if (!hasConflict && uniqueShas.length >= 1) {
      const hasMatch = group.some((g) => g.record.sha256Matched === true);
      const hasMismatch = group.some((g) => g.record.reason === 'sha256-mismatch' || g.record.reason === 'sha256-invalid-length');
      if (hasMatch && hasMismatch) hasConflict = true;
    }
    if (hasConflict) {
      conflictedAnchors.set(anchorKey, { uniqueShas, group });
    }
  }

  const verifiedAnchors = [];
  const staleOrIncompleteAnchors = [];
  const unverifiedOrOutOfRange = [];
  const mergedMap = new Map();
  let staleCount = 0;
  let incompleteCount = 0;

  // Emit explicit conflicting-sha256 errors for every conflicted path:lines (never letting a conflicting anchor pass as verified).
  for (const [anchorKey, { uniqueShas, group }] of conflictedAnchors.entries()) {
    const first = group[0].record;
    const sources = [...new Set(group.map((g) => g.record.source))];
    const reportFiles = [...new Set(group.map((g) => g.record.reportFile).filter(Boolean))];
    const manifestEntry = manifestByRel.get(first.file);
    unverifiedOrOutOfRange.push({
      file: first.file,
      start: first.start,
      end: first.end,
      source: sources[0],
      sources,
      ...(reportFiles.length > 0 ? { reportFiles } : {}),
      ...(first.priority ? { priority: first.priority } : {}),
      ...(first.title ? { title: first.title } : {}),
      reason: 'conflicting-sha256',
      conflictingShas: uniqueShas,
      ...(manifestEntry ? { expectedSha256: manifestEntry.sha256Short } : {}),
      detail: `Conflicting sha256 citations for "${first.file}:${first.start}${first.end > first.start ? `-${first.end}` : ''}" across ${sources.join(' & ')}${reportFiles.length > 0 ? ` (${reportFiles.join(', ')})` : ''}: ${uniqueShas.join(' vs ')}`,
    });
    // Preserve any non-SHA errors (e.g. out-of-range) on the same anchor if present, but suppress conflicted verified/mismatch duplicates.
    for (const ev of group) {
      if (ev.bucket === 'unverified' && ev.record.reason !== 'sha256-mismatch' && ev.record.reason !== 'sha256-invalid-length') {
        const key = outcomeMergeKey(ev);
        if (!mergedMap.has(key)) {
          mergedMap.set(key, ev.record);
          unverifiedOrOutOfRange.push(ev.record);
        }
      }
    }
    void anchorKey;
  }

  // Merge ONLY identical outcomes across non-conflicted citations.
  for (const ev of evaluated) {
    if (conflictedAnchors.has(ev.anchorKey)) continue;
    const key = outcomeMergeKey(ev);
    const existing = mergedMap.get(key);
    if (existing) {
      const existingSources = existing.sources || [existing.source];
      if (!existingSources.includes(ev.record.source)) {
        existing.sources = [...existingSources, ev.record.source];
      }
      if (ev.record.reportFile) {
        const existingFiles = existing.reportFiles || (existing.reportFile ? [existing.reportFile] : []);
        if (!existingFiles.includes(ev.record.reportFile)) {
          existing.reportFiles = [...existingFiles, ev.record.reportFile];
        }
      }
      if (!existing.priority && ev.record.priority) existing.priority = ev.record.priority;
      if (!existing.title && ev.record.title) existing.title = ev.record.title;
      continue;
    }

    const rec = { ...ev.record };
    if (rec.reportFile) rec.reportFiles = [rec.reportFile];
    mergedMap.set(key, rec);
    if (ev.bucket === 'verified') {
      verifiedAnchors.push(rec);
    } else if (ev.bucket === 'staleOrIncomplete') {
      if (ev.drifted) staleCount += 1;
      if (ev.missingSha) incompleteCount += 1;
      staleOrIncompleteAnchors.push(rec);
    } else {
      unverifiedOrOutOfRange.push(rec);
    }
  }

  return {
    verifiedAnchors,
    staleOrIncompleteAnchors,
    unverifiedOrOutOfRange,
    conflictCount: conflictedAnchors.size,
    staleCount,
    incompleteCount,
  };
}

export function getAllowedSliceFiles(manifest, sliceIdx) {
  if (!manifest || typeof manifest !== 'object') return null;
  if (Array.isArray(manifest.slices) && manifest.slices.length > 0) {
    const sl = manifest.slices[sliceIdx];
    if (!sl || !Array.isArray(sl.files) || sl.files.length === 0) return null;
    const set = new Set();
    for (const item of sl.files) {
      if (typeof item === 'string' && item.trim()) {
        set.add(item.replace(/^(?:\.\/)+/, ''));
      } else if (item && typeof item === 'object' && typeof item.rel === 'string' && item.rel.trim()) {
        set.add(item.rel.replace(/^(?:\.\/)+/, ''));
      }
    }
    return set.size > 0 ? set : null;
  }
  // Legacy unsharded manifest without slices[]: restrict strictly to manifest.files[].rel.
  if (Array.isArray(manifest.files) && manifest.files.length > 0) {
    const set = new Set();
    for (const item of manifest.files) {
      if (item && typeof item === 'object' && typeof item.rel === 'string' && item.rel.trim()) {
        set.add(item.rel.replace(/^(?:\.\/)+/, ''));
      }
    }
    return set.size > 0 ? set : null;
  }
  return null;
}

function normalizeOutputLookupKey(name) {
  const nfc = String(name || '').normalize('NFC');
  return process.platform === 'win32' ? nfc.toLowerCase() : nfc;
}

/**
 * DOT-P1-4: Resolve exact single-file slice membership (sliceId + allowedSliceFiles) from validated
 * manifest delivery map or explicit --slice override. Never falls back to unrestricted null allow-all
 * on sharded manifests!
 */
export function resolveSingleFileSliceContext(manifest, reportFileName = '<report>', explicitSliceId = null) {
  const rawSlices = Array.isArray(manifest?.slices) ? manifest.slices : [];
  const sliceEntries = rawSlices.length > 0
    ? rawSlices.map((sl, idx) => ({
      sliceIdx: idx,
      sliceId: Number.isSafeInteger(sl?.sliceId) && sl.sliceId >= 1 ? sl.sliceId : idx + 1,
      allowedSliceFiles: getAllowedSliceFiles(manifest, idx),
    }))
    : [{
      sliceIdx: 0,
      sliceId: 1,
      allowedSliceFiles: getAllowedSliceFiles(manifest, 0),
    }];

  const hasExplicit = explicitSliceId !== null && explicitSliceId !== undefined;
  let explicitEntry = null;
  if (hasExplicit) {
    if (!Number.isSafeInteger(explicitSliceId) || explicitSliceId < 1) {
      return {
        ok: false,
        sliceIdx: null,
        sliceId: null,
        allowedSliceFiles: new Set(),
        error: {
          file: reportFileName,
          reason: 'invalid-slice-id',
          detail: `${reportFileName}: explicit --slice must be a positive integer (got ${String(explicitSliceId)})`,
        },
      };
    }
    explicitEntry = sliceEntries.find((s) => s.sliceId === explicitSliceId) || null;
    if (!explicitEntry) {
      return {
        ok: false,
        sliceIdx: null,
        sliceId: null,
        allowedSliceFiles: new Set(),
        error: {
          file: reportFileName,
          reason: 'invalid-slice-id',
          detail: `${reportFileName}: explicit --slice ${explicitSliceId} is not present in manifest.slices`,
        },
      };
    }
  }

  // Unsharded 1-slice manifest: unambiguous slice 0.
  if (sliceEntries.length === 1) {
    const only = sliceEntries[0];
    return {
      ok: true,
      sliceIdx: only.sliceIdx,
      sliceId: only.sliceId,
      allowedSliceFiles: only.allowedSliceFiles,
      error: null,
    };
  }

  // Sharded manifest (>1 slices): build validated expectedOutputs -> slice mapping.
  const expectedOutputs = Array.isArray(manifest?.delivery?.expectedOutputs)
    ? manifest.delivery.expectedOutputs
    : [];
  const outputMap = new Map();
  let duplicateKey = false;
  if (expectedOutputs.length === sliceEntries.length) {
    for (let idx = 0; idx < expectedOutputs.length; idx += 1) {
      const name = expectedOutputs[idx];
      if (typeof name !== 'string' || !name.trim()) continue;
      const key = normalizeOutputLookupKey(name);
      if (outputMap.has(key)) {
        duplicateKey = true;
        break;
      }
      outputMap.set(key, sliceEntries[idx]);
    }
  }

  if (duplicateKey) {
    return {
      ok: false,
      sliceIdx: null,
      sliceId: null,
      allowedSliceFiles: new Set(),
      error: {
        file: reportFileName,
        reason: 'ambiguous-slice-mapping',
        detail: `${reportFileName}: manifest.delivery.expectedOutputs contains case/NFC-colliding filenames`,
      },
    };
  }

  const baseName = reportFileName && reportFileName !== '<report>' ? path.basename(String(reportFileName)) : null;
  const mappedEntry = baseName ? (outputMap.get(normalizeOutputLookupKey(baseName)) || null) : null;

  if (explicitEntry) {
    if (mappedEntry && mappedEntry.sliceId !== explicitEntry.sliceId) {
      return {
        ok: false,
        sliceIdx: null,
        sliceId: null,
        allowedSliceFiles: new Set(),
        error: {
          file: reportFileName,
          reason: 'slice-mapping-conflict',
          detail: `${reportFileName}: explicit --slice ${explicitEntry.sliceId} conflicts with manifest delivery mapping for "${baseName}" (slice ${mappedEntry.sliceId})`,
        },
      };
    }
    if (!explicitEntry.allowedSliceFiles || explicitEntry.allowedSliceFiles.size === 0) {
      return {
        ok: false,
        sliceIdx: explicitEntry.sliceIdx,
        sliceId: explicitEntry.sliceId,
        allowedSliceFiles: new Set(),
        error: {
          file: reportFileName,
          reason: 'empty-slice-scope',
          detail: `${reportFileName}: slice ${explicitEntry.sliceId} has no assigned manifest files`,
        },
      };
    }
    return {
      ok: true,
      sliceIdx: explicitEntry.sliceIdx,
      sliceId: explicitEntry.sliceId,
      allowedSliceFiles: explicitEntry.allowedSliceFiles,
      error: null,
    };
  }

  if (mappedEntry) {
    if (!mappedEntry.allowedSliceFiles || mappedEntry.allowedSliceFiles.size === 0) {
      return {
        ok: false,
        sliceIdx: mappedEntry.sliceIdx,
        sliceId: mappedEntry.sliceId,
        allowedSliceFiles: new Set(),
        error: {
          file: reportFileName,
          reason: 'empty-slice-scope',
          detail: `${reportFileName}: mapped slice ${mappedEntry.sliceId} has no assigned manifest files`,
        },
      };
    }
    return {
      ok: true,
      sliceIdx: mappedEntry.sliceIdx,
      sliceId: mappedEntry.sliceId,
      allowedSliceFiles: mappedEntry.allowedSliceFiles,
      error: null,
    };
  }

  return {
    ok: false,
    sliceIdx: null,
    sliceId: null,
    allowedSliceFiles: new Set(),
    error: {
      file: reportFileName,
      reason: 'unmapped-slice-output',
      detail: `${reportFileName}: cannot map single-file report to a slice in ${sliceEntries.length}-slice manifest; match an expectedOutputs filename or pass explicit --slice <id>`,
    },
  };
}

/**
 * Unified pure byte/text report validator (DOT-P1-3, DOT-P1-4, DOT-P1-5, A-#10).
 * Called identically by single-file triageDotOutput, directory verifySliceFileHandle / triageDotReportDir,
 * dot-watch, and codex-lane pre-sink spool validation. Zero filesystem writes.
 */
export function verifyReportBytes({
  rawBuf = null,
  reportText = null,
  fileName = '<report>',
  manifest = null,
  manifestByRel = null,
  knownFiles = null,
  rootDir = null,
  workspaceCache = null,
  contract = null,
  allowCrlf = false,
  allowedSliceFiles = null,
  expectedSliceId = null,
  strictSchema = false,
  detectPartial = false,
  expectedBinding = null,
  extraContractErrors = [],
} = {}) {
  const effectiveContract = String(contract || manifest?.contract || 'audit-findings-v2').toLowerCase();
  if (!VALID_CONTRACTS.includes(effectiveContract)) {
    throw new Error(`Invalid contract "${effectiveContract}". Allowed: ${VALID_CONTRACTS.join(', ')}`);
  }

  let mByRel = manifestByRel;
  let kFiles = knownFiles;
  if (!mByRel && manifest) {
    const idx = buildManifestIndex(manifest);
    mByRel = idx.manifestByRel;
    kFiles = idx.knownFiles;
  }

  const hygieneErrors = [];
  const rawBytes = Buffer.isBuffer(rawBuf) ? rawBuf.length : Buffer.byteLength(String(reportText || ''), 'utf8');
  const rawSha256 = Buffer.isBuffer(rawBuf)
    ? createHash('sha256').update(rawBuf).digest('hex')
    : sha256Hex(String(reportText || ''));

  let decodedText = null;
  let partialUtf8 = false;

  if (Buffer.isBuffer(rawBuf)) {
    if (hasUtf8BomBytes(rawBuf)) {
      hygieneErrors.push({
        file: fileName,
        reason: 'utf8-bom',
        detail: `"${fileName}" begins with forbidden UTF-8 BOM [0xEF, 0xBB, 0xBF]`,
      });
    }
    if (rawBuf.includes(0x00)) {
      hygieneErrors.push({
        file: fileName,
        reason: 'null-byte',
        detail: `"${fileName}" contains embedded NUL byte`,
      });
    }
    if (hasBareCrBytes(rawBuf)) {
      hygieneErrors.push({
        file: fileName,
        reason: 'bare-cr',
        detail: `"${fileName}" contains bare CR (0x0D not followed by 0x0A)`,
      });
    } else if ((!allowCrlf || effectiveContract === 'heal-v2') && hasCrlfBytes(rawBuf)) {
      hygieneErrors.push({
        file: fileName,
        reason: 'crlf-not-allowed',
        detail: `"${fileName}" contains CRLF (0x0D 0x0A); strict LF-only line endings required`,
      });
    }
    try {
      decodedText = UTF8_FATAL_DECODER.decode(rawBuf);
    } catch {
      if (detectPartial && hygieneErrors.length === 0) {
        let streamOk = false;
        try {
          new TextDecoder('utf-8', { fatal: true }).decode(rawBuf, { stream: true });
          streamOk = true;
        } catch {
          streamOk = false;
        }
        if (streamOk) partialUtf8 = true;
      }
      if (!partialUtf8) {
        hygieneErrors.push({
          file: fileName,
          reason: 'invalid-utf8',
          detail: `"${fileName}" is not valid UTF-8`,
        });
      }
    }
  } else {
    decodedText = String(reportText || '');
    if (decodedText.startsWith('\uFEFF')) {
      hygieneErrors.push({
        file: fileName,
        reason: 'utf8-bom',
        detail: `"${fileName}" begins with forbidden UTF-8 BOM [0xEF, 0xBB, 0xBF]`,
      });
    }
    if (decodedText.includes('\u0000')) {
      hygieneErrors.push({
        file: fileName,
        reason: 'null-byte',
        detail: `"${fileName}" contains embedded NUL byte`,
      });
    }
    if (/\r(?!\n)/.test(decodedText)) {
      hygieneErrors.push({
        file: fileName,
        reason: 'bare-cr',
        detail: `"${fileName}" contains bare CR (0x0D not followed by 0x0A)`,
      });
    } else if ((!allowCrlf || effectiveContract === 'heal-v2') && decodedText.includes('\r\n')) {
      hygieneErrors.push({
        file: fileName,
        reason: 'crlf-not-allowed',
        detail: `"${fileName}" contains CRLF (0x0D 0x0A); strict LF-only line endings required`,
      });
    }
  }

  if (decodedText === null) {
    return {
      file: fileName,
      bytes: rawBytes,
      sha256: rawSha256,
      contract: effectiveContract,
      citationCheck: effectiveContract === 'heal-v2' ? 'envelope-only' : 'strict-anchors',
      complete: false,
      truncated: true,
      partial: partialUtf8,
      partialUtf8,
      endMarkerFound: false,
      endMarkerAtEnd: false,
      markerInFenceOnly: false,
      trailingTextAfterMarker: false,
      unclosedFence: false,
      malformedReason: partialUtf8 ? 'incomplete-utf8-eof' : hygieneErrors[0].reason,
      hygieneErrors: partialUtf8 ? [] : hygieneErrors,
      contractErrors: [...extraContractErrors],
      executionMeta: null,
      declaredSlicesCompleted: { present: false, valid: true, conflict: false, ids: [] },
      hasStructuredFindings: false,
      findingsCount: 0,
      validFindingsCount: 0,
      unsatBlocks: [],
      hasUnsatOrConflict: false,
      checkedSummary: { checked: [], notChecked: [] },
      evaluated: [],
      healParsed: null,
    };
  }

  const truncation = detectTruncation(decodedText);
  const effectiveAllowCrlf = allowCrlf && effectiveContract !== 'heal-v2';
  const postSentinel = checkStrictPostSentinel(decodedText, truncation, { allowCrlf: effectiveAllowCrlf });
  if (postSentinel.strayPostSentinelBytes) {
    hygieneErrors.push({
      file: fileName,
      reason: 'stray-post-sentinel-bytes',
      detail: `${fileName}: ${postSentinel.detail}`,
    });
  } else if (postSentinel.nonLiteralMarker) {
    hygieneErrors.push({
      file: fileName,
      reason: 'malformed-end-marker',
      detail: `${fileName}: ${postSentinel.detail}`,
    });
  }

  const fileTruncated = truncation.truncated || postSentinel.strayPostSentinelBytes || postSentinel.nonLiteralMarker;
  const fileMalformedReason = truncation.malformedReason
    || (postSentinel.strayPostSentinelBytes ? 'stray-post-sentinel-bytes' : null)
    || (postSentinel.nonLiteralMarker ? 'malformed-end-marker' : null);
  const partial = detectPartial && hygieneErrors.length === 0 && (
    truncation.malformedReason === 'missing-end-marker'
    || truncation.malformedReason === 'unclosed-code-fence'
  );

  // DOT-P1-5: For heal-v2 NEVER run generic extractUnsatBlocks! Use ONLY the single canonical parseHealV2Reply!
  let unsatBlocks = effectiveContract === 'heal-v2' ? [] : extractUnsatBlocks(decodedText, fileName === '<report>' ? null : fileName);
  const checkedSummary = extractCheckedHeader(decodedText);
  const contractErrors = [...extraContractErrors];

  let findingsCount = 0;
  let validFindingsCount = 0;
  let hasStructuredFindings = false;
  let executionMeta = null;
  let declaredSlicesCompleted = { present: false, valid: true, conflict: false, ids: [] };
  const evaluated = [];
  let citationCheck = 'strict-anchors';
  let healParsed = null;

  if (effectiveContract === 'design-md') {
    if (!fileTruncated && (checkedSummary.checked.length === 0 || checkedSummary.notChecked.length === 0)) {
      contractErrors.push({
        file: fileName,
        reason: 'missing-checked-header',
        detail: `${fileName}: design-md contract requires both checked: and not checked: header lines`,
      });
    }
    if (mByRel) {
      const wsCache = workspaceCache || new Map();
      const proseCitations = extractProseCitations(decodedText);
      for (const c of proseCitations) {
        const canon = canonicalizeFilePath(c.rawFile, kFiles) || c.rawFile.replace(/\\/g, '/');
        if (mByRel.has(canon)) {
          evaluated.push(evaluateCitation(
            { ...c, resolvedFile: canon, ...(fileName !== '<report>' ? { reportFile: fileName } : {}) },
            { manifestByRel: mByRel, rootDir, workspaceCache: wsCache, requireSha: false, allowedSliceFiles },
          ));
        }
      }
    }
    citationCheck = evaluated.length > 0 ? 'manifest-anchors-verified' : 'envelope-only';
  } else if (effectiveContract === 'heal-v2') {
    citationCheck = 'envelope-only';
    if (rawBytes > HEAL_V2_MAX_BYTES) {
      contractErrors.push({
        file: fileName,
        reason: 'oversized-report',
        detail: `heal-v2 report exceeds ${HEAL_V2_MAX_BYTES} byte limit (${rawBytes} bytes)`,
      });
    } else if (!fileTruncated && hygieneErrors.length === 0) {
      healParsed = parseHealV2Reply(Buffer.isBuffer(rawBuf) ? rawBuf : decodedText, { expectedBinding });
      if (!healParsed.ok) {
        contractErrors.push({
          file: fileName,
          reason: 'heal-contract-invalid',
          detail: `${fileName}: ${healParsed.detail}`,
        });
      } else if (healParsed.kind === 'Negative') {
        unsatBlocks = [{
          kind: healParsed.negativeKind,
          format: 'fenced',
          line: healParsed.block2Line,
          body: healParsed.rationaleText,
          ...(fileName !== '<report>' ? { reportFile: fileName } : {}),
        }];
      }
    }
  } else {
    // audit-findings-v2 (default)
    const wsCache = workspaceCache || new Map();
    const structured = extractStructuredFindings(decodedText, { strictSchema });
    executionMeta = structured.executionMeta;
    declaredSlicesCompleted = structured.declaredSlicesCompleted;
    hasStructuredFindings = Boolean(structured.parsed);
    const proseCitations = extractProseCitations(decodedText);
    const auditValidation = structured.parsed ? validateAuditFindingsV2(structured.parsed, kFiles || createKnownFiles([])) : null;
    findingsCount = auditValidation ? auditValidation.total : 0;
    validFindingsCount = auditValidation ? auditValidation.validCount : 0;

    if (!fileTruncated && !hasStructuredFindings && structured.malformedFindingsJson) {
      contractErrors.push({
        file: fileName,
        reason: 'malformed-findings-json',
        detail: `${fileName}: ${structured.malformedFindingsDetail || 'fenced JSON findings block is malformed'}`,
      });
    }
    if (!fileTruncated && auditValidation && auditValidation.invalidCount > 0) {
      const sampleErrors = auditValidation.errors.slice(0, 3).join('; ');
      contractErrors.push({
        file: fileName,
        reason: 'invalid-finding-schema',
        detail: `${fileName}: ${auditValidation.invalidCount} of ${findingsCount} structured JSON findings failed audit-findings-v2 schema validation (${sampleErrors})`,
      });
    }

    if (mByRel) {
      for (const c of [...structured.citations, ...proseCitations]) {
        const canon = canonicalizeFilePath(c.rawFile, kFiles) || c.rawFile.replace(/\\/g, '/');
        evaluated.push(evaluateCitation(
          { ...c, resolvedFile: canon, ...(fileName !== '<report>' ? { reportFile: fileName } : {}) },
          { manifestByRel: mByRel, rootDir, workspaceCache: wsCache, requireSha: true, allowedSliceFiles },
        ));
      }
    }

    if (!fileTruncated && unsatBlocks.length === 0 && !hasStructuredFindings && !structured.malformedFindingsJson && evaluated.length === 0) {
      contractErrors.push({
        file: fileName,
        reason: 'missing-findings-payload',
        detail: `${fileName}: audit-findings-v2 requires a structured JSON findings payload or anchored citations (or an explicit UNSAT/SPEC_CONFLICT block)`,
      });
    }

    if (strictSchema && !fileTruncated) {
      const openingCheck = checkStrictOpeningCheckedHeaders(decodedText);
      if (!openingCheck.ok) {
        contractErrors.push({
          file: fileName,
          reason: 'missing-checked-header',
          detail: `${fileName}: ${openingCheck.detail}`,
        });
      }
      if (!hasStructuredFindings && unsatBlocks.length === 0 && !structured.malformedFindingsJson) {
        contractErrors.push({
          file: fileName,
          reason: structured.unfencedFallbackRejected ? 'unfenced-findings-json' : 'missing-structured-findings',
          detail: structured.unfencedFallbackRejected
            ? `${fileName}: --strict-schema audit-findings-v2 requires a fenced \`\`\`json findings block; unfenced JSON is rejected`
            : `${fileName}: --strict-schema audit-findings-v2 requires a fenced JSON findings block (or explicit UNSAT/SPEC_CONFLICT block); prose-only output is rejected`,
        });
      }
      // A-#10 (A-O-01): require execution_meta.slices_completed even on 1-slice manifests (and findings:[]) unless explicit UNSAT/SPEC_CONFLICT!
      if (unsatBlocks.length === 0 && !declaredSlicesCompleted.present) {
        contractErrors.push({
          file: fileName,
          reason: 'missing-slices-completed',
          detail: `${fileName}: --strict-schema audit-findings-v2 requires non-empty execution_meta.slices_completed matching assigned slice`,
        });
      }
    }

    if (!fileTruncated && declaredSlicesCompleted.present && expectedSliceId !== null) {
      const rawSlices = Array.isArray(manifest?.slices) && manifest.slices.length > 0 ? manifest.slices : [{ sliceId: 1 }];
      const validSliceIds = new Set(
        rawSlices.map((sl, idx) => (Number.isSafeInteger(sl?.sliceId) && sl.sliceId >= 1 ? sl.sliceId : idx + 1)),
      );
      const sliceErrs = validateDeclaredSlicesCoverage(declaredSlicesCompleted, {
        fileName,
        validSliceIds,
        expectedSliceId,
        hasUnsatOrConflict: unsatBlocks.length > 0,
      });
      contractErrors.push(...sliceErrs);
    }
  }

  return {
    file: fileName,
    bytes: rawBytes,
    sha256: rawSha256,
    contract: effectiveContract,
    citationCheck,
    complete: !fileTruncated && hygieneErrors.length === 0 && contractErrors.length === 0,
    truncated: fileTruncated,
    partial,
    partialUtf8: false,
    endMarkerFound: truncation.endMarkerFound,
    endMarkerAtEnd: truncation.endMarkerAtEnd && !postSentinel.strayPostSentinelBytes && !postSentinel.nonLiteralMarker,
    markerInFenceOnly: truncation.markerInFenceOnly,
    trailingTextAfterMarker: truncation.trailingTextAfterMarker,
    unclosedFence: truncation.unclosedFence,
    malformedReason: fileMalformedReason || (hygieneErrors[0]?.reason ?? null) || (contractErrors[0]?.reason ?? null),
    hygieneErrors,
    contractErrors,
    executionMeta,
    declaredSlicesCompleted,
    hasStructuredFindings,
    findingsCount,
    validFindingsCount,
    unsatBlocks,
    hasUnsatOrConflict: unsatBlocks.length > 0,
    checkedSummary,
    evaluated,
    healParsed,
  };
}

export function triageDotOutput({
  reportText = null,
  rawBuf = null,
  reportFileName = '<report>',
  manifest,
  rootDir = null,
  contract = null,
  allowCrlf = false,
  strictSchema = false,
  sliceId = null,
  expectedBinding = null,
  fileStat = null,
  fileSha256 = null,
}) {
  const effectiveContract = String(contract || manifest?.contract || 'audit-findings-v2').toLowerCase();
  if (!VALID_CONTRACTS.includes(effectiveContract)) {
    throw new Error(`Invalid contract "${effectiveContract}". Allowed: ${VALID_CONTRACTS.join(', ')}`);
  }
  const { manifestByRel, knownFiles } = buildManifestIndex(manifest);
  const sliceCtx = resolveSingleFileSliceContext(manifest, reportFileName, sliceId);
  const extraContractErrors = sliceCtx.ok ? [] : [sliceCtx.error];

  const vr = verifyReportBytes({
    rawBuf,
    reportText,
    fileName: reportFileName,
    manifest,
    manifestByRel,
    knownFiles,
    rootDir,
    contract: effectiveContract,
    allowCrlf,
    allowedSliceFiles: sliceCtx.allowedSliceFiles,
    expectedSliceId: sliceCtx.sliceId,
    strictSchema,
    detectPartial: false,
    expectedBinding,
    extraContractErrors,
  });

  const {
    verifiedAnchors,
    staleOrIncompleteAnchors,
    unverifiedOrOutOfRange,
    conflictCount,
    staleCount,
    incompleteCount,
  } = aggregateEvaluatedCitations(vr.evaluated, manifestByRel);

  const hardFailures = [...vr.hygieneErrors, ...vr.contractErrors];
  const hasHardFailures = hardFailures.length > 0;
  const complete = !vr.truncated && !hasHardFailures;
  const deliveryOk = complete && unverifiedOrOutOfRange.length === 0 && staleOrIncompleteAnchors.length === 0;
  const hasUnsatOrConflict = vr.unsatBlocks.length > 0;
  const taskDisposition = hasUnsatOrConflict
    ? 'UNSAT_OR_CONFLICT'
    : (deliveryOk ? 'RESOLVED' : 'NOT_EVALUATED');
  // Unresolved reports NEVER report overall ok=true / PASS as approval.
  const ok = deliveryOk && taskDisposition === 'RESOLVED';
  const { driftedFiles, driftOnly } = computeDriftSummary({
    complete,
    hasHardFailures,
    hasUnsatOrConflict,
    missingOutputs: [],
    unverifiedOrOutOfRange,
    staleOrIncompleteAnchors,
    conflictCount,
    incompleteCount,
  });

  const observedAt = new Date().toISOString();
  const evidenceSummary = buildEvidenceSummary({
    artifactBasis: 'inspected-only',
    rootEvidence: evaluateRootEvidenceFromTriage(
      { verifiedAnchors, staleOrIncompleteAnchors, unverifiedOrOutOfRange },
      { rootRequested: Boolean(rootDir) },
    ),
    observedAt,
  });

  return {
    ok,
    deliveryOk,
    taskDisposition,
    citationCheck: vr.citationCheck,
    evidenceSummary,
    complete,
    truncated: vr.truncated,
    hasHardFailures,
    hardFailures,
    hygieneErrors: vr.hygieneErrors,
    contractErrors: vr.contractErrors,
    endMarkerFound: vr.endMarkerFound,
    endMarkerAtEnd: vr.endMarkerAtEnd,
    markerInFenceOnly: vr.markerInFenceOnly,
    trailingTextAfterMarker: vr.trailingTextAfterMarker,
    unclosedFence: vr.unclosedFence,
    malformedReason: vr.malformedReason,
    driftOnly,
    driftedFiles,
    mode: manifest.mode || 'unknown',
    contract: effectiveContract,
    ...(sliceCtx.sliceId !== null ? { resolvedSliceId: sliceCtx.sliceId } : {}),
    ...(fileStat ? { fileStat } : {}),
    sha256: fileSha256 || vr.sha256,
    executionMeta: vr.executionMeta,
    hasStructuredFindings: vr.hasStructuredFindings,
    findingsCount: vr.findingsCount,
    validFindingsCount: vr.validFindingsCount,
    unsatBlocks: vr.unsatBlocks,
    hasUnsatOrConflict,
    checkedSummary: vr.checkedSummary,
    verifiedAnchors,
    staleOrIncompleteAnchors,
    unverifiedOrOutOfRange,
    summary: {
      totalCitations: vr.evaluated.length,
      verifiedCount: verifiedAnchors.length,
      staleOrIncompleteCount: staleOrIncompleteAnchors.length,
      unverifiedCount: unverifiedOrOutOfRange.length,
      conflictCount,
      staleCount,
      incompleteCount,
      unsatBlockCount: vr.unsatBlocks.length,
    },
  };
}

// START_BLOCK_BATCH_REPORT_DIR
export function validateExpectedOutputs(expectedOutputs) {
  const validEntries = [];
  const errors = [];

  if (!Array.isArray(expectedOutputs) || expectedOutputs.length === 0) {
    errors.push({
      file: '<manifest>',
      reason: 'missing-expected-outputs',
      detail: 'manifest.delivery.expectedOutputs must be a non-empty array for --report-dir batch triage',
    });
    return { validEntries, errors };
  }

  if (expectedOutputs.length > MAX_EXPECTED_OUTPUTS) {
    errors.push({
      file: '<manifest>',
      reason: 'too-many-expected-outputs',
      detail: `manifest.delivery.expectedOutputs has ${expectedOutputs.length} entries (max ${MAX_EXPECTED_OUTPUTS})`,
    });
  }

  const seenLower = new Set();
  for (let i = 0; i < Math.min(expectedOutputs.length, MAX_EXPECTED_OUTPUTS); i += 1) {
    const raw = expectedOutputs[i];
    const check = validatePortableOutputFilename(raw, { requireMd: true, maxLen: 132 });
    if (!check.ok) {
      errors.push({
        file: typeof raw === 'string' && raw.trim() && !/[\x00-\x1f\x7f]/.test(raw) ? raw : `<index:${i}>`,
        reason: check.reason,
        detail: `expectedOutputs[${i}]: ${check.detail}`,
      });
      continue;
    }
    const lower = raw.toLowerCase();
    if (seenLower.has(lower)) {
      errors.push({
        file: raw,
        reason: 'duplicate-expected-output',
        detail: `expectedOutputs[${i}] "${raw}" duplicates an earlier expected output entry`,
      });
      continue;
    }
    seenLower.add(lower);
    validEntries.push(raw);
  }

  return { validEntries, errors };
}

const WORKSPACE_ERROR_REASONS = new Set([
  'unsafe-relative-path',
  'workspace-unreadable',
  'escapes-workspace-root',
  'workspace-not-regular-file',
  'redaction-check-failed',
]);

export function evaluateRootEvidenceFromTriage(result, { rootRequested = false } = {}) {
  if (!rootRequested) return 'not-requested';
  if (!result || typeof result !== 'object') return 'not-recorded';
  const verified = Array.isArray(result.verifiedAnchors) ? result.verifiedAnchors : [];
  const stale = Array.isArray(result.staleOrIncompleteAnchors) ? result.staleOrIncompleteAnchors : [];
  const unverified = Array.isArray(result.unverifiedOrOutOfRange) ? result.unverifiedOrOutOfRange : [];

  let checkedLiveCount = 0;
  let hasWorkspaceHardError = false;
  let hasWorkspaceDrift = false;

  for (const v of verified) {
    if (v && v.workspace) checkedLiveCount += 1;
  }
  for (const s of stale) {
    if (s && s.workspace) {
      checkedLiveCount += 1;
      if (s.workspace.changedSinceStage) hasWorkspaceDrift = true;
    }
  }
  for (const u of unverified) {
    if (u && WORKSPACE_ERROR_REASONS.has(u.reason)) {
      checkedLiveCount += 1;
      hasWorkspaceHardError = true;
    }
  }

  if (hasWorkspaceHardError) return 'failed';
  if (hasWorkspaceDrift) return 'drifted';
  if (checkedLiveCount === 0) return 'not-observed';
  return 'cited-anchors-checked';
}

export function buildEvidenceSummary({
  artifactBasis = 'inspected-only',
  rootEvidence = 'not-recorded',
  observedAt = new Date().toISOString(),
  historicalRootEvidence = null,
} = {}) {
  return {
    checker: 'local-host',
    artifactBasis,
    rootEvidence,
    ...(historicalRootEvidence ? { historicalRootEvidence } : {}),
    observedAt,
  };
}

function computeDriftSummary({
  complete,
  hasHardFailures = false,
  hasUnsatOrConflict = false,
  missingOutputs = [],
  unverifiedOrOutOfRange = [],
  staleOrIncompleteAnchors = [],
  conflictCount = 0,
  incompleteCount = 0,
}) {
  const driftedMap = new Map();
  for (const s of staleOrIncompleteAnchors) {
    if (s.workspace && s.workspace.changedSinceStage) {
      if (!driftedMap.has(s.file)) {
        driftedMap.set(s.file, {
          rel: s.file,
          stagedSha: s.manifestSha256 || null,
          liveSha: s.workspace.liveSha256Short || null,
          exists: Boolean(s.workspace.exists),
        });
      }
    }
  }
  const driftedFiles = [...driftedMap.values()];
  const driftOnly = Boolean(
    complete
    && !hasHardFailures
    && !hasUnsatOrConflict
    && missingOutputs.length === 0
    && unverifiedOrOutOfRange.length === 0
    && conflictCount === 0
    && incompleteCount === 0
    && staleOrIncompleteAnchors.length > 0
    && staleOrIncompleteAnchors.every((a) => (a.sha256Matched === true || a.sha256Provided === false) && a.workspace?.changedSinceStage === true),
  );
  return { driftedFiles, driftOnly };
}

export function inspectReportDir(reportDir) {
  const checked = inspectNoReparsePath(reportDir, {
    label: '--report-dir',
    allowMissingTail: false,
    allowTilde: false,
    checkPortableSegments: false,
    expectKind: 'dir',
  });
  if (!checked.ok) {
    const reasonMap = {
      'not-found': 'report-dir-not-found',
      'reparse-point': 'reparse-point',
      'not-a-directory': 'not-a-directory',
      'invalid-path': 'invalid-report-dir',
      'unreadable-path': 'invalid-report-dir',
    };
    return { ok: false, reason: reasonMap[checked.reason] || 'invalid-report-dir', detail: checked.detail };
  }
  return { ok: true, canonicalDir: checked.canonicalPath };
}

export function readBoundedRegularFile(candidatePath, canonicalReportDir, fileName, maxBytes) {
  let lst;
  try {
    lst = lstatSync(candidatePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { present: false };
    }
    if (err && TRANSIENT_STAT_LOCK_CODES.has(err.code)) {
      return {
        present: true,
        transientLock: true,
        lockCode: err.code,
        hardError: { file: fileName, reason: 'file-locked', detail: `Transient lock (${err.code}) inspecting "${fileName}"` },
      };
    }
    return { present: true, hardError: { file: fileName, reason: 'unreadable-report', detail: `Cannot lstat "${fileName}"` } };
  }

  if (lst.isSymbolicLink()) {
    return { present: true, hardError: { file: fileName, reason: 'reparse-point', detail: `Refused symlink/reparse point for "${fileName}"` } };
  }
  if (!lst.isFile()) {
    return { present: true, hardError: { file: fileName, reason: 'not-regular-file', detail: `Expected regular file for "${fileName}"` } };
  }
  if (lst.size > maxBytes) {
    return { present: true, hardError: { file: fileName, reason: 'oversized-report', detail: `"${fileName}" exceeds ${maxBytes} byte limit (${lst.size} bytes)` } };
  }

  const inspectedDir = inspectNoReparsePath(canonicalReportDir, {
    label: '--report-dir',
    allowMissingTail: false,
    expectKind: 'dir',
  });
  if (!inspectedDir.ok) {
    return {
      present: true,
      hardError: {
        file: fileName,
        reason: inspectedDir.reason || 'reparse-point',
        detail: inspectedDir.detail || `Invalid report directory for "${fileName}"`,
      },
    };
  }
  const effectiveReportDir = inspectedDir.canonicalPath;

  let realFile;
  try {
    realFile = realPathNative(candidatePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { present: false };
    }
    if (err && TRANSIENT_STAT_LOCK_CODES.has(err.code)) {
      return {
        present: true,
        transientLock: true,
        lockCode: err.code,
        hardError: { file: fileName, reason: 'file-locked', detail: `Transient lock (${err.code}) canonicalizing "${fileName}"` },
      };
    }
    return { present: true, hardError: { file: fileName, reason: 'reparse-point', detail: `Failed to canonicalize "${fileName}"` } };
  }
  if (pathKey(path.dirname(realFile)) !== pathKey(effectiveReportDir) || !isWithinRoot(realFile, effectiveReportDir)) {
    return { present: true, hardError: { file: fileName, reason: 'reparse-point', detail: `Canonical path of "${fileName}" escaped report directory` } };
  }

  let fd = null;
  try {
    fd = openSync(candidatePath, fsConstants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG);
    const fstPre = fstatSync(fd, { bigint: true });
    if (!fstPre.isFile()) {
      return { present: true, hardError: { file: fileName, reason: 'not-regular-file', detail: `Open handle for "${fileName}" is not a regular file` } };
    }
    if (fstPre.nlink !== 1n) {
      return { present: true, hardError: { file: fileName, reason: 'hardlink-refused', detail: `Refused hardlink for "${fileName}" (nlink=${fstPre.nlink.toString()})` } };
    }
    if (fstPre.size > BigInt(maxBytes)) {
      return { present: true, hardError: { file: fileName, reason: 'oversized-report', detail: `"${fileName}" exceeds ${maxBytes} byte limit (${fstPre.size.toString()} bytes)` } };
    }

    const chunks = [];
    let totalRead = 0;
    const chunkBuf = Buffer.allocUnsafe(65536);
    while (true) {
      const remainingCap = (maxBytes + 1) - totalRead;
      const toRead = Math.min(chunkBuf.length, remainingCap);
      const n = readSync(fd, chunkBuf, 0, toRead, null);
      if (n <= 0) break;
      totalRead += n;
      if (totalRead > maxBytes) {
        return { present: true, hardError: { file: fileName, reason: 'oversized-report', detail: `"${fileName}" grew past ${maxBytes} byte limit during read` } };
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
    }

    const fstPost = fstatSync(fd, { bigint: true });
    if (fstPost.nlink !== 1n) {
      return { present: true, hardError: { file: fileName, reason: 'hardlink-refused', detail: `Refused hardlink for "${fileName}" (nlink=${fstPost.nlink.toString()})` } };
    }
    if (fstPost.dev !== fstPre.dev || fstPost.ino !== fstPre.ino) {
      return { present: true, hardError: { file: fileName, reason: 'toctou-mutated', detail: `"${fileName}" replaced during open-handle read` } };
    }
    if (fstPost.size !== fstPre.size || BigInt(totalRead) !== fstPre.size) {
      return {
        present: true,
        transientWrite: true,
        hardError: { file: fileName, reason: 'toctou-mutated', detail: `"${fileName}" mutated while streaming during open-handle read` },
      };
    }

    return {
      present: true,
      buf: Buffer.concat(chunks, totalRead),
      stat: {
        dev: fstPre.dev.toString(),
        ino: fstPre.ino.toString(),
        nlink: Number(fstPre.nlink),
        size: totalRead,
      },
    };
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { present: false };
    }
    if (err && err.code === 'ELOOP') {
      return { present: true, hardError: { file: fileName, reason: 'reparse-point', detail: `Refused symlink via O_NOFOLLOW for "${fileName}"` } };
    }
    if (err && TRANSIENT_OPEN_LOCK_CODES.has(err.code)) {
      return {
        present: true,
        transientLock: true,
        lockCode: err.code,
        hardError: { file: fileName, reason: 'file-locked', detail: `Transient lock (${err.code}) reading "${fileName}"` },
      };
    }
    return { present: true, hardError: { file: fileName, reason: 'unreadable-report', detail: `Failed reading "${fileName}" (${err?.code || 'IO_ERROR'})` } };
  } finally {
    if (fd !== null) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

export function verifySliceFileHandle(candidatePath, canonicalReportDir, fileName, {
  maxBytes = MAX_REPORT_FILE_BYTES,
  manifest = null,
  manifestByRel = null,
  knownFiles = null,
  rootDir = null,
  workspaceCache = null,
  contract = null,
  allowCrlf = false,
  allowedSliceFiles = null,
  expectedSliceId = null,
  strictSchema = false,
  expectedBinding = null,
} = {}) {
  const effectiveContract = String(contract || manifest?.contract || 'audit-findings-v2').toLowerCase();
  if (!VALID_CONTRACTS.includes(effectiveContract)) {
    throw new Error(`Invalid contract "${effectiveContract}". Allowed: ${VALID_CONTRACTS.join(', ')}`);
  }
  const effectiveCap = effectiveContract === 'heal-v2' ? Math.min(maxBytes, MAX_HEAL_V2_BYTES) : maxBytes;
  const readRes = readBoundedRegularFile(candidatePath, canonicalReportDir, fileName, effectiveCap);

  if (!readRes.present) {
    return {
      file: fileName,
      present: false,
      complete: false,
      truncated: false,
      partial: false,
      malformedReason: 'missing-slice',
      hygieneErrors: [],
      contractErrors: [],
      hasStructuredFindings: false,
      findingsCount: 0,
      validFindingsCount: 0,
      unsatBlocks: [],
      hasUnsatOrConflict: false,
      evaluated: [],
    };
  }

  if (readRes.hardError) {
    const isTransient = Boolean(readRes.transientLock || readRes.transientWrite);
    return {
      file: fileName,
      present: true,
      complete: false,
      truncated: true,
      partial: isTransient,
      transientLock: Boolean(readRes.transientLock),
      transientWrite: Boolean(readRes.transientWrite),
      lockCode: readRes.lockCode || null,
      malformedReason: readRes.hardError.reason,
      hygieneErrors: [readRes.hardError],
      contractErrors: [],
      hasStructuredFindings: false,
      findingsCount: 0,
      validFindingsCount: 0,
      unsatBlocks: [],
      hasUnsatOrConflict: false,
      evaluated: [],
    };
  }

  const vr = verifyReportBytes({
    rawBuf: readRes.buf,
    fileName,
    manifest,
    manifestByRel,
    knownFiles,
    rootDir,
    workspaceCache,
    contract: effectiveContract,
    allowCrlf,
    allowedSliceFiles,
    expectedSliceId,
    strictSchema,
    detectPartial: true,
    expectedBinding,
  });

  return {
    file: fileName,
    present: true,
    bytes: vr.bytes,
    sha256: vr.sha256,
    stat: readRes.stat,
    buf: readRes.buf,
    contract: vr.contract,
    citationCheck: vr.citationCheck,
    complete: vr.complete,
    truncated: vr.truncated,
    partial: vr.partial,
    partialUtf8: vr.partialUtf8,
    endMarkerFound: vr.endMarkerFound,
    endMarkerAtEnd: vr.endMarkerAtEnd,
    malformedReason: vr.malformedReason,
    hygieneErrors: vr.hygieneErrors,
    contractErrors: vr.contractErrors,
    executionMeta: vr.executionMeta,
    _declaredSlicesCompleted: vr.declaredSlicesCompleted,
    hasStructuredFindings: vr.hasStructuredFindings,
    findingsCount: vr.findingsCount,
    validFindingsCount: vr.validFindingsCount,
    unsatBlocks: vr.unsatBlocks,
    hasUnsatOrConflict: vr.hasUnsatOrConflict,
    checkedSummary: vr.checkedSummary,
    evaluated: vr.evaluated,
    healParsed: vr.healParsed,
  };
}

export function triageDotReportDir({
  reportDir,
  manifest,
  rootDir = null,
  maxFileBytes = MAX_REPORT_FILE_BYTES,
  contract = null,
  allowCrlf = false,
  strictSchema = false,
}) {
  const effectiveContract = String(contract || manifest?.contract || 'audit-findings-v2').toLowerCase();
  if (!VALID_CONTRACTS.includes(effectiveContract)) {
    throw new Error(`Invalid contract "${effectiveContract}". Allowed: ${VALID_CONTRACTS.join(', ')}`);
  }
  const { manifestByRel, knownFiles } = buildManifestIndex(manifest);
  const hardFailures = [];

  const dirCheck = inspectReportDir(reportDir);
  if (!dirCheck.ok) {
    hardFailures.push({ file: '<report-dir>', reason: dirCheck.reason, detail: dirCheck.detail });
  }
  const canonicalReportDir = dirCheck.ok ? dirCheck.canonicalDir : null;

  const { validEntries, errors: manifestErrors } = validateExpectedOutputs(manifest.delivery?.expectedOutputs);
  for (const e of manifestErrors) hardFailures.push(e);

  const presentOutputs = [];
  const missingOutputs = [];
  const fileResults = [];
  const allEvaluated = [];
  const allUnsatBlocks = [];
  const workspaceCache = new Map();
  let totalFindingsCount = 0;
  let totalValidFindingsCount = 0;
  let truncatedFileCount = 0;

  if (canonicalReportDir) {
    const claimedBySliceId = new Map();
    const validSliceIds = new Set(
      validEntries.map((_, idx) => (
        Number.isSafeInteger(manifest.slices?.[idx]?.sliceId) && manifest.slices[idx].sliceId >= 1
          ? manifest.slices[idx].sliceId
          : idx + 1
      )),
    );

    for (let idx = 0; idx < validEntries.length; idx += 1) {
      const fileName = validEntries[idx];
      const expectedSliceId = Number.isSafeInteger(manifest.slices?.[idx]?.sliceId) && manifest.slices[idx].sliceId >= 1
        ? manifest.slices[idx].sliceId
        : idx + 1;
      const candidatePath = path.join(canonicalReportDir, fileName);
      const allowedSliceFiles = getAllowedSliceFiles(manifest, idx);
      const sv = verifySliceFileHandle(candidatePath, canonicalReportDir, fileName, {
        maxBytes: maxFileBytes,
        manifest,
        manifestByRel,
        knownFiles,
        rootDir,
        workspaceCache,
        contract: effectiveContract,
        allowCrlf,
        allowedSliceFiles,
        strictSchema,
      });

      if (!sv.present) {
        missingOutputs.push(fileName);
        fileResults.push({
          file: fileName,
          present: false,
          complete: false,
          truncated: false,
          malformedReason: 'missing-slice',
          hygieneErrors: [],
          contractErrors: [],
          hasStructuredFindings: false,
          findingsCount: 0,
          validFindingsCount: 0,
          unsatBlocks: [],
          hasUnsatOrConflict: false,
        });
        continue;
      }

      if (!sv.truncated) {
        const decl = sv._declaredSlicesCompleted
          || extractDeclaredSlicesCompleted(null, sv.executionMeta);
        if (decl.present) {
          const sliceCoverageErrors = validateDeclaredSlicesCoverage(decl, {
            fileName,
            validSliceIds,
            expectedSliceId,
            hasUnsatOrConflict: sv.hasUnsatOrConflict,
            claimedBySliceId,
          });
          if (sliceCoverageErrors.length > 0) {
            sv.contractErrors.push(...sliceCoverageErrors);
            sv.complete = false;
            sv.malformedReason = sv.malformedReason || sliceCoverageErrors[0].reason;
          }
        }
      }

      presentOutputs.push(fileName);
      for (const he of sv.hygieneErrors) hardFailures.push(he);
      for (const ce of sv.contractErrors) hardFailures.push(ce);
      if (sv.truncated) truncatedFileCount += 1;

      for (const ub of sv.unsatBlocks) allUnsatBlocks.push(ub);
      for (const ev of sv.evaluated) allEvaluated.push(ev);
      totalFindingsCount += sv.findingsCount;
      totalValidFindingsCount += sv.validFindingsCount;

      const { buf: _dropBuf, evaluated: _dropEval, _declaredSlicesCompleted: _dropDecl, ...publicFileRec } = sv;
      void _dropBuf;
      void _dropEval;
      void _dropDecl;
      fileResults.push(publicFileRec);
    }
  }

  const {
    verifiedAnchors,
    staleOrIncompleteAnchors,
    unverifiedOrOutOfRange,
    conflictCount,
    staleCount,
    incompleteCount,
  } = aggregateEvaluatedCitations(allEvaluated, manifestByRel);

  const hasHardFailures = hardFailures.length > 0;
  const anyTruncated = truncatedFileCount > 0;
  const complete = !hasHardFailures && missingOutputs.length === 0 && !anyTruncated;
  const deliveryOk = complete && unverifiedOrOutOfRange.length === 0 && staleOrIncompleteAnchors.length === 0;
  const hasUnsatOrConflict = allUnsatBlocks.length > 0;
  const taskDisposition = hasUnsatOrConflict
    ? 'UNSAT_OR_CONFLICT'
    : (deliveryOk ? 'RESOLVED' : 'NOT_EVALUATED');
  const ok = deliveryOk && taskDisposition === 'RESOLVED';
  const citationCheck = effectiveContract === 'heal-v2'
    ? 'envelope-only'
    : (effectiveContract === 'design-md'
      ? (allEvaluated.length > 0 ? 'manifest-anchors-verified' : 'envelope-only')
      : 'strict-anchors');

  const { driftedFiles, driftOnly } = computeDriftSummary({
    complete,
    hasHardFailures,
    hasUnsatOrConflict,
    missingOutputs,
    unverifiedOrOutOfRange,
    staleOrIncompleteAnchors,
    conflictCount,
    incompleteCount,
  });

  const observedAt = new Date().toISOString();
  const evidenceSummary = buildEvidenceSummary({
    artifactBasis: 'inspected-only',
    rootEvidence: evaluateRootEvidenceFromTriage(
      { verifiedAnchors, staleOrIncompleteAnchors, unverifiedOrOutOfRange },
      { rootRequested: Boolean(rootDir) },
    ),
    observedAt,
  });

  return {
    batch: true,
    ok,
    deliveryOk,
    taskDisposition,
    citationCheck,
    evidenceSummary,
    complete,
    truncated: anyTruncated,
    hasHardFailures,
    hardFailures,
    driftOnly,
    driftedFiles,
    mode: manifest.mode || 'unknown',
    contract: effectiveContract,
    deliveryKind: manifest.delivery?.kind || null,
    expectedOutputs: validEntries,
    presentOutputs,
    missingOutputs,
    files: fileResults,
    findingsCount: totalFindingsCount,
    validFindingsCount: totalValidFindingsCount,
    unsatBlocks: allUnsatBlocks,
    hasUnsatOrConflict,
    verifiedAnchors,
    staleOrIncompleteAnchors,
    unverifiedOrOutOfRange,
    summary: {
      expectedCount: validEntries.length,
      presentCount: presentOutputs.length,
      missingCount: missingOutputs.length,
      hardFailureCount: hardFailures.length,
      truncatedFileCount,
      unsatBlockCount: allUnsatBlocks.length,
      totalCitations: allEvaluated.length,
      verifiedCount: verifiedAnchors.length,
      staleOrIncompleteCount: staleOrIncompleteAnchors.length,
      unverifiedCount: unverifiedOrOutOfRange.length,
      conflictCount,
      staleCount,
      incompleteCount,
    },
  };
}
// END_BLOCK_BATCH_REPORT_DIR
// END_BLOCK_VERIFICATION

// START_BLOCK_FORMAT_AND_CLI
function escapeMarkdownInline(raw, maxLen = 400) {
  const cleaned = stripUnsafeChars(String(raw ?? ''))
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/ {2,}/g, ' ')
    .trim();
  const capped = cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
  return capped.replace(/[\\`*_[\]<>]/g, '\\$&');
}

function formatCodeSpan(raw, maxLen = 200) {
  const cleaned = stripUnsafeChars(String(raw ?? ''))
    .replace(/[\r\n\t]+/g, ' ')
    .trim();
  const capped = cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
  return `\`${capped.replace(/`/g, "'")}\``;
}

export function formatMarkdownReport(result) {
  const verdictLabel = result.hasUnsatOrConflict
    ? 'UNSAT_OR_CONFLICT'
    : (result.ok ? 'PASS' : (result.driftOnly ? 'DRIFT_ONLY' : 'FAIL'));
  const deliveryLabel = result.deliveryOk ? 'VALID' : (result.driftOnly ? 'DRIFT_ONLY' : 'INVALID');
  const dispositionLabel = result.taskDisposition || (result.hasUnsatOrConflict ? 'UNSAT_OR_CONFLICT' : (result.ok ? 'RESOLVED' : 'NOT_EVALUATED'));
  const citationsLine = result.citationCheck === 'envelope-only'
    ? `- **Citations:** not evaluated (${result.citationCheck} contract)`
    : `- **Citations:** ${result.summary.verifiedCount} verified / ${result.summary.staleOrIncompleteCount} stale or incomplete (${result.summary.staleCount} drifted, ${result.summary.incompleteCount} missing SHA-256) / ${result.summary.unverifiedCount} unverified or conflicting (${result.summary.conflictCount} SHA conflicts; ${result.summary.totalCitations} raw citations inspected)`;
  const ev = result.evidenceSummary && typeof result.evidenceSummary === 'object' && !Array.isArray(result.evidenceSummary)
    ? result.evidenceSummary
    : null;
  const evidenceBasisLine = ev
    ? `- **Evidence Basis:** ${escapeMarkdownInline(ev.checker || 'local-host')} (${escapeMarkdownInline(ev.artifactBasis || 'not-recorded')}; root: ${escapeMarkdownInline(ev.rootEvidence || 'not-recorded')}${ev.observedAt ? `; observed: ${escapeMarkdownInline(ev.observedAt)}` : ''})`
    : '- **Evidence Basis:** local-host (not-recorded; root: not-recorded)';

  if (result.batch) {
    const lines = [
      `# Dot Harness Batch Report Validation (mode: ${formatCodeSpan(result.mode)}, delivery: ${formatCodeSpan(result.deliveryKind || 'local-disk')})`,
      '',
      `- **Overall Verdict:** ${verdictLabel}`,
      `- **Delivery & Hygiene:** ${deliveryLabel} (${result.summary.presentCount}/${result.summary.expectedCount} present, ${result.summary.missingCount} missing, ${result.summary.hardFailureCount} hard failures, ${result.summary.truncatedFileCount} truncated)`,
      `- **Task Disposition:** ${dispositionLabel}`,
      citationsLine,
      evidenceBasisLine,
      `- **Structured JSON Findings:** ${result.findingsCount} parsed (${result.validFindingsCount} schema-valid)`,
      `- **UNSAT / SPEC_CONFLICT Blocks:** ${result.summary.unsatBlockCount}`,
      '',
      '## Slice Files',
    ];
    if (result.files.length === 0) {
      lines.push('- *(none)*');
    } else {
      for (const f of result.files) {
        const status = !f.present
          ? 'MISSING'
          : (f.complete ? `HYGIENE OK (${f.bytes} B, sha256=${f.sha256.slice(0, 12)})` : `FAILED (${escapeMarkdownInline(f.malformedReason || f.hygieneErrors.map((e) => e.reason).join(', '))})`);
        const unsatNote = f.hasUnsatOrConflict ? ` [${f.unsatBlocks.map((u) => u.kind).join(', ')}]` : '';
        lines.push(`- ${formatCodeSpan(f.file)}: ${status}${unsatNote}`);
      }
    }
    if (result.hardFailures.length > 0) {
      lines.push('', '## Hard Hygiene / Security Rejections');
      for (const h of result.hardFailures) {
        lines.push(`- ${formatCodeSpan(h.file)} — **${escapeMarkdownInline(h.reason)}**: ${escapeMarkdownInline(h.detail)}`);
      }
    }
    if (result.unsatBlocks.length > 0) {
      lines.push('', '## UNSAT / SPEC_CONFLICT Blocks');
      for (const u of result.unsatBlocks) {
        const src = u.reportFile ? ` (${formatCodeSpan(u.reportFile)})` : '';
        lines.push(`- **${escapeMarkdownInline(u.kind)}**${src}: ${escapeMarkdownInline(u.body || '(see block)')}`);
      }
    }
    lines.push('', '## Verified Anchors');
    if (result.verifiedAnchors.length === 0) {
      lines.push('- *(none)*');
    } else {
      for (const v of result.verifiedAnchors) {
        const range = v.end > v.start ? `${v.start}-${v.end}` : `${v.start}`;
        const prio = v.priority ? `[${escapeMarkdownInline(v.priority)}] ` : '';
        const title = v.title ? ` — ${escapeMarkdownInline(v.title)}` : '';
        const redNote = v.workspace?.redactedCompared ? ', redacted-recheck OK' : '';
        const shaLabel = v.sha256Matched
          ? `sha256=${v.manifestSha256} OK`
          : 'line bounds verified; SHA omitted';
        lines.push(`- ${prio}${formatCodeSpan(`${v.file}:${range}`)} (1..${v.maxLines}, ${shaLabel}${redNote})${title}`);
      }
    }
    lines.push('', '## Stale or Incomplete Anchors');
    if (result.staleOrIncompleteAnchors.length === 0) {
      lines.push('- *(none)*');
    } else {
      for (const s of result.staleOrIncompleteAnchors) {
        const range = s.end > s.start ? `${s.start}-${s.end}` : `${s.start}`;
        const prio = s.priority ? `[${escapeMarkdownInline(s.priority)}] ` : '';
        lines.push(`- ${prio}${formatCodeSpan(`${s.file}:${range}`)} — **${escapeMarkdownInline(s.reasons.join(', '))}**: ${escapeMarkdownInline(s.detail)}`);
      }
    }
    lines.push('', '## Unverified or Out-of-Range Claims');
    if (result.unverifiedOrOutOfRange.length === 0) {
      lines.push('- *(none)*');
    } else {
      for (const u of result.unverifiedOrOutOfRange) {
        const range = u.start > 0 ? (u.end > u.start ? `:${u.start}-${u.end}` : `:${u.start}`) : '';
        lines.push(`- ${formatCodeSpan(`${u.file}${range}`)} — **${escapeMarkdownInline(u.reason)}**: ${escapeMarkdownInline(u.detail)}`);
      }
    }
    lines.push('');
    return lines.join('\n');
  }

  const completenessNote = result.complete
    ? 'COMPLETE (standalone final `<!-- END_OF_REPORT -->` verified)'
    : (result.truncated
      ? `TRUNCATED (${escapeMarkdownInline(result.malformedReason)}; endMarkerAtEnd=${result.endMarkerAtEnd}, unclosedFence=${result.unclosedFence}) — output ended before standalone sentinel`
      : `CONTRACT/SCHEMA REJECTED (${escapeMarkdownInline(result.malformedReason)}) — report is complete but failed contract validation`);

  const lines = [
    `# Dot Harness Report Validation (mode: ${formatCodeSpan(result.mode)})`,
    '',
    `- **Overall Verdict:** ${verdictLabel}`,
    `- **Delivery & Hygiene:** ${deliveryLabel}`,
    `- **Task Disposition:** ${dispositionLabel}`,
    `- **Completeness:** ${completenessNote}`,
    citationsLine,
    evidenceBasisLine,
    `- **Structured JSON Findings:** ${result.findingsCount} parsed (${result.validFindingsCount} schema-valid)`,
  ];

  if (result.hasUnsatOrConflict) {
    lines.push(`- **UNSAT / SPEC_CONFLICT Blocks:** ${result.unsatBlocks.map((u) => escapeMarkdownInline(u.kind)).join(', ')}`);
  }

  if (result.executionMeta) {
    lines.push(`- **Self-reported execution_meta (unverified claim):** ${formatCodeSpan(JSON.stringify(result.executionMeta), 300)}`);
  }

  if (result.hardFailures && result.hardFailures.length > 0) {
    lines.push('', '## Contract / Schema Failures');
    for (const h of result.hardFailures) {
      lines.push(`- ${formatCodeSpan(h.file)} — **${escapeMarkdownInline(h.reason)}**: ${escapeMarkdownInline(h.detail)}`);
    }
  }

  if (result.unsatBlocks && result.unsatBlocks.length > 0) {
    lines.push('', '## UNSAT / SPEC_CONFLICT Blocks');
    for (const u of result.unsatBlocks) {
      lines.push(`- **${escapeMarkdownInline(u.kind)}** (${escapeMarkdownInline(u.format)}): ${escapeMarkdownInline(u.body || '(see block)')}`);
    }
  }

  lines.push('', '## Verified Anchors');
  if (result.verifiedAnchors.length === 0) {
    lines.push('- *(none)*');
  } else {
    for (const v of result.verifiedAnchors) {
      const range = v.end > v.start ? `${v.start}-${v.end}` : `${v.start}`;
      const prio = v.priority ? `[${escapeMarkdownInline(v.priority)}] ` : '';
      const title = v.title ? ` — ${escapeMarkdownInline(v.title)}` : '';
      const redNote = v.workspace?.redactedCompared ? ', redacted-recheck OK' : '';
      const shaLabel = v.sha256Matched
        ? `sha256=${v.manifestSha256} OK`
        : 'line bounds verified; SHA omitted';
      lines.push(`- ${prio}${formatCodeSpan(`${v.file}:${range}`)} (1..${v.maxLines}, ${shaLabel}${redNote})${title}`);
    }
  }

  lines.push('', '## Stale or Incomplete Anchors');
  if (result.staleOrIncompleteAnchors.length === 0) {
    lines.push('- *(none)*');
  } else {
    for (const s of result.staleOrIncompleteAnchors) {
      const range = s.end > s.start ? `${s.start}-${s.end}` : `${s.start}`;
      const prio = s.priority ? `[${escapeMarkdownInline(s.priority)}] ` : '';
      lines.push(`- ${prio}${formatCodeSpan(`${s.file}:${range}`)} — **${escapeMarkdownInline(s.reasons.join(', '))}**: ${escapeMarkdownInline(s.detail)}`);
    }
  }

  lines.push('', '## Unverified or Out-of-Range Claims');
  if (result.unverifiedOrOutOfRange.length === 0) {
    lines.push('- *(none)*');
  } else {
    for (const u of result.unverifiedOrOutOfRange) {
      const range = u.start > 0 ? (u.end > u.start ? `:${u.start}-${u.end}` : `:${u.start}`) : '';
      lines.push(`- ${formatCodeSpan(`${u.file}${range}`)} — **${escapeMarkdownInline(u.reason)}**: ${escapeMarkdownInline(u.detail)}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

export function parseArgs(argv) {
  const opts = {
    report: null,
    reportDir: null,
    manifest: null,
    root: null,
    contract: null,
    sliceId: null,
    separateDrift: false,
    allowCrlf: false,
    format: 'markdown',
    strict: false,
    strictSchema: false,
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
    if (arg === '--json') { opts.format = 'json'; continue; }
    if (arg === '--strict') { opts.strict = true; continue; }
    if (arg === '--strict-schema') { opts.strictSchema = true; continue; }
    if (arg === '--separate-drift') { opts.separateDrift = true; continue; }
    if (arg === '--allow-crlf') { opts.allowCrlf = true; continue; }
    if (arg === '--report') { opts.report = needVal('--report'); continue; }
    if (arg === '--report-dir') { opts.reportDir = needVal('--report-dir'); continue; }
    if (arg === '--manifest') { opts.manifest = needVal('--manifest'); continue; }
    if (arg === '--root') { opts.root = needVal('--root'); continue; }
    if (arg === '--slice') {
      const raw = needVal('--slice').trim();
      if (!/^[1-9][0-9]*$/.test(raw)) throw new Error(`Invalid --slice "${raw}". Must be a positive integer.`);
      opts.sliceId = Number(raw);
      continue;
    }
    if (arg === '--contract') {
      const c = needVal('--contract').trim().toLowerCase();
      if (!VALID_CONTRACTS.includes(c)) throw new Error(`Invalid --contract "${c}". Use: ${VALID_CONTRACTS.join(', ')}`);
      opts.contract = c;
      continue;
    }
    if (arg === '--format') {
      const fmt = needVal('--format').trim().toLowerCase();
      if (fmt !== 'json' && fmt !== 'markdown') throw new Error(`Invalid --format "${fmt}". Use json or markdown.`);
      opts.format = fmt;
      continue;
    }
    throw new Error(`Unknown argument: ${arg}`);
  }
  return opts;
}

function usageText() {
  return [
    'Usage:',
    '  dot-triage --report <response.md> --manifest <manifest.json> [options]',
    '  dot-triage --report-dir <local-out-dir> --manifest <manifest.json> [options]',
    '',
    'Options:',
    '  --report <file>       Saved single markdown output (mutually exclusive with --report-dir; bounded 16 MiB strict UTF-8 read)',
    '  --report-dir <dir>    Batch verify all expectedOutputs[] from manifest.json inside local-disk output dir',
    '  --manifest <file>     Staged manifest.json emitted by dot-stage (required; bounded 16 MiB strict UTF-8 read)',
    '  --root <dir>          Optional live workspace root to detect drift since staging (re-redacts when manifest marks redacted)',
    '  --slice <id>          Optional explicit 1-based slice ID for single-file --report on sharded manifests (cannot conflict with mapped expectedOutputs basename)',
    '  --contract <kind>     audit-findings-v2 (default) | design-md | heal-v2 (defaults to manifest.contract)',
    '  --separate-drift      Exit 3 (DRIFT_ONLY) strictly when every anchor matched its manifest SHA and only workspace drift occurred (all other failures stay exit 2)',
    '  --allow-crlf          Allow CRLF line endings (default: strict LF-only)',
    '  --format <fmt>        markdown (default) | json',
    '  --json                Shorthand for --format json',
    '  --strict              Exit 2 if any report is missing, truncated, malformed, unresolved (UNSAT/SPEC_CONFLICT), or has stale/incomplete/unverified/conflicting anchors',
    '  --strict-schema       Enforce full audit-findings-v2 schema (opening checked:/not checked: headers, fenced JSON findings only, and execution_meta.slices_completed on single- and multi-slice manifests)',
    '',
    'Exit Codes:',
    '  0  Validation passed (or non-strict report emitted without hard failures)',
    '  1  CLI usage or I/O error',
    '  2  Hard hygiene/security/contract failure, tampered output, or strict validation/unresolved failure',
    '  3  Pure workspace drift only (when --separate-drift is passed)',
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

export function resolveCliExitCode(result, { strict = false, separateDrift = false } = {}) {
  if (result.hasHardFailures) return 2;
  const enforce = strict || separateDrift;
  if (!enforce) return 0;
  if (separateDrift && result.driftOnly && !result.hasUnsatOrConflict) return 3;
  if (
    (result.batch && Array.isArray(result.missingOutputs) && result.missingOutputs.length > 0)
    || result.truncated
    || result.hasUnsatOrConflict
    || (Array.isArray(result.unverifiedOrOutOfRange) && result.unverifiedOrOutOfRange.length > 0)
    || (Array.isArray(result.staleOrIncompleteAnchors) && result.staleOrIncompleteAnchors.length > 0)
  ) {
    return 2;
  }
  return 0;
}

export function runCli(argv = process.argv.slice(2)) {
  try {
    const opts = parseArgs(argv);
    if (opts.help) {
      process.stdout.write(`${usageText()}\n`);
      return 0;
    }
    checkNodeVersion();
    if (opts.report && opts.reportDir) {
      throw new Error('Cannot combine --report and --report-dir; choose one mode');
    }
    if ((!opts.report && !opts.reportDir) || !opts.manifest) {
      throw new Error('Specify --report <file> or --report-dir <dir> together with --manifest <file>');
    }
    if (!existsSync(opts.manifest)) throw new Error(`Manifest file not found: ${opts.manifest}`);

    const manifestFile = readBoundedUtf8RegularFile(opts.manifest, {
      maxBytes: MAX_REPORT_FILE_BYTES,
      label: '--manifest',
      allowSymlink: false,
    });
    const manifest = JSON.parse(manifestFile.text);
    const effectiveContract = String(opts.contract || manifest?.contract || 'audit-findings-v2').toLowerCase();
    if (!VALID_CONTRACTS.includes(effectiveContract)) {
      throw new Error(`Invalid contract "${effectiveContract}". Allowed: ${VALID_CONTRACTS.join(', ')}`);
    }

    let result;
    if (opts.reportDir) {
      result = triageDotReportDir({
        reportDir: opts.reportDir,
        manifest,
        rootDir: opts.root,
        contract: opts.contract,
        allowCrlf: opts.allowCrlf,
        strictSchema: opts.strictSchema,
      });
    } else {
      if (!existsSync(opts.report)) throw new Error(`Report file not found: ${opts.report}`);
      const reportCap = effectiveContract === 'heal-v2' ? MAX_HEAL_V2_BYTES : MAX_REPORT_FILE_BYTES;
      const reportFile = readBoundedRawRegularFile(opts.report, {
        maxBytes: reportCap,
        label: '--report',
        allowSymlink: false,
        requireSingleLink: true,
      });
      result = triageDotOutput({
        rawBuf: reportFile.buf,
        reportFileName: path.basename(opts.report),
        manifest,
        rootDir: opts.root,
        contract: opts.contract,
        allowCrlf: opts.allowCrlf,
        strictSchema: opts.strictSchema,
        sliceId: opts.sliceId,
        fileStat: reportFile.stat,
        fileSha256: reportFile.sha256,
      });
    }

    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stdout.write(formatMarkdownReport(result));
    }

    return resolveCliExitCode(result, opts);
  } catch (err) {
    process.stderr.write(`Error: ${err?.message || String(err)}\n`);
    return err instanceof GateRefusalError ? (err.exitCode || 2) : 1;
  }
}

if (isMainModule()) {
  process.exitCode = runCli(process.argv.slice(2));
}
// END_BLOCK_FORMAT_AND_CLI
