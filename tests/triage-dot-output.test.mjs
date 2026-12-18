// START_MODULE_CONTRACT
// PURPOSE: Dedicated CLI and API exit-code & triage integrity test suite for scripts/triage-dot-output.mjs.
// SCOPE: CLI exit codes 0 (verified pass), 1 (usage/IO/oversized), 2 (hard fail / tampered / unresolved UNSAT under --strict / empty silent audit-findings-v2 / strict LF CRLF), 3 (--separate-drift pure drift); separated deliveryOk vs taskDisposition; design-md manifest anchor verification vs envelope-only reporting; verifySliceFileHandle contract inheritance; anchored parseLineRange & full-token SHA capture; Markdown escaping; and exact POSIX case anchor keying.
// DEPENDS: node:test, node:assert/strict, node:child_process, node:fs, node:os, node:path, ../scripts/stage-dot-pack.mjs, ../scripts/triage-dot-output.mjs.
// LINKS: ../scripts/triage-dot-output.mjs; ../bin/dot-harness.mjs.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { after } from 'node:test';
import { fileURLToPath } from 'node:url';

import { END_OF_REPORT_MARKER, stageDotPack } from '../scripts/stage-dot-pack.mjs';
import {
  formatMarkdownReport,
  parseLineRange,
  triageDotOutput,
  triageDotReportDir,
  verifySliceFileHandle,
} from '../scripts/triage-dot-output.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..');
const TRIAGE_CLI = path.join(REPO_ROOT, 'scripts', 'triage-dot-output.mjs');
const HARNESS_BIN = path.join(REPO_ROOT, 'bin', 'dot-harness.mjs');

const scratchRoot = (realpathSync.native || realpathSync)(mkdtempSync(path.join(os.tmpdir(), 'dot-harness-triage-test-')));
after(() => rmSync(scratchRoot, { recursive: true, force: true }));

function runTriage(args, { useUnified = false } = {}) {
  const entry = useUnified ? [HARNESS_BIN, 'triage', ...args] : [TRIAGE_CLI, ...args];
  return spawnSync(process.execPath, entry, { encoding: 'utf8', windowsHide: true });
}

test('CLI exit codes (0/1/2/3), separated deliveryOk vs taskDisposition on UNSAT, and empty silent audit-findings-v2 refusal', () => {
  const base = path.join(scratchRoot, 'cli-exits');
  const repo = path.join(base, 'repo');
  const sink = path.join(base, 'sink');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  mkdirSync(sink, { recursive: true });
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 1;\nexport const b = 2;\n', 'utf8');

  const staged = stageDotPack({
    files: [repo],
    delivery: 'local-disk',
    localOut: sink,
    out: path.join(base, 'stage'),
  });
  const aMeta = staged.manifest.files[0];

  // Exit 1: missing required flags
  const missingReportCli = runTriage(['--manifest', staged.manifestPath]);
  assert.equal(missingReportCli.status, 1);
  assert.match(missingReportCli.stderr, /Specify --report <file> or --report-dir <dir>/i);

  // Exit 0: clean structured report passes --strict via both dot-triage and dot-harness triage!
  const cleanPath = path.join(base, 'clean.md');
  const cleanBody = [
    `checked: ${aMeta.rel}`,
    'not checked: perf',
    '```json',
    JSON.stringify({
      findings: [{
        priority: 'P2',
        category: 'correctness',
        file: aMeta.rel,
        lines: '1-2',
        sha256: aMeta.sha256Short,
        title: 'Clean finding with <script>alert(1)</script>',
        scenario: 'Trigger scenario',
        evidence: 'export const a = 1;',
        fix: 'Keep immutable',
        confidence: 90,
      }],
    }, null, 2),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n');
  writeFileSync(cleanPath, `${cleanBody}\n`, 'utf8');

  const okDirect = runTriage(['--report', cleanPath, '--manifest', staged.manifestPath, '--root', repo, '--strict', '--json']);
  assert.equal(okDirect.status, 0, okDirect.stdout + okDirect.stderr);
  const okCli = runTriage(['--report', cleanPath, '--manifest', staged.manifestPath, '--root', repo, '--strict', '--json'], { useUnified: true });
  assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
  const okJson = JSON.parse(okCli.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(okJson.deliveryOk, true);
  assert.equal(okJson.taskDisposition, 'RESOLVED');

  // Unknown flag appended to an otherwise-passing invocation MUST exit 1 with an unknown-argument diagnostic!
  const unknownFlagCli = runTriage(['--report', cleanPath, '--manifest', staged.manifestPath, '--root', repo, '--unknown-flag']);
  assert.equal(unknownFlagCli.status, 1);
  assert.match(unknownFlagCli.stderr, /Unknown argument:\s*--unknown-flag/);

  // Markdown output retains the finding and escapes untrusted HTML/Markdown delimiters!
  const md = formatMarkdownReport(okJson);
  assert.equal(md.includes('<script>'), false, 'Untrusted HTML angle brackets must be escaped in Markdown output');
  assert.equal(md.includes('Clean finding with \\<script\\>alert(1)\\</script\\>'), true, 'Escaped finding title must be rendered in Markdown output');
  assert.match(md, /Overall Verdict:\*\* PASS/);

  // UNSAT report: deliveryOk=true, taskDisposition='UNSAT_OR_CONFLICT', ok=false (NEVER PASS!), exit 2 under --strict!
  const unsatPath = path.join(base, 'unsat.md');
  writeFileSync(unsatPath, [
    `checked: ${aMeta.rel}`,
    'not checked: none',
    '```UNSAT',
    `Conflicting requirements at ${aMeta.rel}:1 (sha256=${aMeta.sha256Short})`,
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n', 'utf8');
  const unsatCli = runTriage(['--report', unsatPath, '--manifest', staged.manifestPath, '--root', repo, '--strict', '--json']);
  assert.equal(unsatCli.status, 2, `Unresolved UNSAT under --strict must exit 2, got ${unsatCli.status}`);
  const unsatJson = JSON.parse(unsatCli.stdout);
  assert.equal(unsatJson.deliveryOk, true);
  assert.equal(unsatJson.taskDisposition, 'UNSAT_OR_CONFLICT');
  assert.equal(unsatJson.ok, false);
  const unsatMd = formatMarkdownReport(unsatJson);
  assert.match(unsatMd, /Overall Verdict:\*\* UNSAT_OR_CONFLICT/);
  assert.equal(unsatMd.includes('Overall Verdict:** PASS'), false);

  // Empty silent audit-findings-v2 report (no JSON findings block, no citations, no UNSAT) -> exit 2 missing-findings-payload!
  const emptyPath = path.join(base, 'empty.md');
  writeFileSync(emptyPath, `Everything looks totally fine.\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  const emptyCli = runTriage(['--report', emptyPath, '--manifest', staged.manifestPath, '--strict', '--json']);
  assert.equal(emptyCli.status, 2);
  const emptyJson = JSON.parse(emptyCli.stdout);
  assert.ok(emptyJson.contractErrors.some((e) => e.reason === 'missing-findings-payload'));

  // Pure workspace drift -> --separate-drift exits 3!
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 42;\nexport const b = 2;\n', 'utf8');
  const driftCli = runTriage(['--report', cleanPath, '--manifest', staged.manifestPath, '--root', repo, '--strict', '--separate-drift', '--json']);
  assert.equal(driftCli.status, 3, driftCli.stdout);
  assert.equal(JSON.parse(driftCli.stdout).driftOnly, true);

  // Mixed UNSAT + workspace drift MUST stay exit 2 with driftOnly=false (never exit 3)!
  const unsatDriftCli = runTriage(['--report', unsatPath, '--manifest', staged.manifestPath, '--root', repo, '--strict', '--separate-drift', '--json']);
  assert.equal(unsatDriftCli.status, 2, unsatDriftCli.stdout);
  assert.equal(JSON.parse(unsatDriftCli.stdout).driftOnly, false);

  // Tampered/fabricated citation -> exits 2 even with --separate-drift!
  const badPath = path.join(base, 'tampered.md');
  writeFileSync(badPath, `See \`${aMeta.rel}:999\` (sha256=${aMeta.sha256Short}).\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  assert.equal(runTriage(['--report', badPath, '--manifest', staged.manifestPath, '--root', repo, '--strict', '--separate-drift', '--json']).status, 2);
});

test('validates design-md manifest anchors vs envelope-only, inherits manifest.contract in verifySliceFileHandle, and enforces strict line-range/SHA grammars', () => {
  const base = path.join(scratchRoot, 'contracts-grammar');
  const repo = path.join(base, 'repo');
  const sink = path.join(base, 'sink');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  mkdirSync(sink, { recursive: true });
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 1;\nexport const b = 2;\n', 'utf8');

  const stagedDesign = stageDotPack({
    files: [repo],
    contract: 'design-md',
    delivery: 'local-disk',
    localOut: sink,
    out: path.join(base, 'stage-design'),
  });
  const aMeta = stagedDesign.manifest.files[0];

  // 1. design-md citing only a planned future file reports citationCheck='envelope-only' and passes!
  const plannedOnly = `checked: ${aMeta.rel}\nnot checked: runtime\nPlanned new module: \`src/future.mjs:10\`.\n${END_OF_REPORT_MARKER}\n`;
  const rPlanned = triageDotOutput({ reportText: plannedOnly, manifest: stagedDesign.manifest });
  assert.equal(rPlanned.ok, true);
  assert.equal(rPlanned.citationCheck, 'envelope-only');

  // 2. design-md citing an EXISTING manifest file out of range fails closed!
  const badManifestCite = `checked: ${aMeta.rel}\nnot checked: runtime\nSee existing \`${aMeta.rel}:999\`.\n${END_OF_REPORT_MARKER}\n`;
  const rBadCite = triageDotOutput({ reportText: badManifestCite, manifest: stagedDesign.manifest });
  assert.equal(rBadCite.ok, false);
  assert.equal(rBadCite.citationCheck, 'manifest-anchors-verified');
  assert.ok(rBadCite.unverifiedOrOutOfRange.some((u) => u.reason === 'line-out-of-range'));

  // 3. verifySliceFileHandle omits contract -> inherits manifest.contract ('design-md', NOT overriding with audit-findings-v2)!
  const slicePath = path.join(sink, 'slice-1.md');
  writeFileSync(slicePath, plannedOnly, 'utf8');
  const sv = verifySliceFileHandle(slicePath, sink, 'slice-1.md', { manifest: stagedDesign.manifest });
  assert.equal(sv.contract, 'design-md');
  assert.equal(sv.complete, true);

  // 4. Anchored parseLineRange rejects negative, fractional, zero, and reversed ranges!
  assert.deepEqual(parseLineRange('10'), { start: 10, end: 10 });
  assert.deepEqual(parseLineRange('10-20'), { start: 10, end: 20 });
  assert.deepEqual(parseLineRange('L5-L8'), { start: 5, end: 8 });
  assert.deepEqual(parseLineRange('-5'), { start: 0, end: 0 });
  assert.deepEqual(parseLineRange('1.5'), { start: 0, end: 0 });
  assert.deepEqual(parseLineRange('20-10'), { start: 0, end: 0 });
  assert.deepEqual(parseLineRange('0'), { start: 0, end: 0 });

  // 5. Overlong 70-hex SHA in prose is captured in full and rejected (never silently truncated to 64 hex)!
  const overlongSha = `${aMeta.sha256}deadbe`;
  const overlongReport = `See \`${aMeta.rel}:1\` (sha256=${overlongSha}).\n${END_OF_REPORT_MARKER}\n`;
  const overlongRes = triageDotOutput({ reportText: overlongReport, manifest: { ...stagedDesign.manifest, contract: 'audit-findings-v2' } });
  assert.equal(overlongRes.ok, false);
  assert.ok(overlongRes.unverifiedOrOutOfRange.some((u) => u.reason === 'sha256-mismatch'));

  // 6. Strict batch mode rejects CRLF unless allowCrlf=true!
  const crlfSink = path.join(base, 'sink-crlf');
  mkdirSync(crlfSink, { recursive: true });
  writeFileSync(path.join(crlfSink, 'slice-1.md'), `checked: ${aMeta.rel}\r\nnot checked: none\r\n${END_OF_REPORT_MARKER}\r\n`, 'utf8');
  const crlfRes = triageDotReportDir({ reportDir: crlfSink, manifest: stagedDesign.manifest });
  assert.equal(crlfRes.ok, false);
  assert.ok(crlfRes.hardFailures.some((h) => h.reason === 'crlf-not-allowed'));
  const crlfAllowed = triageDotReportDir({ reportDir: crlfSink, manifest: stagedDesign.manifest, allowCrlf: true });
  assert.equal(crlfAllowed.ok, true);

  // 7. design-md citation omitting SHA keeps sha256Matched=false and renders bounds-only label in Markdown!
  const noShaDesign = `checked: ${aMeta.rel}\nnot checked: none\nSee \`${aMeta.rel}:1\`.\n${END_OF_REPORT_MARKER}\n`;
  const rNoSha = triageDotOutput({ reportText: noShaDesign, manifest: stagedDesign.manifest });
  assert.equal(rNoSha.ok, true);
  assert.equal(rNoSha.verifiedAnchors[0].sha256Matched, false);
  assert.match(formatMarkdownReport(rNoSha), /SHA omitted/i);

  // 8. Trailing incomplete multibyte UTF-8 at EOF is partialUtf8=true (not immediate invalid-utf8), while interior invalid UTF-8 fails immediately!
  const utfSink = path.join(base, 'sink-utf8');
  mkdirSync(utfSink, { recursive: true });
  const trailingUtf8Path = path.join(utfSink, 'slice-1.md');
  writeFileSync(trailingUtf8Path, Buffer.concat([Buffer.from('checked: a\nnot checked: b\n', 'utf8'), Buffer.from([0xE2, 0x82])]));
  const svTrail = verifySliceFileHandle(trailingUtf8Path, utfSink, 'slice-1.md', { manifest: stagedDesign.manifest });
  assert.equal(svTrail.partial, true);
  assert.equal(svTrail.partialUtf8, true);
  assert.equal(svTrail.hygieneErrors.length, 0);

  const interiorUtf8Path = path.join(utfSink, 'slice-2.md');
  writeFileSync(interiorUtf8Path, Buffer.concat([Buffer.from('checked: a\n', 'utf8'), Buffer.from([0xFF, 0xFE]), Buffer.from('\n', 'utf8')]));
  const svBadUtf = verifySliceFileHandle(interiorUtf8Path, utfSink, 'slice-2.md', { manifest: stagedDesign.manifest });
  assert.equal(svBadUtf.partial, false);
  assert.ok(svBadUtf.hygieneErrors.some((e) => e.reason === 'invalid-utf8'));

  // 9. Malformed manifest entries fail closed individually (negative lines, short SHA, non-hex SHA) while original passes!
  assert.equal(triageDotOutput({ reportText: plannedOnly, manifest: stagedDesign.manifest }).ok, true);
  assert.throws(
    () => triageDotOutput({ reportText: plannedOnly, manifest: { ...stagedDesign.manifest, files: [{ ...aMeta, lines: -5 }] } }),
    /lines must be a non-negative safe integer/i,
  );
  assert.throws(
    () => triageDotOutput({ reportText: plannedOnly, manifest: { ...stagedDesign.manifest, files: [{ ...aMeta, sha256: 'abc123' }] } }),
    /sha256 must be a valid 64-hex digest/i,
  );
  assert.throws(
    () => triageDotOutput({ reportText: plannedOnly, manifest: { ...stagedDesign.manifest, files: [{ ...aMeta, sha256: 'z'.repeat(64) }] } }),
    /sha256 must be a valid 64-hex digest/i,
  );

  // 10. Multi-slice sharded batch establishes valid [1]+[2] baseline, then separately rejects unique swapped claims ([2]+[1]) and duplicate claims ([1]+[1])!
  const repoMulti = path.join(base, 'repo-multi');
  const sinkMulti = path.join(base, 'sink-multi');
  mkdirSync(path.join(repoMulti, 'src'), { recursive: true });
  mkdirSync(sinkMulti, { recursive: true });
  writeFileSync(path.join(repoMulti, 'src', 'a.mjs'), 'export const a = 1;\n', 'utf8');
  writeFileSync(path.join(repoMulti, 'src', 'b.mjs'), 'export const b = 2;\n', 'utf8');
  const stagedMulti = stageDotPack({
    files: [repoMulti],
    mode: 'sharded',
    slices: 2,
    delivery: 'local-disk',
    localOut: sinkMulti,
    out: path.join(base, 'stage-multi'),
  });
  const mFiles = stagedMulti.manifest.files;
  const mkSlice = (f, claimedSlices) => [
    `checked: ${f.rel}`,
    'not checked: none',
    '```json',
    JSON.stringify({
      findings: [{ priority: 'P3', category: 'correctness', file: f.rel, lines: '1', sha256: f.sha256Short, title: 'Note', scenario: 'S', evidence: 'export const a = 1;', fix: 'Keep as-is', confidence: 80 }],
      execution_meta: { slices_completed: claimedSlices },
    }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';

  // 10a. Valid baseline [1] and [2] passes!
  writeFileSync(path.join(sinkMulti, 'slice-1.md'), mkSlice(mFiles[0], [1]), 'utf8');
  writeFileSync(path.join(sinkMulti, 'slice-2.md'), mkSlice(mFiles[1], [2]), 'utf8');
  const goodCoverage = triageDotReportDir({ reportDir: sinkMulti, manifest: stagedMulti.manifest });
  assert.equal(goodCoverage.ok, true, JSON.stringify(goodCoverage.hardFailures));

  // 10b. Unique swapped ownership ([2] in slice-1.md, [1] in slice-2.md) fails specifically with slice-coverage-mismatch (not duplicate-slice-coverage)!
  writeFileSync(path.join(sinkMulti, 'slice-1.md'), mkSlice(mFiles[0], [2]), 'utf8');
  writeFileSync(path.join(sinkMulti, 'slice-2.md'), mkSlice(mFiles[1], [1]), 'utf8');
  const swappedCoverage = triageDotReportDir({ reportDir: sinkMulti, manifest: stagedMulti.manifest });
  assert.equal(swappedCoverage.ok, false);
  assert.ok(swappedCoverage.hardFailures.some((h) => h.file === 'slice-1.md' && h.reason === 'slice-coverage-mismatch'));
  assert.ok(swappedCoverage.hardFailures.some((h) => h.file === 'slice-2.md' && h.reason === 'slice-coverage-mismatch'));
  assert.equal(swappedCoverage.hardFailures.some((h) => h.reason === 'duplicate-slice-coverage'), false);

  // 10c. Duplicate claims ([1] in both slice-1.md and slice-2.md) fails with duplicate-slice-coverage on slice-2.md!
  writeFileSync(path.join(sinkMulti, 'slice-1.md'), mkSlice(mFiles[0], [1]), 'utf8');
  writeFileSync(path.join(sinkMulti, 'slice-2.md'), mkSlice(mFiles[1], [1]), 'utf8');
  const badCoverage = triageDotReportDir({ reportDir: sinkMulti, manifest: stagedMulti.manifest });
  assert.equal(badCoverage.ok, false);
  assert.ok(badCoverage.hardFailures.some((h) => h.file === 'slice-2.md' && h.reason === 'duplicate-slice-coverage'));
  assert.ok(badCoverage.hardFailures.some((h) => h.file === 'slice-2.md' && h.reason === 'slice-coverage-mismatch'));

  // 11. Broken fenced JSON findings block fails closed (malformed-findings-json) even if valid table anchors exist!
  const brokenJsonReport = [
    '| File | SHA |',
    '| --- | --- |',
    `| \`${aMeta.rel}:1\` | \`${aMeta.sha256Short}\` |`,
    '```json',
    '{"findings": [{"file": "src/a.mjs", "lines": "1", trailing_broken}',
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const brokenRes = triageDotOutput({
    reportText: brokenJsonReport,
    manifest: { ...stagedDesign.manifest, contract: 'audit-findings-v2' },
  });
  assert.equal(brokenRes.ok, false);
  assert.equal(brokenRes.hasHardFailures, true);
  assert.ok(brokenRes.contractErrors.some((e) => e.reason === 'malformed-findings-json'));

  // 12. Single-report CLI enforces raw-byte framing parity (BOM, CRLF unless --allow-crlf, stray post-sentinel bytes)!
  const singleCrlfPath = path.join(base, 'single-crlf.md');
  writeFileSync(singleCrlfPath, `checked: ${aMeta.rel}\r\nnot checked: none\r\n${END_OF_REPORT_MARKER}\r\n`, 'utf8');
  const singleCrlfBlocked = runTriage(['--report', singleCrlfPath, '--manifest', stagedDesign.manifestPath, '--strict', '--json']);
  assert.equal(singleCrlfBlocked.status, 2);
  assert.ok(JSON.parse(singleCrlfBlocked.stdout).hardFailures.some((h) => h.reason === 'crlf-not-allowed'));
  const singleCrlfAllowed = runTriage(['--report', singleCrlfPath, '--manifest', stagedDesign.manifestPath, '--allow-crlf', '--strict', '--json']);
  assert.equal(singleCrlfAllowed.status, 0, singleCrlfAllowed.stdout + singleCrlfAllowed.stderr);

  const singleBomPath = path.join(base, 'single-bom.md');
  writeFileSync(singleBomPath, Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from(`checked: ${aMeta.rel}\nnot checked: none\n${END_OF_REPORT_MARKER}\n`, 'utf8')]));
  const singleBomBlocked = runTriage(['--report', singleBomPath, '--manifest', stagedDesign.manifestPath, '--strict', '--json']);
  assert.equal(singleBomBlocked.status, 2);
  assert.ok(JSON.parse(singleBomBlocked.stdout).hardFailures.some((h) => h.reason === 'utf8-bom'));

  const singleTrailPath = path.join(base, 'single-trail.md');
  writeFileSync(singleTrailPath, `checked: ${aMeta.rel}\nnot checked: none\n${END_OF_REPORT_MARKER}\n\n`, 'utf8');
  const singleTrailBlocked = runTriage(['--report', singleTrailPath, '--manifest', stagedDesign.manifestPath, '--strict', '--json']);
  assert.equal(singleTrailBlocked.status, 2);
  assert.ok(JSON.parse(singleTrailBlocked.stdout).hardFailures.some((h) => h.reason === 'stray-post-sentinel-bytes'));

  // 13. Pure workspace drift on SHA-omitted design-md citations reports driftOnly=true and exits 3 under --separate-drift!
  const designDriftRepo = path.join(base, 'repo-design-drift');
  mkdirSync(path.join(designDriftRepo, 'src'), { recursive: true });
  writeFileSync(path.join(designDriftRepo, 'src', 'a.mjs'), 'export const a = 1;\nexport const b = 2;\n', 'utf8');
  const designDriftStaged = stageDotPack({
    files: [designDriftRepo],
    contract: 'design-md',
    out: path.join(base, 'stage-design-drift'),
  });
  const dMeta = designDriftStaged.manifest.files[0];
  const designCitePath = path.join(base, 'design-drift-report.md');
  writeFileSync(designCitePath, `checked: ${dMeta.rel}\nnot checked: none\nSee \`${dMeta.rel}:1\`.\n${END_OF_REPORT_MARKER}\n`, 'utf8');
  const designCleanCli = runTriage([
    '--report', designCitePath,
    '--manifest', designDriftStaged.manifestPath,
    '--root', designDriftRepo,
    '--strict',
    '--separate-drift',
    '--json',
  ]);
  assert.equal(designCleanCli.status, 0, designCleanCli.stdout);
  assert.equal(JSON.parse(designCleanCli.stdout).ok, true);

  writeFileSync(path.join(designDriftRepo, 'src', 'a.mjs'), 'export const a = 99;\nexport const b = 2;\n', 'utf8');
  const designDriftCli = runTriage([
    '--report', designCitePath,
    '--manifest', designDriftStaged.manifestPath,
    '--root', designDriftRepo,
    '--strict',
    '--separate-drift',
    '--json',
  ]);
  assert.equal(designDriftCli.status, 3, designDriftCli.stdout);
  const designDriftJson = JSON.parse(designDriftCli.stdout);
  assert.equal(designDriftJson.driftOnly, true);
  assert.equal(designDriftJson.ok, false);

  // 14. Strict audit-findings-v2 schema rejects missing required fields or non-numeric confidence (while findings: [] remains valid)!
  const emptyFindingsReport = `checked: ${aMeta.rel}\nnot checked: none\n\`\`\`json\n{"findings":[]}\n\`\`\`\n${END_OF_REPORT_MARKER}\n`;
  assert.equal(
    triageDotOutput({ reportText: emptyFindingsReport, manifest: { ...stagedDesign.manifest, contract: 'audit-findings-v2' } }).ok,
    true,
  );
  const fullFinding = {
    priority: 'P2',
    category: 'correctness',
    file: aMeta.rel,
    lines: '1-2',
    sha256: aMeta.sha256Short,
    title: 'Valid finding',
    scenario: 'Concrete trigger',
    evidence: 'export const a = 1;',
    fix: 'Add guard',
    confidence: 88,
  };
  const schemaCases = [
    { label: 'string-confidence', item: { ...fullFinding, confidence: 'high' } },
    { label: 'missing-priority', item: { ...fullFinding, priority: undefined } },
    { label: 'missing-category', item: { ...fullFinding, category: undefined } },
    { label: 'missing-evidence', item: { ...fullFinding, evidence: undefined } },
    { label: 'missing-fix', item: { ...fullFinding, fix: undefined } },
  ];
  for (const tc of schemaCases) {
    const rep = `checked: ${aMeta.rel}\nnot checked: none\n\`\`\`json\n${JSON.stringify({ findings: [tc.item] })}\n\`\`\`\n${END_OF_REPORT_MARKER}\n`;
    const r = triageDotOutput({ reportText: rep, manifest: { ...stagedDesign.manifest, contract: 'audit-findings-v2' } });
    assert.equal(r.ok, false, `Expected invalid-finding-schema for ${tc.label}`);
    assert.equal(r.validFindingsCount, 0, `Expected validFindingsCount=0 for ${tc.label}`);
    assert.ok(r.contractErrors.some((e) => e.reason === 'invalid-finding-schema'), `Missing invalid-finding-schema for ${tc.label}`);
  }

  // 15. Single-output batch AND single-file triage reject empty execution_meta.slices_completed: [] when no UNSAT/SPEC_CONFLICT block exists!
  const oneSliceAuditManifest = { ...stagedDesign.manifest, contract: 'audit-findings-v2' };
  const emptySlicesBody = [
    `checked: ${aMeta.rel}`,
    'not checked: none',
    '```json',
    JSON.stringify({ findings: [], execution_meta: { slices_completed: [] } }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const singleEmptySlices = triageDotOutput({ reportText: emptySlicesBody, manifest: oneSliceAuditManifest });
  assert.equal(singleEmptySlices.ok, false);
  assert.equal(singleEmptySlices.taskDisposition, 'NOT_EVALUATED');
  assert.ok(singleEmptySlices.contractErrors.some((e) => e.reason === 'slice-coverage-mismatch'));

  const sinkOneEmpty = path.join(base, 'sink-one-empty-slices');
  mkdirSync(sinkOneEmpty, { recursive: true });
  writeFileSync(path.join(sinkOneEmpty, 'slice-1.md'), emptySlicesBody, 'utf8');
  const batchEmptySlices = triageDotReportDir({ reportDir: sinkOneEmpty, manifest: oneSliceAuditManifest });
  assert.equal(batchEmptySlices.ok, false);
  assert.equal(batchEmptySlices.taskDisposition, 'NOT_EVALUATED');
  assert.ok(batchEmptySlices.hardFailures.some((h) => h.reason === 'slice-coverage-mismatch'));

  // With explicit UNSAT block, slices_completed: [] is allowed as UNSAT_OR_CONFLICT (not slice-coverage-mismatch, and never RESOLVED).
  const emptySlicesUnsatBody = [
    `checked: ${aMeta.rel}`,
    'not checked: none',
    '```UNSAT',
    'Blocked before completion',
    '```',
    '```json',
    JSON.stringify({ findings: [], execution_meta: { slices_completed: [] } }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const unsatEmptySlices = triageDotOutput({ reportText: emptySlicesUnsatBody, manifest: oneSliceAuditManifest });
  assert.equal(unsatEmptySlices.ok, false);
  assert.equal(unsatEmptySlices.taskDisposition, 'UNSAT_OR_CONFLICT');
  assert.equal(unsatEmptySlices.contractErrors.some((e) => e.reason === 'slice-coverage-mismatch'), false);

  // 16. Valid draft findings fence followed by broken final findings fence (or two competing fences) fails closed instead of silently picking the draft!
  const draftPlusBrokenFinal = [
    `checked: ${aMeta.rel}`,
    'not checked: none',
    '```json',
    JSON.stringify({ findings: [fullFinding] }),
    '```',
    '```json',
    '{"findings": [{"priority": "P1", broken_final}',
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const draftBrokenRes = triageDotOutput({ reportText: draftPlusBrokenFinal, manifest: oneSliceAuditManifest });
  assert.equal(draftBrokenRes.ok, false);
  assert.equal(draftBrokenRes.hasHardFailures, true);
  assert.ok(draftBrokenRes.contractErrors.some((e) => e.reason === 'malformed-findings-json'));

  const twoCompetingFences = [
    `checked: ${aMeta.rel}`,
    'not checked: none',
    '```json',
    JSON.stringify({ findings: [] }),
    '```',
    '```json',
    JSON.stringify({ findings: [fullFinding] }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const competingRes = triageDotOutput({ reportText: twoCompetingFences, manifest: oneSliceAuditManifest });
  assert.equal(competingRes.ok, false);
  assert.ok(competingRes.contractErrors.some((e) => e.reason === 'malformed-findings-json'));
});

test('INT-01/INT-02 heal-v2 alignment: SpecBank 2-block UNSAT/SPEC_CONFLICT + candidate markers pass, while bare UNSAT, c99/jsonc, tilde/4-backtick fences, and >5 prose lines fail', () => {
  const repo = path.join(scratchRoot, 'heal-v2-repo');
  mkdirSync(repo, { recursive: true });
  writeFileSync(path.join(repo, 'slot.c'), '#include "slot_abi.h"\n', 'utf8');
  const sink = path.join(scratchRoot, 'heal-v2-sink');
  mkdirSync(sink, { recursive: true });
  const needleFile = path.join(scratchRoot, 'heal-v2-needles.jsonl');
  writeFileSync(needleFile, `${JSON.stringify({ id: 'H1', encoding: 'utf8', in: 'hidden-heal-v2-needle-never-leak' })}\n`, 'utf8');
  const staged = stageDotPack({
    files: [path.join(repo, 'slot.c')],
    root: repo,
    contract: 'heal-v2',
    needleFiles: [needleFile],
    delivery: 'local-disk',
    localOut: sink,
    expectedOutputs: ['ru-price-normalizer__r1.md'],
    out: path.join(scratchRoot, 'heal-v2-stage'),
  });

  const validBinding = {
    spec_sha256: 'a'.repeat(64),
    abi_h_sha256: 'b'.repeat(64),
    base_gen: 1,
    base_bank: 'A',
    base_wasm_sha256: 'c'.repeat(64),
    base_source_sha256: 'd'.repeat(64),
    attempt: 1,
    max_attempts: 3,
  };
  const bindingBlock = `\`\`\`json\n${JSON.stringify({ binding: validBinding, root_cause: ['active_slot.c:1: bug'] })}\n\`\`\``;

  // 1. Valid SpecBank candidate (```json + ```c with SPECBANK_CANDIDATE_BEGIN/END) passes single-file & batch!
  const validCandidate = [
    'checked: SPEC.md',
    'not checked: hidden',
    '',
    bindingBlock,
    '',
    '```c',
    '/* SPECBANK_CANDIDATE_BEGIN */',
    '#include "slot_abi.h"',
    '/* SPECBANK_CANDIDATE_END */',
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const candRes = triageDotOutput({ reportText: validCandidate, manifest: staged.manifest, contract: 'heal-v2' });
  assert.equal(candRes.ok, true, JSON.stringify(candRes));
  assert.equal(candRes.deliveryOk, true);
  assert.equal(candRes.taskDisposition, 'RESOLVED');

  // 2. SpecBank exact templates/prompt-doctor.md UNSAT (untagged ```), ```text UNSAT, and tagged ```UNSAT / ```SPEC_CONFLICT WITH Block 1 ```json ALL pass deliveryOk=true!
  for (const [label, b2] of [
    ['untagged-UNSAT', '```\nUNSAT\nClause 6.1 unreachable\n```'],
    ['text-UNSAT', '```text\nUNSAT\nClause 6.1 unreachable\n```'],
    ['tagged-UNSAT', '```UNSAT\nClause 6.1 unreachable\n```'],
    ['tagged-SPEC_CONFLICT', '```SPEC_CONFLICT\nClause A vs B\n```'],
  ]) {
    const rep = `checked: SPEC.md\nnot checked: hidden\n\n${bindingBlock}\n\n${b2}\n${END_OF_REPORT_MARKER}\n`;
    const singleRes = triageDotOutput({ reportText: rep, manifest: staged.manifest, contract: 'heal-v2' });
    assert.equal(singleRes.deliveryOk, true, `${label} single deliveryOk: ${JSON.stringify(singleRes)}`);
    assert.equal(singleRes.taskDisposition, 'UNSAT_OR_CONFLICT', label);
    assert.equal(singleRes.hasUnsatOrConflict, true, label);
    assert.deepEqual(singleRes.contractErrors, [], label);

    writeFileSync(path.join(sink, 'ru-price-normalizer__r1.md'), rep, 'utf8');
    const dirRes = triageDotReportDir({ reportDir: sink, manifest: staged.manifest, contract: 'heal-v2' });
    assert.equal(dirRes.deliveryOk, true, `${label} batch deliveryOk: ${JSON.stringify(dirRes)}`);
    assert.equal(dirRes.taskDisposition, 'UNSAT_OR_CONFLICT', label);
    assert.equal(dirRes.hasUnsatOrConflict, true, label);
  }

  // 3. Invalid heal-v2 layouts MUST fail closed with heal-contract-invalid!
  const invalidCases = [
    ['bare-UNSAT-no-json', `checked: SPEC.md\nnot checked: hidden\n\`\`\`UNSAT\nNo binding block\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
    ['jsonc-tag', `checked: SPEC.md\n\`\`\`jsonc\n{"binding":{}}\n\`\`\`\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
    ['c99-tag', `checked: SPEC.md\n${bindingBlock}\n\`\`\`c99\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
    ['h-tag', `checked: SPEC.md\n${bindingBlock}\n\`\`\`h\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
    ['tilde-fence', `checked: SPEC.md\n~~~json\n{"binding":{}}\n~~~\n~~~c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n~~~\n${END_OF_REPORT_MARKER}\n`],
    ['four-backtick-fence', `checked: SPEC.md\n\`\`\`\`json\n{"binding":{}}\n\`\`\`\`\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
    ['missing-candidate-markers', `checked: SPEC.md\n${bindingBlock}\n\`\`\`c\nint x = 1;\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
    ['too-many-prose-lines', `l1\nl2\nl3\nl4\nl5\nl6\n${bindingBlock}\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
    ['stray-between-blocks', `checked: SPEC.md\n${bindingBlock}\nstray prose\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`],
  ];
  for (const [label, badRep] of invalidCases) {
    const res = triageDotOutput({ reportText: badRep, manifest: staged.manifest, contract: 'heal-v2' });
    assert.equal(res.deliveryOk, false, `Expected deliveryOk=false for ${label}`);
    assert.ok(
      res.contractErrors.some((e) => e.reason === 'heal-contract-invalid'),
      `Expected heal-contract-invalid for ${label}, got ${JSON.stringify(res.contractErrors)}`,
    );
  }
});

test('examples/catch.mjs replays deterministically from unrelated CWD with redirected stdin and never mutates fixtures', () => {
  const catchScript = path.join(REPO_ROOT, 'examples', 'catch.mjs');
  const fixtureDir = path.join(REPO_ROOT, 'examples', 'offline-roundtrip');
  const fixtureFiles = [
    path.join(fixtureDir, 'src', 'a.js'),
    path.join(fixtureDir, 'src', 'b.js'),
    path.join(fixtureDir, 'canned-report.md'),
    path.join(fixtureDir, 'canned-tampered.md'),
  ];
  const expectedSourceBytes = readFileSync(fixtureFiles[0]).length + readFileSync(fixtureFiles[1]).length;
  const digestBefore = fixtureFiles.map((f) => createHash('sha256').update(readFileSync(f)).digest('hex'));

  for (const args of [[catchScript], [catchScript, '--ask']]) {
    const res = spawnSync(process.execPath, args, {
      cwd: os.tmpdir(),
      input: '',
      encoding: 'utf8',
      timeout: 45_000,
      windowsHide: true,
    });
    assert.equal(
      res.status,
      0,
      `examples/catch.mjs failed (${args.join(' ')}): status=${res.status} signal=${res.signal} err=${res.error?.code || 'none'}\n${res.stdout}\n${res.stderr}`,
    );
    const orderedVerdicts = [...res.stdout.matchAll(/Replay\.\s+(\d+)\b/g)].map((m) => Number(m[1]));
    assert.deepEqual(orderedVerdicts, [0, 3, 2], `Expected exact ordered replay verdicts [0, 3, 2], got ${JSON.stringify(orderedVerdicts)}`);
    assert.ok(res.stdout.includes(`Total bytes: ${expectedSourceBytes}`), `Expected exact source byte total ${expectedSourceBytes}`);
    if (args.includes('--ask')) {
      assert.match(res.stderr, /--ask requires an interactive TTY/i);
    }
    const digestAfterRun = fixtureFiles.map((f) => createHash('sha256').update(readFileSync(f)).digest('hex'));
    assert.deepEqual(digestAfterRun, digestBefore, `examples/catch.mjs mutated bundled fixtures (${args.join(' ')})`);
  }
});

test('Wave-2 regressions (M2-S1-P1-12, M2-S1-P2-07): per-slice citation ownership rejects cross-slice citations, and --strict-schema enforces full audit-findings-v2 contract', () => {
  const repo = path.join(scratchRoot, 'w2-triage-repo');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  writeFileSync(path.join(repo, 'src', 'one.mjs'), 'export const one = 1;\nexport const two = 2;\n', 'utf8');
  writeFileSync(path.join(repo, 'src', 'two.mjs'), 'export const three = 3;\nexport const four = 4;\n', 'utf8');

  const sink = path.join(scratchRoot, 'w2-triage-sink');
  mkdirSync(sink, { recursive: true });
  const staged = stageDotPack({
    files: [path.join(repo, 'src', 'one.mjs'), path.join(repo, 'src', 'two.mjs')],
    root: repo,
    mode: 'sharded',
    slices: 2,
    sliceFileAssignments: [['src/one.mjs'], ['src/two.mjs']],
    delivery: 'local-disk',
    localOut: sink,
    expectedOutputs: ['slice-1.md', 'slice-2.md'],
    out: path.join(scratchRoot, 'w2-triage-stage'),
  });
  const mOne = staged.manifest.files.find((f) => f.rel === 'src/one.mjs');
  const mTwo = staged.manifest.files.find((f) => f.rel === 'src/two.mjs');
  assert.ok(mOne && mTwo);

  // [M2-S1-P1-12] slice-1.md citing a valid file+SHA belonging exclusively to slice-2 MUST fail with out-of-slice-citation!
  const crossSink = path.join(scratchRoot, 'w2-cross-slice-sink');
  mkdirSync(crossSink, { recursive: true });
  const crossSlice1 = [
    'checked: src/one.mjs',
    'not checked: none',
    '```json',
    JSON.stringify({
      findings: [{
        priority: 'P1',
        category: 'correctness',
        confidence: 90,
        title: 'Cross-slice leak',
        file: mTwo.rel,
        lines: '1-2',
        sha256: mTwo.sha256Short,
        scenario: 'slice-1 cites slice-2 file',
        evidence: 'line 1',
        fix: 'stay in slice',
      }],
      execution_meta: { slices_completed: [1] },
    }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const ownSlice2 = [
    'checked: src/two.mjs',
    'not checked: none',
    '```json',
    JSON.stringify({
      findings: [{
        priority: 'P2',
        category: 'correctness',
        confidence: 90,
        title: 'Own slice finding',
        file: mTwo.rel,
        lines: '1-2',
        sha256: mTwo.sha256Short,
        scenario: 'slice-2 cites own file',
        evidence: 'line 1',
        fix: 'ok',
      }],
      execution_meta: { slices_completed: [2] },
    }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  writeFileSync(path.join(crossSink, 'slice-1.md'), crossSlice1, 'utf8');
  writeFileSync(path.join(crossSink, 'slice-2.md'), ownSlice2, 'utf8');

  const crossRes = triageDotReportDir({ reportDir: crossSink, manifest: staged.manifest, rootDir: repo });
  assert.equal(crossRes.ok, false, 'Cross-slice citation must fail batch triage');
  assert.ok(
    crossRes.unverifiedOrOutOfRange.some((u) => u.reason === 'out-of-slice-citation' && u.file === 'src/two.mjs'),
    `Expected out-of-slice-citation, got ${JSON.stringify(crossRes.unverifiedOrOutOfRange)}`,
  );

  // Fixing slice-1 to cite its own file passes both normal and --strict-schema!
  const ownSlice1 = [
    'checked: src/one.mjs',
    'not checked: none',
    '```json',
    JSON.stringify({
      findings: [{
        priority: 'P2',
        category: 'correctness',
        confidence: 90,
        title: 'Own slice 1 finding',
        file: mOne.rel,
        lines: '1-2',
        sha256: mOne.sha256Short,
        scenario: 'slice-1 cites own file',
        evidence: 'line 1',
        fix: 'ok',
      }],
      execution_meta: { slices_completed: [1] },
    }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  writeFileSync(path.join(crossSink, 'slice-1.md'), ownSlice1, 'utf8');
  const ownRes = triageDotReportDir({ reportDir: crossSink, manifest: staged.manifest, rootDir: repo, strictSchema: true });
  assert.equal(ownRes.ok, true, JSON.stringify(ownRes));

  // [M2-S1-P2-07 + DOT-P1-4] --strict-schema rejects prose-only, missing checked:/not checked:, and missing slices_completed; sharded single-file requires slice mapping!
  const proseOnly = `checked: ${mOne.rel}\nnot checked: none\nSee \`${mOne.rel}:1\` (sha256=${mOne.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  assert.equal(
    triageDotOutput({ reportText: proseOnly, reportFileName: 'slice-1.md', manifest: staged.manifest }).ok,
    true,
    'Default mode preserves legacy prose compatibility when mapped to its slice',
  );
  const unmappedRes = triageDotOutput({ reportText: proseOnly, manifest: staged.manifest });
  assert.equal(unmappedRes.ok, false);
  assert.ok(unmappedRes.contractErrors.some((e) => e.reason === 'unmapped-slice-output'));

  const strictProse = triageDotOutput({ reportText: proseOnly, reportFileName: 'slice-1.md', manifest: staged.manifest, strictSchema: true });
  assert.equal(strictProse.ok, false);
  assert.ok(strictProse.contractErrors.some((e) => e.reason === 'missing-structured-findings'));
  assert.ok(strictProse.contractErrors.some((e) => e.reason === 'missing-slices-completed'));

  const missingHeaders = [
    '```json',
    JSON.stringify({
      findings: [{
        priority: 'P2',
        category: 'correctness',
        confidence: 90,
        title: 'Missing checked header',
        file: mOne.rel,
        lines: '1-2',
        sha256: mOne.sha256Short,
        scenario: 'no headers',
        evidence: 'line 1',
        fix: 'add headers',
      }],
      execution_meta: { slices_completed: [1] },
    }),
    '```',
    END_OF_REPORT_MARKER,
  ].join('\n') + '\n';
  const strictNoHdr = triageDotOutput({ reportText: missingHeaders, reportFileName: 'slice-1.md', manifest: staged.manifest, strictSchema: true });
  assert.equal(strictNoHdr.ok, false);
  assert.ok(strictNoHdr.contractErrors.some((e) => e.reason === 'missing-checked-header'));

  // CLI --strict-schema exits 2 on prose-only report!
  const prosePath = path.join(scratchRoot, 'w2-prose.md');
  writeFileSync(prosePath, proseOnly, 'utf8');
  const cliStrictSchema = runTriage(['--report', prosePath, '--slice', '1', '--manifest', staged.manifestPath, '--strict', '--strict-schema', '--json']);
  assert.equal(cliStrictSchema.status, 2, cliStrictSchema.stdout + cliStrictSchema.stderr);
  assert.ok(JSON.parse(cliStrictSchema.stdout).hardFailures.some((e) => e.reason === 'missing-structured-findings'));
});

test('Wave-4 regressions (DOT-P1-4, DOT-P1-5, A-#10): single-file allowedSliceFiles, canonical heal-v2 grammar & u64 precision, and strict-schema unfenced/1-slice/opening-header enforcement', async () => {
  const { parseHealV2Reply } = await import('../lib/heal-v2.mjs');

  const repo = path.join(scratchRoot, 'w4-triage-repo');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  writeFileSync(path.join(repo, 'src', 'a.mjs'), 'export const a = 1;\nexport const b = 2;\n', 'utf8');
  writeFileSync(path.join(repo, 'src', 'b.mjs'), 'export const c = 3;\nexport const d = 4;\n', 'utf8');
  const sink = path.join(scratchRoot, 'w4-triage-sink');
  mkdirSync(sink, { recursive: true });

  const sharded = stageDotPack({
    files: [path.join(repo, 'src', 'a.mjs'), path.join(repo, 'src', 'b.mjs')],
    root: repo,
    mode: 'sharded',
    slices: 2,
    sliceFileAssignments: [['src/a.mjs'], ['src/b.mjs']],
    delivery: 'local-disk',
    localOut: sink,
    expectedOutputs: ['slice-1.md', 'slice-2.md'],
    out: path.join(scratchRoot, 'w4-sharded-stage'),
  });
  const mB = sharded.manifest.files.find((f) => f.rel === 'src/b.mjs');
  const crossSingle = `checked: src/a.mjs\nnot checked: none\nSee \`${mB.rel}:1\` (sha256=${mB.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  const crossSinglePath = path.join(sink, 'slice-1.md');
  writeFileSync(crossSinglePath, crossSingle, 'utf8');
  const cliCross = runTriage(['--report', crossSinglePath, '--manifest', sharded.manifestPath, '--root', repo, '--strict', '--json']);
  assert.equal(cliCross.status, 2, cliCross.stdout + cliCross.stderr);
  assert.ok(JSON.parse(cliCross.stdout).unverifiedOrOutOfRange.some((u) => u.reason === 'out-of-slice-citation'));

  const singleStg = stageDotPack({
    files: [path.join(repo, 'src', 'a.mjs')],
    root: repo,
    mode: 'deep',
    delivery: 'local-disk',
    localOut: sink,
    expectedOutputs: ['deep-1.md'],
    out: path.join(scratchRoot, 'w4-single-stage'),
  });
  const unfencedRep = `checked: src/a.mjs\nnot checked: none\n${JSON.stringify({ findings: [], execution_meta: { slices_completed: [1] } })}\n${END_OF_REPORT_MARKER}\n`;
  const unfRes = triageDotOutput({ reportText: unfencedRep, reportFileName: 'deep-1.md', manifest: singleStg.manifest, strictSchema: true });
  assert.equal(unfRes.ok, false);
  assert.ok(unfRes.contractErrors.some((e) => e.reason === 'unfenced-findings-json'));

  const missingSlices1 = `checked: src/a.mjs\nnot checked: none\n\`\`\`json\n${JSON.stringify({ findings: [] })}\n\`\`\`\n${END_OF_REPORT_MARKER}\n`;
  const ms1Res = triageDotOutput({ reportText: missingSlices1, reportFileName: 'deep-1.md', manifest: singleStg.manifest, strictSchema: true });
  assert.equal(ms1Res.ok, false);
  assert.ok(ms1Res.contractErrors.some((e) => e.reason === 'missing-slices-completed'));

  const rawBindingU64 = `{"spec_sha256":"${'a'.repeat(64)}","abi_h_sha256":"${'b'.repeat(64)}","base_gen":9007199254740993,"base_bank":"A","base_wasm_sha256":"${'c'.repeat(64)}","base_source_sha256":"${'d'.repeat(64)}","attempt":1,"max_attempts":3}`;
  const parsedU64 = parseHealV2Reply(`\`\`\`json\n{"binding":${rawBindingU64},"root_cause":["slot.c:1"]}\n\`\`\`\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint f(void) { return 0; }\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`);
  assert.equal(parsedU64.kind, 'Candidate');
  assert.equal(parsedU64.binding.base_gen, '9007199254740993');
  const badC = parseHealV2Reply(`\`\`\`json\n{"binding":${rawBindingU64},"root_cause":["slot.c:1"]}\n\`\`\`\n\`\`\`c\nUNSAT\nNope.\n\`\`\`\n${END_OF_REPORT_MARKER}\n`);
  assert.equal(badC.kind, 'Malformed');
  // U-08: fence whitespace & base_gen: 0 parity with spec-bank/src/doctor.rs
  for (const raw of [
    `  \`\`\`json\n{"binding":${rawBindingU64},"root_cause":["slot.c:1"]}\n\`\`\`\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`,
    `\`\`\`json \n{"binding":${rawBindingU64},"root_cause":["slot.c:1"]}\n\`\`\`\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`,
    `\`\`\`json\n{"binding":${rawBindingU64},"root_cause":["slot.c:1"]}\n\`\`\` \n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`,
    `\`\`\`json\n{"binding":{"spec_sha256":"${'a'.repeat(64)}","abi_h_sha256":"${'b'.repeat(64)}","base_gen":0,"base_bank":"A","base_wasm_sha256":"${'c'.repeat(64)}","base_source_sha256":"${'d'.repeat(64)}","attempt":1,"max_attempts":3},"root_cause":["slot.c:1"]}\n\`\`\`\n\`\`\`c\n/* SPECBANK_CANDIDATE_BEGIN */\nint x;\n/* SPECBANK_CANDIDATE_END */\n\`\`\`\n${END_OF_REPORT_MARKER}\n`,
  ]) {
    assert.equal(parseHealV2Reply(raw).kind, 'Malformed');
  }
});

test('evidenceSummary and Evidence Basis markdown line distinguish rooted, unrooted, zero-anchor, drifted, failed, and legacy results', () => {
  const base = path.join(scratchRoot, 'evidence-basis-test');
  const repo = path.join(base, 'repo');
  const sink = path.join(base, 'sink');
  mkdirSync(path.join(repo, 'src'), { recursive: true });
  mkdirSync(sink, { recursive: true });
  const aPath = path.join(repo, 'src', 'a.mjs');
  writeFileSync(aPath, 'export const a = 1;\n', 'utf8');

  const staged = stageDotPack({
    files: [aPath],
    root: repo,
    mode: 'deep',
    delivery: 'local-disk',
    localOut: sink,
    expectedOutputs: ['slice-1.md'],
    out: path.join(base, 'stage'),
  });
  const mA = staged.manifest.files.find((f) => f.rel === 'src/a.mjs');
  const cleanRep = `checked: ${mA.rel}\nnot checked: none\nSee \`${mA.rel}:1\` (sha256=${mA.sha256Short}).\n${END_OF_REPORT_MARKER}\n`;
  writeFileSync(path.join(sink, 'slice-1.md'), cleanRep, 'utf8');

  // 1) Rooted single-file + batch render concise Evidence Basis line with cited-anchors-checked.
  const singleRooted = triageDotOutput({ reportText: cleanRep, reportFileName: 'slice-1.md', manifest: staged.manifest, rootDir: repo });
  assert.equal(singleRooted.evidenceSummary?.checker, 'local-host');
  assert.equal(singleRooted.evidenceSummary?.artifactBasis, 'inspected-only');
  assert.equal(singleRooted.evidenceSummary?.rootEvidence, 'cited-anchors-checked');
  const singleMd = formatMarkdownReport(singleRooted);
  assert.match(singleMd, /- \*\*Evidence Basis:\*\* local-host \(inspected-only; root: cited-anchors-checked; observed: /);

  const batchRooted = triageDotReportDir({ reportDir: sink, manifest: staged.manifest, rootDir: repo });
  assert.equal(batchRooted.evidenceSummary?.rootEvidence, 'cited-anchors-checked');
  assert.match(formatMarkdownReport(batchRooted), /- \*\*Evidence Basis:\*\* local-host \(inspected-only; root: cited-anchors-checked; observed: /);

  // 2) Unrooted render reports root: not-requested.
  const singleUnrooted = triageDotOutput({ reportText: cleanRep, reportFileName: 'slice-1.md', manifest: staged.manifest });
  assert.equal(singleUnrooted.evidenceSummary?.rootEvidence, 'not-requested');
  assert.match(formatMarkdownReport(singleUnrooted), /- \*\*Evidence Basis:\*\* local-host \(inspected-only; root: not-requested; observed: /);

  // 3) design-md with 0 live anchors + --root reports root: not-observed (never fresh!).
  const designRep = `checked: spec\nnot checked: none\nNo file anchors.\n${END_OF_REPORT_MARKER}\n`;
  const designZero = triageDotOutput({ reportText: designRep, reportFileName: 'slice-1.md', manifest: staged.manifest, rootDir: repo, contract: 'design-md' });
  assert.equal(designZero.citationCheck, 'envelope-only');
  assert.equal(designZero.evidenceSummary?.rootEvidence, 'not-observed');
  assert.match(formatMarkdownReport(designZero), /root: not-observed/);

  // 4) Legacy result object lacking evidenceSummary renders not-recorded (never fresh!).
  const legacyClone = { ...singleRooted };
  delete legacyClone.evidenceSummary;
  assert.match(formatMarkdownReport(legacyClone), /- \*\*Evidence Basis:\*\* local-host \(not-recorded; root: not-recorded\)/);

  // 5) Drifted workspace reports root: drifted; non-regular workspace file reports root: failed.
  writeFileSync(aPath, 'export const a = 2;\n', 'utf8');
  const singleDrifted = triageDotOutput({ reportText: cleanRep, reportFileName: 'slice-1.md', manifest: staged.manifest, rootDir: repo });
  assert.equal(singleDrifted.evidenceSummary?.rootEvidence, 'drifted');
  assert.match(formatMarkdownReport(singleDrifted), /root: drifted/);

  rmSync(aPath, { force: true });
  mkdirSync(aPath, { recursive: true });
  const singleFailed = triageDotOutput({ reportText: cleanRep, reportFileName: 'slice-1.md', manifest: staged.manifest, rootDir: repo });
  assert.equal(singleFailed.evidenceSummary?.rootEvidence, 'failed');
  assert.match(formatMarkdownReport(singleFailed), /root: failed/);
});
