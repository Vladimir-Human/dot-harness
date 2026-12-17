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
