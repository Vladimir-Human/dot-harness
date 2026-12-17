#!/usr/bin/env node
// examples/catch.mjs — Interactive (--ask on TTY) & non-interactive CI replay:
// "Catch the AI Hallucination" using the real installed dot-stage and dot-triage bins
// over bundled offline fixtures (zero network, zero external paths).

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  appendFileSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { checkNodeVersion } from '../lib/node-version.mjs';

checkNodeVersion();

const pkg = dirname(fileURLToPath(new URL('../package.json', import.meta.url)));
const pkgJson = JSON.parse(readFileSync(join(pkg, 'package.json'), 'utf8'));
const bins = pkgJson.bin || {};
assert.ok(bins['dot-stage'] && bins['dot-triage'], 'package.json bin map must expose dot-stage and dot-triage');

const kit = join(pkg, 'examples', 'offline-roundtrip');
const work = (realpathSync.native || realpathSync)(mkdtempSync(join(tmpdir(), 'dh-quiz-')));
let rl = null;

try {
  const root = join(work, 'source');
  const pack = join(work, 'control');
  const inbox = join(work, 'reports');
  const names = ['a.js', 'b.js'];
  const files = names.map((n) => join(root, 'src', n));

  const askRequested = process.argv.includes('--ask');
  const quiz = askRequested && Boolean(process.stdin.isTTY) && Boolean(process.stdout.isTTY);
  if (askRequested && !quiz) {
    process.stderr.write('Note: --ask requires an interactive TTY; running non-interactive replay instead.\n');
  }
  rl = quiz ? createInterface({ input: process.stdin, output: process.stdout }) : null;

  function run(bin, args, stepLabel) {
    const exe = resolve(pkg, bins[bin]);
    const r = spawnSync(process.execPath, [exe, ...args], {
      cwd: work,
      shell: false,
      encoding: 'utf8',
      maxBuffer: 256 * 1024,
      timeout: 15_000,
      windowsHide: true,
    });
    if (r.error || r.signal || !Number.isInteger(r.status)) {
      throw new Error(
        `[${stepLabel}] CLI "${bin}" did not finish cleanly: ${r.error?.message || r.signal || 'unknown'}`,
      );
    }
    const stderrBrief = String(r.stderr || '').trim().replace(/[^\x20-\x7e]/g, '?').slice(0, 160);
    return { status: r.status, stdout: r.stdout || '', stderrBrief };
  }

  mkdirSync(join(root, 'src'), { recursive: true });
  mkdirSync(inbox, { recursive: true });
  for (let i = 0; i < names.length; i += 1) {
    copyFileSync(join(kit, 'src', names[i]), files[i]);
  }
  const good = 'canned-report.md';
  const bad = 'canned-tampered.md';
  for (const n of [good, bad]) {
    const raw = readFileSync(join(kit, n), 'utf8');
    assert.equal(raw.includes('\r'), false, `Bundled fixture "${n}" must use strict LF line endings`);
    writeFileSync(join(inbox, n), raw, 'utf8');
  }

  const stageRes = run(
    'dot-stage',
    ['--root', root, '--files', ...files, '--out', pack, '--task', 'Audit error handling'],
    'stage',
  );
  assert.equal(
    stageRes.status,
    0,
    `[stage] dot-stage exited ${stageRes.status}${stageRes.stderrBrief ? `: ${stageRes.stderrBrief}` : ''}`,
  );
  console.log('0 = anchored; 2 = rejected; 3 = snapshot OK, source changed');

  function check(name, stepLabel) {
    const res = run('dot-triage', [
      '--report', join(inbox, name),
      '--manifest', join(pack, 'manifest.json'),
      '--root', root,
      '--strict',
      '--separate-drift',
      '--json',
    ], stepLabel);
    let payload = null;
    try {
      payload = JSON.parse(res.stdout);
    } catch {
      throw new Error(
        `[${stepLabel}] dot-triage exited ${res.status} without JSON output${res.stderrBrief ? `: ${res.stderrBrief}` : ''}`,
      );
    }
    return { status: res.status, payload, stderrBrief: res.stderrBrief };
  }

  function assertBadCitationVerdict(res, stepLabel) {
    assert.equal(res.status, 2, `[${stepLabel}] expected exit 2, got ${res.status}`);
    assert.equal(res.payload?.ok, false, `[${stepLabel}] expected ok=false`);
    assert.equal(res.payload?.deliveryOk, false, `[${stepLabel}] expected deliveryOk=false`);
    assert.equal(res.payload?.truncated, false, `[${stepLabel}] unexpected framing/truncation failure`);
    const badReasons = new Set((res.payload?.unverifiedOrOutOfRange || []).map((u) => u.reason));
    assert.ok(
      badReasons.has('line-out-of-range') || badReasons.has('sha256-mismatch'),
      `[${stepLabel}] expected invalid-anchor rejection (line-out-of-range or sha256-mismatch), got ${JSON.stringify([...badReasons])}`,
    );
    assert.equal(badReasons.has('line-out-of-range'), true, `[${stepLabel}] expected primary line-out-of-range rejection`);
    const hardReasons = new Set((res.payload?.hardFailures || []).map((h) => h.reason));
    assert.equal(hardReasons.has('missing-end-marker'), false, `[${stepLabel}] unexpected missing-end-marker`);
    assert.equal(hardReasons.has('crlf-not-allowed'), false, `[${stepLabel}] unexpected crlf-not-allowed`);
  }

  const index = JSON.parse(readFileSync(join(pack, 'manifest.json'), 'utf8')).files;
  const pretty = (v) => JSON.stringify(v).replace(/[^\x20-\x7e]/g, '?').slice(0, 150);

  function card(name) {
    const md = readFileSync(join(inbox, name), 'utf8');
    const body = md.match(/^```json[ \t]*\n([\s\S]*?)^```[ \t]*$/m);
    assert.ok(body, 'Bundled fixture report must contain a fenced json block');
    const rows = JSON.parse(body[1]).findings;
    assert.ok(Array.isArray(rows) && rows.length > 0, 'Fixture report must contain non-empty findings');
    for (const f of rows) {
      console.log('Cited', pretty([f.file, f.lines, f.sha256]));
      const hit = index.find((e) => e.rel === f.file);
      const hash = String(f.sha256 || '').length === 12 ? hit?.sha256Short : hit?.sha256;
      console.log('Pack ', hit ? pretty([hit.rel, hit.lines, hash]) : 'no such path');
    }
  }

  async function round(stepLabel, prompt, name, want, why, assertDetail) {
    console.log(prompt);
    card(name);
    const guess = rl ? (await rl.question('Predict 0, 2 or 3: ')).trim() : null;
    const res = check(name, stepLabel);
    assert.equal(res.status, want, `[${stepLabel}] unexpected verdict for ${name}: expected ${want}, got ${res.status}`);
    if (assertDetail) assertDetail(res, stepLabel);
    console.log(rl ? (guess === String(res.status) ? 'Right.' : 'Look again.') : 'Replay.', res.status, why);
  }

  await round(
    'round-1-clean',
    'Original report, untouched copy.',
    good,
    0,
    'This is our positive control.',
    (res, step) => {
      assert.equal(res.payload?.ok, true, `[${step}] expected ok=true`);
      assert.equal(res.payload?.taskDisposition, 'RESOLVED', `[${step}] expected RESOLVED`);
    },
  );
  assertBadCitationVerdict(check(bad, 'neg-control-clean'), 'neg-control-clean');

  const bytes = files.reduce((n, p) => n + readFileSync(p).length, 0);
  assert.ok(bytes > 0);
  console.log('Extra claim: both source files are empty. Would you accept the claim?');
  if (rl) await rl.question('Answer, then press Enter: ');
  console.log('No. Total bytes:', bytes, 'The claim was on this card, not checked by triage.');

  appendFileSync(files[0], '\n// local edit\n');
  await round(
    'round-2-drift',
    'Same report after a local edit.',
    good,
    3,
    'Restage before placing a comment.',
    (res, step) => {
      assert.equal(res.payload?.driftOnly, true, `[${step}] expected driftOnly=true`);
    },
  );
  await round(
    'round-3-bad-drifted',
    'Second report, same local edit.',
    bad,
    2,
    'Drift cannot excuse it.',
    assertBadCitationVerdict,
  );
} finally {
  try {
    rl?.close();
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
