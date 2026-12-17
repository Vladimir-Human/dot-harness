// START_MODULE_CONTRACT
// PURPOSE: Unit tests for vendored zero-dependency lib/findings.mjs, lib/paths.mjs, and lib/node-version.mjs.
// SCOPE: Secret true positives (assembled dynamically in memory), function-call false-positive regression checks, findings JSON parsing/validation, macOS depth-1 firm-link path walks, POSIX literal backslash preservation, Win32 reserved names (incl. superscripts), and Node version / lazy SQLite guards.
// DEPENDS: node:test, node:assert/strict, ../lib/findings.mjs, ../lib/paths.mjs, ../lib/node-version.mjs.
// LINKS: ../lib/findings.mjs; ../lib/paths.mjs; ../lib/node-version.mjs.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  canonicalizeFilePath,
  createKnownFiles,
  hasSecret,
  isSafeRelativeFilePath,
  normalize,
  parseFindings,
  sanitizeText,
  scrubSecrets,
  scrubTaskSecrets,
  validateParsedFindings,
} from '../lib/findings.mjs';
import { checkNodeVersion, loadNodeSqlite, parseNodeVersion } from '../lib/node-version.mjs';
import {
  inspectNoReparsePath,
  isValidFlatMdFilename,
  resolveMacOsFirmLinkRoot,
  splitNativeSegments,
  validatePortableOutputFilename,
} from '../lib/paths.mjs';

test('lib/findings catches real/synthetic secret literals without false positives on function calls or code references', () => {
  // Dynamically assembled synthetic secrets (never stored verbatim as literals in source).
  const sk = ['sk', 'proj', 'ABCDEF1234567890abcdef1234567890'].join('-');
  const akia = ['AKIA', '0123456789ABCDEF'].join('');
  const ghp = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_');
  const pem = `${['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('')}\nMIIEowIBAAKCAQEA7vFAKEKEYBODY9876543210\n${['-----END ', 'RSA PRIVATE KEY-----'].join('')}`;
  const jwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV'].join('.');
  const uuidCred = ['12345678-1234-1234-1234-1234567890ab', 'abcdef01234567890123'].join(':');

  const positives = [
    { sample: `const k = "${sk}";`, needle: sk },
    { sample: `aws_access = "${akia}"`, needle: akia },
    { sample: `GITHUB_TOKEN=${ghp}`, needle: ghp },
    { sample: pem, needle: 'MIIEowIBAAKCAQEA7vFAKEKEYBODY9876543210' },
    { sample: `Authorization: Bearer ${jwt}`, needle: jwt },
    { sample: `CRED=${uuidCred}`, needle: uuidCred },
    { sample: 'OPENAI_API_KEY=plain_super_secret_key_value_9988', needle: 'plain_super_secret_key_value_9988' },
    { sample: 'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY0000000000', needle: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY0000000000' },
    { sample: 'password = "MyP@ssw0rd(12345)!"', needle: 'MyP@ssw0rd(12345)!' },
    { sample: 'api_secret = my_raw_unquoted_secret_literal_9988', needle: 'my_raw_unquoted_secret_literal_9988' },
    { sample: 'https://alice:supersecretpass@example.com/repo.git', needle: 'supersecretpass' },
  ];

  for (const { sample, needle } of positives) {
    assert.equal(sample.includes(needle), true, `Test fixture must contain its own needle: ${sample.slice(0, 24)}...`);
    assert.equal(hasSecret(sample, { prose: false }), true, `Expected hasSecret(code) to flag sample: ${sample.slice(0, 24)}...`);
    assert.equal(hasSecret(sample, { prose: true }), true, `Expected hasSecret(prose) to flag sample: ${sample.slice(0, 24)}...`);
    const scrubbedCode = scrubSecrets(sample, { prose: false });
    assert.equal(scrubbedCode.includes(needle), false, `scrubSecrets(code) leaked secret needle for sample: ${sample.slice(0, 24)}...`);
    const scrubbedTask = scrubTaskSecrets(sample);
    assert.equal(scrubbedTask.includes(needle), false, `scrubTaskSecrets leaked secret needle for sample: ${sample.slice(0, 24)}...`);
  }

  // Zero false positives on function calls, method chains, type names, and env placeholders!
  const cleanCodeLines = [
    "const ownerToken = randomBytes(16).toString('hex');",
    'const cfg = { token: generate_token() };',
    'let token = state.token.clone();',
    'const session_token = run_security_http_probes(port);',
    'const apiKey = getApiKeyFromConfig(env);',
    'const secret = std::env::var("APP_SECRET");',
    'const token = process.env.OPENAI_API_KEY;',
    'interface AuthTokenResponseDTO { max_tokens: number; }',
    'const key = config.auth.accessToken;',
  ];

  for (const line of cleanCodeLines) {
    assert.equal(hasSecret(line, { prose: false }), false, `False positive hasSecret(code) on: ${line}`);
    assert.equal(hasSecret(line, { prose: true }), false, `False positive hasSecret(prose) on: ${line}`);
    assert.equal(scrubTaskSecrets(line), line, `False positive scrubTaskSecrets on: ${line}`);
  }
});

test('lib/findings parses, canonicalizes, and validates structured review findings safely', () => {
  assert.equal(isSafeRelativeFilePath('src/app.mjs'), true);
  assert.equal(isSafeRelativeFilePath('../escape.mjs'), false);
  assert.equal(isSafeRelativeFilePath('/etc/passwd'), false);
  assert.equal(isSafeRelativeFilePath('C:\\Windows\\win.ini'), false);
  assert.equal(isSafeRelativeFilePath('src/file:stream.txt'), false);

  const known = createKnownFiles(['src/App.mjs', 'lib/util.mjs']);
  assert.equal(canonicalizeFilePath('b/src/app.mjs', known), 'src/App.mjs');
  assert.equal(canonicalizeFilePath('./lib/util.mjs', known), 'lib/util.mjs');

  // Lazy createKnownFiles defers loading until first lookup and loads at most once across repeated lookups in either order!
  let lazyLoadsA = 0;
  const lazyKnownA = createKnownFiles([], () => {
    lazyLoadsA += 1;
    return ['src/Lazy.mjs'];
  });
  assert.equal(lazyLoadsA, 0, 'Lazy inventory must not invoke loader during construction');
  assert.equal(lazyKnownA.hasExact('src/Lazy.mjs'), true);
  assert.equal(lazyLoadsA, 1);
  assert.equal(canonicalizeFilePath('b/src/Lazy.mjs', lazyKnownA), 'src/Lazy.mjs');
  assert.equal(lazyLoadsA, 1, 'Repeated lookups must reuse cached inventory');

  let lazyLoadsB = 0;
  const lazyKnownB = createKnownFiles([], () => {
    lazyLoadsB += 1;
    return ['src/Lazy.mjs'];
  });
  assert.equal(lazyLoadsB, 0);
  assert.equal(canonicalizeFilePath('b/src/Lazy.mjs', lazyKnownB), 'src/Lazy.mjs');
  assert.equal(lazyLoadsB, 1);
  assert.equal(lazyKnownB.hasExact('src/Lazy.mjs'), true);
  assert.equal(lazyLoadsB, 1);

  // Surrogate-safe truncation keeps the largest intact prefix without leaving a lone high surrogate!
  const emojiText = 'A'.repeat(4) + '\uD83D\uDE80'.repeat(5);
  const truncAtBoundary = sanitizeText(emojiText, { maxLen: 6 });
  assert.equal(truncAtBoundary, 'AAAA…');
  assert.equal(truncAtBoundary.isWellFormed(), true);
  assert.ok(truncAtBoundary.length <= 6);
  const truncAfterPair = sanitizeText(emojiText, { maxLen: 7 });
  assert.equal(truncAfterPair, 'AAAA\uD83D\uDE80…');
  assert.equal(truncAfterPair.isWellFormed(), true);
  assert.ok(truncAfterPair.length <= 7);

  // Anchored line-range parser rejects prose with stray digits.
  assert.equal(normalize({ file: 'src/App.mjs', lines: 'around 10 or 20', title: 't', scenario: 's' }, '', known).start, 0);
  assert.equal(normalize({ file: 'src/App.mjs', lines: 'L10-L14', title: 't', scenario: 's' }, '', known).end, 14);

  // Bounded parseFindings handles pathological brace floods quickly without hanging.
  const flood = `${'{"x":'.repeat(3000)}{"findings":[]}`;
  const floodParsed = parseFindings(flood);
  assert.ok(floodParsed && Array.isArray(floodParsed.findings));

  const rawReport = [
    'Intro text',
    '```json',
    JSON.stringify({
      findings: [
        {
          priority: 'P1',
          category: 'security',
          file: 'b/src/app.mjs',
          lines: '10-14',
          title: 'Missing length bound',
          scenario: 'Oversized input triggers OOM',
          evidence: 'readFileSync(p)',
          fix: 'Use bounded readSync',
          confidence: 91,
        },
        {
          priority: 'P2',
          file: '../escape.mjs',
          title: 'Bad path',
          scenario: 'Should be dropped',
        },
        {
          priority: 'P2',
          file: 'src/unknown-file.mjs',
          title: 'Unknown file not in knownFiles',
          scenario: 'Must be dropped when knownFiles is provided',
        },
      ],
    }),
    '```',
  ].join('\n');

  const parsed = parseFindings(rawReport);
  assert.ok(parsed);
  const val = validateParsedFindings(parsed, 'dot-harness', known);
  assert.equal(val.total, 3);
  assert.equal(val.kept.length, 1);
  assert.equal(val.dropped, 2);
  assert.equal(val.kept[0].file, 'src/App.mjs');
  assert.equal(val.kept[0].confidence, 91);
});

test('lib/paths handles macOS depth-1 OS firm links, rejects depth>1 symlinks, preserves POSIX backslashes, and enforces portable filenames', () => {
  // Mock macOS filesystem where /var -> private/var (OS firm link) and /private/var/folders/user-link is a user symlink.
  const makeStat = ({ dir = false, file = false, sym = false, size = 10 } = {}) => ({
    isDirectory: () => dir,
    isFile: () => file,
    isSymbolicLink: () => sym,
    size,
  });

  const mockLstat = (p) => {
    if (p === '/var' || p === '/tmp' || p === '/etc') return makeStat({ sym: true });
    if (p === '/private' || p === '/private/var' || p === '/private/var/folders' || p === '/private/var/folders/ab') {
      return makeStat({ dir: true });
    }
    if (p === '/private/var/folders/ab/user-link') return makeStat({ sym: true });
    const err = new Error('ENOENT');
    err.code = 'ENOENT';
    throw err;
  };
  const mockReadlink = (p) => {
    if (p === '/var') return 'private/var';
    if (p === '/tmp') return 'private/tmp';
    if (p === '/etc') return 'private/etc';
    throw new Error('EINVAL');
  };
  const mockRealpath = (p) => {
    if (p === '/var') return '/private/var';
    if (p === '/tmp') return '/private/tmp';
    if (p === '/etc') return '/private/etc';
    return p;
  };
  const mockStat = () => makeStat({ dir: true });

  // 1. Depth-1 /var firm link on darwin resolves cleanly to /private/var/...
  const firm = resolveMacOsFirmLinkRoot('/', ['var', 'folders', 'ab', 'out'], {
    platform: 'darwin',
    lstatFn: mockLstat,
    readlinkFn: mockReadlink,
    realpathFn: mockRealpath,
  });
  assert.equal(firm.rewrittenFromFirmLink, true);
  assert.equal(firm.walkRoot, '/private/var');
  assert.deepEqual(firm.walkSegments, ['folders', 'ab', 'out']);

  const okDarwin = inspectNoReparsePath('/var/folders/ab/new-out', {
    label: '--out',
    cwd: '/private/var/folders/ab',
    platform: 'darwin',
    lstatFn: mockLstat,
    statFn: mockStat,
    readlinkFn: mockReadlink,
    realpathFn: mockRealpath,
  });
  assert.equal(okDarwin.ok, true, JSON.stringify(okDarwin));
  assert.equal(okDarwin.canonicalPath, '/private/var/folders/ab/new-out');

  // 2. Depth > 1 user-created symlink under /var/folders/ab/user-link MUST still be rejected!
  const badDarwin = inspectNoReparsePath('/var/folders/ab/user-link/out', {
    label: '--out',
    cwd: '/private/var/folders/ab',
    platform: 'darwin',
    lstatFn: mockLstat,
    statFn: mockStat,
    readlinkFn: mockReadlink,
    realpathFn: mockRealpath,
  });
  assert.equal(badDarwin.ok, false);
  assert.equal(badDarwin.reason, 'reparse-point');

  // 3. POSIX literal backslash stays intact as a single segment (never split into 2 segments!).
  assert.deepEqual(splitNativeSegments('/tmp/dir\\with\\bs/sub', '/', 'linux'), ['tmp', 'dir\\with\\bs', 'sub']);

  // 4. Leading/trailing whitespace is rejected instead of silently trimmed.
  const wsBad = inspectNoReparsePath(' /tmp/foo ', { label: '--out', platform: 'linux' });
  assert.equal(wsBad.ok, false);
  assert.equal(wsBad.reason, 'invalid-path');

  // 5. Portable output filename validation (incl. Win32 reserved names + superscripts + .md requirement).
  assert.equal(isValidFlatMdFilename('slice-1.md'), true);
  assert.equal(isValidFlatMdFilename('slice-1.txt'), false);
  assert.equal(isValidFlatMdFilename('NUL.md'), false);
  assert.equal(isValidFlatMdFilename('COM1.md'), false);
  assert.equal(isValidFlatMdFilename('COM\u00b9.md'), false);
  assert.equal(isValidFlatMdFilename('LPT\u00b2.md'), false);
  assert.equal(isValidFlatMdFilename('slice-1.md '), false);
  // Exact 180-byte UTF-8 boundary check: 88 two-byte chars (176 B) + 1 ASCII (1 B) + ".md" (3 B) = 180 B passes; 181 B fails!
  const utf8At180 = `${'\u0416'.repeat(88)}a.md`;
  const utf8At181 = `${'\u0416'.repeat(88)}ab.md`;
  assert.equal(Buffer.byteLength(utf8At180, 'utf8'), 180);
  assert.equal(Buffer.byteLength(utf8At181, 'utf8'), 181);
  assert.equal(isValidFlatMdFilename(utf8At180), true);
  assert.equal(isValidFlatMdFilename(utf8At181), false);
  assert.equal(validatePortableOutputFilename('sub/slice-1.md').reason, 'traversal-expected-output');
});

test('lib/node-version enforces Node >= 24.15.0 floor (including prereleases) and lazy SQLite error reporting', () => {
  assert.deepEqual(parseNodeVersion('v24.22.3'), { major: 24, minor: 22, patch: 3, prerelease: null, raw: '24.22.3' });
  assert.deepEqual(parseNodeVersion('24.15.0-rc.1'), { major: 24, minor: 15, patch: 0, prerelease: 'rc.1', raw: '24.15.0-rc.1' });
  assert.throws(() => checkNodeVersion({ versionStr: '20.19.0' }), (err) => err.code === 'ERR_NODE_VERSION_UNSUPPORTED');
  assert.throws(() => checkNodeVersion({ versionStr: '22.14.0' }), (err) => err.code === 'ERR_NODE_VERSION_UNSUPPORTED');
  assert.throws(() => checkNodeVersion({ versionStr: '24.14.9' }), (err) => err.code === 'ERR_NODE_VERSION_UNSUPPORTED');
  assert.throws(() => checkNodeVersion({ versionStr: '24.15.0-rc.1' }), (err) => err.code === 'ERR_NODE_VERSION_UNSUPPORTED');
  assert.throws(() => checkNodeVersion({ versionStr: '24.15.0-nightly20260101' }), (err) => err.code === 'ERR_NODE_VERSION_UNSUPPORTED');
  assert.equal(checkNodeVersion({ versionStr: '24.15.0' }).ok, true);
  assert.equal(checkNodeVersion({ versionStr: '24.15.0+build.1' }).ok, true);
  assert.equal(checkNodeVersion({ versionStr: '24.15.1-rc.1' }).ok, true);

  assert.throws(
    () => loadNodeSqlite({ versionStr: '24.22.3', requireFn: () => { throw new Error('no sqlite'); } }),
    /node:sqlite.*unavailable/i,
  );
  const realSqlite = loadNodeSqlite();
  assert.equal(typeof realSqlite.DatabaseSync, 'function');
});
