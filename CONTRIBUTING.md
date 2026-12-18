# Contributing to dot-harness

Thank you for your interest in contributing to `dot-harness`. Keep changes minimal, portable across all three operating systems, and free of runtime dependencies.

## Hard Architectural Rules

1. **Node.js `>= 24.15.0` required:** `dot-harness` relies on ESM and Node's built-in `node:sqlite` (`DatabaseSync`) with zero experimental stderr warnings.
2. **Zero runtime or dev dependencies (`"dependencies": {}` explicitly present, `"devDependencies"` absent or empty):** This is a strict project rule enforced in CI. **Pull requests that remove `"dependencies": {}` or add npm runtime/dev dependencies or native addons will be rejected.** Use Node.js built-in modules only.
3. **Offline, local-files-only trust boundary:** Do not submit code that reads browser cookies or `auth.json`, scrapes undocumented web endpoints, automates CAPTCHA bypasses, or adds account/quota probing.

## Local Development Workflow

No `npm install` step is needed. Run `npm run check:fast` for fast local/CI parity checks and see [REVIEW.md](REVIEW.md) for the PR review failure rubric.

### 1. Verify Runtime

```sh
node --version
node -e "import('node:sqlite')"
```

Confirm Node.js is `>= 24.15.0` and importing `node:sqlite` produces zero stderr output.

### 2. Run the Full Test Suite

```sh
node --test tests/*.test.mjs
```

### 3. Run the Offline Roundtrip Example

Run the automated 5-step offline demo (`npm run demo`) or interactive catch quiz (`node examples/catch.mjs --ask`), or run the manual staging, strict citation verification, and drift detection flow against `examples/offline-roundtrip` inside a fresh private temporary directory:

```sh
TMP_DIR="$(mktemp -d)"
cp -R examples/offline-roundtrip "$TMP_DIR/fixture"

node bin/dot-harness.mjs stage \
  --root "$TMP_DIR/fixture" \
  --files "$TMP_DIR/fixture/src/a.js" "$TMP_DIR/fixture/src/b.js" \
  --out "$TMP_DIR/pack" \
  --task "Audit error handling"

node bin/dot-harness.mjs triage \
  --report "$TMP_DIR/fixture/canned-report.md" \
  --manifest "$TMP_DIR/pack/manifest.json" \
  --root "$TMP_DIR/fixture" \
  --strict
```

The clean triage run must exit `0`. After editing a cited line in `"$TMP_DIR/fixture"` (for example in `"$TMP_DIR/fixture/src/a.js"`), re-running `triage` against `--root "$TMP_DIR/fixture"` with `--strict --separate-drift` must exit `3` (`DRIFT_ONLY`). When finished, remove only the temporary parent directory created by this run (`rm -rf -- "$TMP_DIR"`).

### 4. Check Clean Tarball Packaging (When Changing Files or Manifests)

```sh
npm pack --ignore-scripts --json
```

Verify the tarball matches the required/allowed member check enforced in `.github/workflows/ci.yml` (including npm-managed `package.json`, `LICENSE`, `SECURITY.md`, CLI/library/scripts/skill/examples, and only `.md`, `.svg`, or `.png` documentation files under `docs/`, with no `tests/`, `.git/`, temporary fixtures, or personal paths), and test installing the `.tgz` offline into a clean temp directory with `npm install --offline --ignore-scripts --no-audit --no-fund <tarball>`.

## 3-OS Portability Rules (Linux, Windows, macOS)

CI runs every pull request on `ubuntu-latest`, `windows-latest`, and `macos-latest`. Follow these rules so changes stay portable:

- **Use `lib/paths.mjs` for path containment:** Never write ad-hoc symlink walks or filename regexes. Preserve depth-1 handling for macOS system symlinks (`/var -> /private/var`, `/tmp -> /private/tmp`, `/etc -> /private/etc`) while rejecting every symlink or junction below depth 1.
- **Respect OS path semantics:** Do not split POSIX filenames on `\`, and do not lowercase path keys on case-sensitive Linux. Enforce cross-platform Win32 reserved filename restrictions (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, trailing dots/spaces) consistently across all platforms.
- **Close SQLite handles before cleanup:** Always close `DatabaseSync` connections inside `finally` or `after` hooks before calling `rmSync`, or Windows WAL locks will trigger `EBUSY` failures.
- **Isolate `git` in tests:** Pass `GIT_CONFIG_GLOBAL` (`NUL` on Windows, `/dev/null` on POSIX) and `-c commit.gpgsign=false` in test helpers so local GPG/SSH signing configs never hang or fail tests.
- **Keep shell and clipboard helpers portable:** On Windows, fall back to `powershell.exe` when `pwsh` is absent. On headless Linux (no `WAYLAND_DISPLAY` or `DISPLAY`), fail clipboard copy cleanly without spawning hanging `xclip`/`wl-copy` processes or losing staged files.
- **Never commit literal credentials in tests:** Assemble synthetic secret scanner inputs dynamically in memory (for example via string concatenation) so literal token prefixes or PEM headers never enter git history.

## Pull Request Process and Commit Hygiene

1. **Discuss contract changes first:** Open an issue before changing CLI exit codes (`0`–`6`, including `5` `UNKNOWN_DELIVERY` and `6` `HOLD`), SQLite queue schema, manifest JSON fields, or skill/plugin manifest layouts.
2. **Keep pull requests focused:** One logical fix or feature per PR, with regression tests that fail before the fix and pass after. Never weaken existing assertions or fail-closed checks.
3. **Commit messages:** Use concise, imperative commit subjects in English (Conventional Commits style preferred, e.g., `fix(watch): revoke slice on final-triage mutation`, `test(paths): cover macOS depth-1 system symlinks`).
4. **PR description:** Complete the pull request template and note which Node version and operating system(s) you tested on.
5. **Security issues:** Report security vulnerabilities privately per [SECURITY.md](SECURITY.md) instead of opening a public PR.

## License

By contributing to `dot-harness`, you agree that your contributions will be licensed under the [MIT License](LICENSE).
