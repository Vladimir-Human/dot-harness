# AGENTS.md — dot-harness

## Verification Commands (zero `npm install`)
- Fast check (Node/SQLite, zero-dep, bins, manifests, SKILL.md, LF fixtures, hygiene): `npm run check:fast`
- Full unit & integration suite: `npm test`
- Offline user roundtrip (clean `0`, drift `3`, tamper `2`): `npm run demo`
- Clean tarball check (when changing files or manifests): `npm pack --ignore-scripts --json`

## Hard Invariants
- **Node.js `>= 24.15.0`:** required for ESM and silent `node:sqlite` (`DatabaseSync`, zero stderr warnings); guarded in `lib/node-version.mjs`.
- **Zero dependencies:** keep `"dependencies": {}` explicitly in `package.json`; `devDependencies`, `optionalDependencies`, `peerDependencies`, and `bundledDependencies` must stay absent or `{}`. Node built-ins only.
- **Offline trust boundary:** local files only; never read browser cookies/`auth.json`, probe provider quotas, or scrape remote endpoints.
- **CLI exit codes (`0`–`6`):** `0` ok, `1` usage/I/O/clipboard error, `2` policy/security/contract/tamper failure, `3` `DRIFT_ONLY`, `4` partial/timeout, `5` `UNKNOWN_DELIVERY` / unconfirmed permit replay, `6` `HOLD` / `WATCH_BUSY`. Do not change silently.
- **Tarball allowlist:** keep repo-only files (`tests/`, `AGENTS.md`, `CLAUDE.md`, `REVIEW.md`, `.github/`) outside `package.json#files` and `.github/workflows/ci.yml` exact-case allowlists.

## 3-OS Portability Traps
- **Path containment (`lib/paths.mjs`):** never write ad-hoc symlink walks; preserve macOS depth-1 system symlinks (`/var`, `/tmp`, `/etc`) while rejecting symlinks/junctions below depth 1, hard links (`nlink !== 1`), and Win32 reserved names across all OSes.
- **Windows SQLite WAL:** always close `DatabaseSync` handles in `finally`/`after` before `rmSync` or WAL locks trigger `EBUSY`.
- **Dynamic secret fixtures & LF:** assemble synthetic secret scanner inputs dynamically in memory (never commit literal token/PEM strings); keep LF bytes in `examples/offline-roundtrip/canned-*.md`; isolate `git` in tests (`GIT_CONFIG_GLOBAL`, `-c commit.gpgsign=false`).

## References
- PR rubric: `REVIEW.md` · Contributor workflow: `CONTRIBUTING.md` · Threat model: `SECURITY.md`
