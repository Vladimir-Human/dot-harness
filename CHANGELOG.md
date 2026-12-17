# Changelog

All notable changes to `@vladimir-human/dot-harness` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-17

### Added

- **Zero-dependency Node.js 24 CLI (`@vladimir-human/dot-harness`):** Shipped the unified `dot-harness` dispatcher (`./bin/dot-harness.mjs`) plus shorthand bins `dot-stage`, `dot-queue`, `dot-watch`, and `dot-triage`. Runs on Node.js `>= 24.15.0` with unflagged built-in `node:sqlite` and zero npm runtime dependencies.
- **Snapshot staging and screening (`dot-stage`):** Stages `--files`, `--diff`, or immutable `--git-tree` snapshots into line-numbered packs, `manifest.json`, and prompts inside an empty or fresh `--out` directory. Default screening fails closed on common credentials and blocked filenames; content redaction (`--redact`), clipboard copy (`--clip`), and witness needle scanning (`--deny-glob`, `--needle-file` with manifest-bound `witness-receipt.json`) are opt-in.
- **Optional local SQLite WAL queue (`dot-queue`):** Serializes multi-slice or tracked review handoffs across disjoint control directories (`staged/`, `verified-copies/`, `receipts/`) with optimistic revision checks (`--rev`), request idempotency, same-consumer batching, and manifest-bound witness-receipt verification for protected repair jobs. Blocks auto-retry on `UNKNOWN_DELIVERY` (exit `5`) and signals queue holds with exit `6`.
- **Optional read-only arrival watcher (`dot-watch`):** Monitors the report sink with zero sidecar writes, enforcing `O_NOFOLLOW` on POSIX (best-effort reparse checks on Windows), `nlink === 1`, and `>= 3,000 ms` SHA-256 quiescence in publish mode. On a change detected between settlement and final batch verification, revokes any verified copy written by that attempt and exits `2`.
- **Citation and drift triage (`dot-triage`):** Validates `audit-findings-v2`, `design-md`, and `heal-v2` reports against `manifest.json` (including strict UTF-8 no BOM and LF-only default in batch mode). Separates delivery validity (`deliveryOk`) from `taskDisposition` (`RESOLVED`, `UNSAT_OR_CONFLICT`, `NOT_EVALUATED`) and isolates pure live-tree drift as exit `3` under `--separate-drift` when `--root` is supplied.
- **Cross-platform path containment (`lib/paths.mjs`):** Refuses ancestor symlinks and junctions across Linux, Windows, and macOS while permitting macOS depth-1 system symlinks (`/var`, `/tmp`, `/etc`). Enforces flat portable `.md` output names across every command.
- **Offline demo, citation quiz, Agent Skill, and CI:** Shipped `examples/offline-roundtrip/` (`npm run demo`), interactive/replay citation quiz `examples/catch.mjs`, portable `skills/dot-harness/SKILL.md`, and copy-safe `dot-harness install-skill` (`claude`, `codex`, `cursor`, `agents`, `all`, or `--dest <dir>`) in the npm tarball; repository root separately ships native plugin manifests for Claude Code, Codex, Cursor, and Gemini CLI (repository-only, not bundled in the npm tarball or standalone skill ZIP). PR and `main` CI run source tests without dependency installation and smoke-test an installed npm tarball offline on Linux, Windows, and macOS; tag releases additionally build, verify, and attest both the `.tgz` and standalone skill `.zip`.

For complete schemas, contract rules, and exit codes `0..6`, see [docs/protocol.md](docs/protocol.md).
