# Changelog

All notable changes to `@vladimir-human/dot-harness` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-18

### Added

- **Canonical `heal-v2` parser (`lib/heal-v2.mjs`):** Added a single zero-dependency parser shared by `dot-triage` and `dot-watch` with strict bounded-depth JSON duplicate-key rejection, exact decimal `u64` precision for `binding.base_gen`, exact 2-block framing (`` ```json `` + `` ```c `` with `SPECBANK_CANDIDATE_BEGIN`/`SPECBANK_CANDIDATE_END` markers, or `UNSAT`/`SPEC_CONFLICT` with non-empty rationale), `<= 5` leading prose lines, and strict UTF-8/LF-only byte checks (`<= 1 MiB`).
- **New CLI flags across the pipeline:**
  - `dot-stage --requested-model <id>`: records the requested model identifier in `manifest.requestedModel` and prompt headers (explicitly separated from confirmed execution metadata).
  - `dot-queue stage --stage-dir <dir>`: exports a clean, strictly disjoint staging directory for external readers while keeping control-plane receipts under `controlDir/staged/`.
  - `dot-queue receipt --slice-digests-file <file.json>`, `--receipt-file <batch-receipt.json>`, `--manual-reconcile`, and `--actor <name>`: supports shell-safe multi-slice digest files, verifies `batch_valid` against a trusted `dot-watch` `batch-receipt.json` by default, and provides an auditable manual reconciliation override.
  - `dot-watch --wait-all` and `--strict-schema`: defers non-security slice citation/contract failures until remaining slices arrive or time out (still failing closed with exit `2`), and enables full `audit-findings-v2` schema checks during watching.
  - `dot-triage --strict-schema` and `--slice <id>`: enforces opening `checked:`/`not checked:` headers, fenced-JSON-only findings, and `execution_meta.slices_completed` on single- and multi-slice manifests, and binds single-file `--report` verification to exact per-slice `allowedSliceFiles` ownership.

### Changed & Hardened

- **Raw-buffer multiline & diff-hunk Witness Firewall (`dot-stage`):** Runs Witness Firewall needle scans across raw file bytes before line-number prefix insertion so multiline needles cannot evade detection across line boundaries, tracks unified diff `@@` old/new line counts so literal `---`/`+++` lines inside active hunks cannot spoof file headers, rejects malformed JSONL needle lines fail-closed, binds policy content via `policyBindingSha256`, and requires `--needle-file` (plus explicit `--expected-output` under `--delivery local-disk`) for `--contract heal-v2`.
- **Single-writer watcher lease, crash-restart adoption, and fail-closed sink inventory (`dot-watch`):** Enforces an exclusive `.watch.lock` lease in `--receipt-dir` returning `WATCH_BUSY` (exit `6`) on active contention while reclaiming dead-PID locks, adopts matching verified copies after a crash restart (or fails closed with `RECONCILE_REQUIRED` on mismatch/orphans), requires `--receipt-dir` whenever `--verified-dir` publish mode is used, publishes verified copies only after the full batch passes, and rejects stray unexpected files in `--report-dir` (`UNEXPECTED_SINK_ENTRY`) across wait, `--once`, and timeout paths.
- **Width-aware queue capacity, pre-send TTL sweep, and receipt gates (`dot-queue`):** Enforces width-aware in-flight permit caps, checks `policy_binding` and `prompt_sha256` persistence, enforces `heal-v2` Witness Firewall receipts across all job tiers, automatically expires stale pre-send `RESERVED`/`SEALED` attempts while preserving non-expired sibling jobs and never touching `SEND_INTENT`/`ACCEPTED`/`UNKNOWN_DELIVERY`, and releases `RESERVED` jobs cleanly on terminal staging errors.
- **Per-slice citation ownership (`dot-triage`):** Enforces `allowedSliceFiles` ownership on both single-file `--report` (mapped from `expectedOutputs` basename or explicit `--slice <id>`) and multi-slice `--report-dir` verification so cross-slice citations fail closed.
- **Skill installer & test suite:** Updated `install-skill` required payload verification to include `lib/heal-v2.mjs` and expanded automated coverage to 36/36 passing unit, CLI, and adversarial regression tests across all five test files.

## [0.1.1] - 2026-12-17

### Fixed

- **Queue prompt-overflow rollback (`dot-queue`):** Removed the nonexistent `updated_at` column from the `jobs` compensation update on post-pack compact-prompt overflow, verified affected row counts, and surfaced recovery errors so failed single-job (`BLOCKED`/`FAILED`) and multi-job (`CANCELLED`/`QUEUED`) reservations release the lane cleanly instead of stranding unrelated jobs.
- **Explicit execution mode and Unicode output preservation (`dot-queue`):** Prevented implicit-mode seeds from silently coalescing with and downgrading explicit `ultra` jobs regardless of arrival order, and normalized output filename deduplication keys with Unicode NFC + lowercase matching `dot-stage`.
- **Fail-closed `SEND_INTENT` permit replay (`dot-queue`):** Replaying an already-committed `SEND_INTENT` permit while delivery is unconfirmed now exits `5` with `sendAllowed: false` (`AMBIGUOUS_REPLAY_RECONCILE_REQUIRED`), ensuring only the first committed `SEALED -> SEND_INTENT` transition ever returns `sendAllowed: true`.
- **Single-output completion and findings fence strictness (`dot-triage`):** Validated declared `execution_meta.slices_completed` on 1-output batches and single-file triage (rejecting empty `[]` without an explicit `UNSAT`/`SPEC_CONFLICT` block) and flagged malformed or competing top-level JSON findings fences instead of falling back to an earlier draft fence.
- **TOCTOU-safe skill upgrades and uninstalls (`install-skill`):** Retained preflight marker and file inventories per target and verified the displaced directory after moving it aside (restoring on concurrent local edits instead of deleting modified user files).
- **Documentation and release-instruction polish:** Tightened `README.md` and `README.ru.md` introductions and quiz hooks, distinguished convenience tag lookups from verified 40-hex commit-SHA source pins in `README.md`, and separated `--once` from `--receipt-dir`-only watching in `README.ru.md`.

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
