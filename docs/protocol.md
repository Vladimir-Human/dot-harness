# dot-harness Review Protocol (v0.2.0)

This specification defines the on-disk artifacts, disjoint directory zones, Witness Firewall rules, SQLite WAL queue state machine, local arrival watcher, and report contract schemas implemented by `@vladimir-human/dot-harness` `0.2.0`.

A manual single-report review can skip `dot-queue` and `dot-watch` and go straight from `dot-stage` to `dot-triage`. Skipping those stages trades away queue idempotency, `UNKNOWN_DELIVERY` tracking, and settled verified-copy publication.

---

## 1. Three-Zone Disjoint Directory Split

Every run separates paths into three mutually disjoint filesystem zones:

| Zone | Typical flags | Write authority | Purpose |
|---|---|---|---|
| **Zone 1: Source repository** | `--files`, `--diff`, `--git-tree` + `--git-repo`, `--root` | Project owner (outside review) | Strictly read-only input to `dot-stage` and live drift reference for `dot-triage`. |
| **Zone 2: Trusted control plane** | `--control-dir` / `--queue`, `--out`, `--verified-dir`, `--receipt-dir`, post-publish `dot-triage --report-dir <verified-dir>` | Local operator / harness CLI | Holds `queue.sqlite` (+ `-wal`/`-shm`), `policy.json`, `staged/`, `verified-copies/`, and `receipts/`. |
| **Zone 3: Untrusted output sink** | `dot-stage --local-out`, `dot-watch --report-dir <sink>` | External report writer | Flat directory receiving expected `*.md` reports only; zero sidecars or temp files written by the harness. *(In direct manual runs without `dot-watch`, `dot-triage --report` / `--report-dir` reads saved reports directly.)* |

### Path containment rules (`lib/paths.mjs`, `dot-stage`, `dot-queue`)

- Shared validation in `lib/paths.mjs` (`inspectNoReparsePath`) walks native path segments from root to the deepest existing ancestor via `lstatSync` and rejects symlinks, directory junctions, and reparse points.
- On macOS (`darwin`), depth-1 system symlinks (`/var -> /private/var`, `/tmp -> /private/tmp`, `/etc -> /private/etc`) are resolved once to `/private/*` before walking remaining segments; any user symlink below depth 1 still fails closed with exit `2`.
- `lib/paths.mjs` also rejects UNC paths (`\\server\share`), drive-relative Windows paths, NTFS alternate data stream colons, control characters, and leading or trailing whitespace.
- Zone-specific guards add tighter host protections: `dot-queue` rejects OneDrive-synced folders on Windows (where cloud sync can corrupt SQLite WAL — avoid Dropbox, iCloud, and Google Drive sync folders too) and specific protected dot-directories (`.git`, `.ssh`, `.codex`, `.claude`, `.agents`) on `--control-dir`, while `dot-stage` rejects root, home, OS, and protected dot-directories on `--local-out`.
- Output filenames (`manifest.delivery.expectedOutputs[]`) must be flat `.md` names (`<= 132` UTF-16 code units and `<= 180` UTF-8 bytes) with no path separators, traversal segments, control characters, trailing dots/spaces, or Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, including superscript variants).

### Control-plane base directories, same-path backup, and restore

Pass `--control-dir <dir>` to place queue state at an explicit private local path outside both `--repo` and `--local-out`. Otherwise `dot-queue init` creates `<base>/<repo-slug>-<hash8>` under the OS base directory:

- **Windows:** `%LOCALAPPDATA%\dot-harness` (fallback: `%USERPROFILE%\AppData\Local\dot-harness`).
- **macOS:** `$XDG_STATE_HOME/dot-harness` when `XDG_STATE_HOME` is an absolute path; otherwise `~/Library/Application Support/dot-harness`.
- **Linux:** `$XDG_STATE_HOME/dot-harness` when `XDG_STATE_HOME` is an absolute path; otherwise `~/.local/state/dot-harness`.

`dot-queue init` creates `staged/`, `verified-copies/`, and `receipts/` with POSIX mode `0700`, commits `queue.sqlite` first (WAL mode, schema `user_version = 2`), and writes `policy.json` atomically (`0600`) last. `policy.json` binds `controlDir`, `repoDir`, `localOutDir`, `forbiddenGlobs`, `needleFiles`, and `policySha256`, which every subsequent `dot-queue` command verifies before touching the database.

Read-only commands (`status`, `pop-burst --dry-run`, `gc --dry-run`) open `queue.sqlite` read-only and never auto-create a missing database; a missing database fails closed as `queue-not-initialized`.

**Same-path backup and restore (relocation unsupported):** Because `policy.json` binds the canonical `controlDir` inside `policySha256`, moving an existing queue directory to a new path fails closed (`policy-binding-mismatch`). Relocating an existing queue to a different path is unsupported unless rebound. For same-path backup and restore: stop all writers, back up or restore the entire control directory (including `queue.sqlite`, `-wal`, `-shm`, `policy.json`, `staged/`, `verified-copies/`, and `receipts/`) at the exact original path, then run read-only `dot-queue status --queue <dir>` to confirm repository binding and pending work before admitting writes. Never initialize a fresh empty queue as a recovery step.

---

## 2. Staging and Exact `manifest.json` Schema (`dot-stage`)

`dot-stage` collects text inputs from one or more sources:

- `--files <paths...>`: explicit files or directories from disk (opened and verified via `fstatSync` as regular files before reading, with pre/post `dev`, `ino`, `size`, `mtimeNs`, and `ctimeNs` checks; rejects FIFOs, devices, binary files, and symlink escapes).
- `--diff <repo>` with optional `--base <ref>` (default `HEAD`): changed and untracked files plus a synthetic unified diff entry (`synthetic: true`).
- `--git-tree <oid>` with optional `--git-repo <dir>`, `--paths <rel...>`, and `--base <oid>`: the immutable mode that avoids reading the working tree altogether, streaming blobs via `git ls-tree` and `git cat-file --batch` (verifying exact OID, `blob` type, decimal byte count, and EOF). Passing `--paths` without `--git-tree` fails before any file I/O.

The staging directory `--out` must be disjoint from every staged source root and from `--local-out`, and must either not exist yet or be empty (a non-empty `--out` is refused with `out-dir-not-empty`). Output files are created exclusively (`flag: 'wx'`, POSIX `0600` inside `0700` dirs) with `manifest.json` written last.

Files are sharded into 1 to 4 disjoint slices (`--slices <1..4>`, with optional `--expected-output <csv>` for `--delivery local-disk` and optional `--effort <low|medium|high|max>`), keeping packs within `180,000` estimated tokens and `15 MiB`. Each file chunk is formatted with 1-based line numbers under `=== FILE: <rel> | LINES: <start>..<end> | SHA256: <sha256Short> ===`.

### Exact generated 2-file `manifest.json` (`schemaVersion: 1`)

Below is a complete, real `manifest.json` generated by `dot-stage` on `examples/offline-roundtrip/` (`src/a.js` and `src/b.js`; `createdAt` varies per run). Optional fields (`burstId`, `attemptId`, `nonce`, `snapshot: { kind, treeOid, baseOid, oidFormat }`, `delivery: { kind, outDir, expectedOutputs }`, `files[].gitOid`, `files[].synthetic`, and `files[].redactionMode`) appear only when those modes or flags are active:

```json
{
  "schemaVersion": 1,
  "createdAt": "2026-12-17T06:33:19.201Z",
  "mode": "direct",
  "effort": "standard",
  "contract": "audit-findings-v2",
  "task": "Audit error handling",
  "redacted": false,
  "limits": {
    "maxPackTokens": 180000,
    "maxPackBytes": 15728640
  },
  "totals": {
    "files": 2,
    "slices": 1,
    "packs": 1,
    "lines": 21,
    "bytes": 591,
    "estTokens": 169
  },
  "slices": [
    {
      "sliceId": 1,
      "packFiles": ["pack-1.txt"],
      "files": ["src/a.js", "src/b.js"],
      "bytes": 916,
      "estTokens": 262
    }
  ],
  "packs": [
    {
      "packId": 1,
      "sliceId": 1,
      "file": "pack-1.txt",
      "bytes": 916,
      "sha256": "1110502d4bfaff3157542a076a1fb4316e3d82f98083d2cd4da9bb891c94696a",
      "estTokens": 262,
      "files": ["src/a.js", "src/b.js"]
    }
  ],
  "files": [
    {
      "rel": "src/a.js",
      "lines": 9,
      "lineCount": 9,
      "bytes": 308,
      "packedBytes": 308,
      "rawBytes": 308,
      "rawSha256": "85b8170b5943c1afd0386ca47989cd4efc21abbc4654f88c41bb5364af25b184",
      "sha256": "85b8170b5943c1afd0386ca47989cd4efc21abbc4654f88c41bb5364af25b184",
      "packedSha256": "85b8170b5943c1afd0386ca47989cd4efc21abbc4654f88c41bb5364af25b184",
      "sha256Short": "85b8170b5943",
      "transform": "identity",
      "estTokens": 88,
      "sliceId": 1,
      "packIds": [1],
      "packFiles": ["pack-1.txt"],
      "redacted": false
    },
    {
      "rel": "src/b.js",
      "lines": 12,
      "lineCount": 12,
      "bytes": 283,
      "packedBytes": 283,
      "rawBytes": 283,
      "rawSha256": "6f41cb2b97617d961295fc7f57fbf5160f63ac8921402a5da524240fef0f25c1",
      "sha256": "6f41cb2b97617d961295fc7f57fbf5160f63ac8921402a5da524240fef0f25c1",
      "packedSha256": "6f41cb2b97617d961295fc7f57fbf5160f63ac8921402a5da524240fef0f25c1",
      "sha256Short": "6f41cb2b9761",
      "transform": "identity",
      "estTokens": 81,
      "sliceId": 1,
      "packIds": [1],
      "packFiles": ["pack-1.txt"],
      "redacted": false
    }
  ],
  "excluded": []
}
```

### Byte-count, line-count, and digest definitions

- **Normalized file bytes (`totals.bytes`, `files[].bytes`, `files[].packedBytes`):** Sum of UTF-8 byte lengths of normalized file contents (`308 + 283 = 591`).
- **Formatted physical pack bytes (`slices[].bytes`, `packs[].bytes`):** UTF-8 byte length of the formatted `pack-N.txt` artifact(s), including `=== FILE: ... ===` headers and line-number prefixes (`916` bytes for `pack-1.txt`).
- **Line counts and terminal EOF coordinate (`files[].lines`, `files[].lineCount`):** Computed via `normalizedText.split('\n').length`. A file ending with a trailing `\n` therefore includes an empty terminal coordinate (`src/a.js` has 8 code lines plus trailing LF = `9`; `src/b.js` has 11 code lines plus trailing LF = `12`; `totals.lines = 21`). Passing `end <= manifestFile.lines` thus permits that terminal empty coordinate in the v0.1.0 manifest contract; downstream diff/SARIF annotation tools must exclude synthetic EOF-only rows rather than treating that coordinate as an addressable source line.

| Field | Scope and comparison rule |
|---|---|
| `rawSha256` | SHA-256 of the original source bytes before UTF-8 BOM stripping, LF normalization, or `--redact` scrubbing. |
| `sha256` / `packedSha256` | SHA-256 of the normalized text actually placed into the pack. Transformations are recorded in `transform` (`identity`, or `+`-joined `bom-strip`, `lf-norm`, `redacted`). |
| `sha256Short` | First 12 lowercase hex characters of `packedSha256`; used as the per-file citation anchor alongside full 64-hex digests. |
| `packs[].sha256` | SHA-256 of the complete physical `pack-N.txt` file, computed before `manifest.json` is serialized. |
| `manifestSha256` | SHA-256 of the exact serialized `manifest.json` bytes written by `dot-stage` (returned on stdout and referenced in prompts, never embedded inside `manifest.json`). Never recompute a pin from a reformatted example; pin the exact generated file digest and pass it to `dot-watch --expected-manifest-sha256`. |

### Screening, redaction, blocked filenames, and clipboard behavior

These four controls are distinct:

1. **Built-in blocked filenames (always enforced unless `--skip-excluded` skips directory/diff scans):** Baseline blocked patterns (non-exhaustive examples: `.env*`, `auth.json`, `settings.json`, and private key extensions; see `classifyForbiddenPath` in `scripts/stage-dot-pack.mjs`) fail closed with `blocked-filename` (exit `2`). `--redact` never overrides blocked filenames.
2. **Default content credential screening (`lib/findings.mjs`):** Checks inputs and re-scans 100% of generated `pack-*.txt`, `manifest.json`, and `prompt-*.md` text before creating `--out`. Default mode fails closed (exit `2`) with zero echo of the matched secret.
3. **Optional content redaction (`--redact`):** Scrubs matched secrets inside allowed source files and records `redactionMode: "scrub-v1"` on each redacted entry in `files[]`.
4. **Opt-in clipboard copy (`--clip`):** Runs after files are written to `--out`. If clipboard copy fails (for example on headless Linux without `DISPLAY`/`WAYLAND_DISPLAY`), `dot-stage` prints the committed staged paths, emits a warning with `clipboardError`, and exits `1`. `dot-stage` never clears the clipboard.

---

## 3. Witness Firewall (Optional Blind-Review Controls)

When preparing blind reviews or repairs where hidden test suites or expected answers must never reach the reviewer, three cumulative controls apply:

1. **Unskippable path deny globs (`dot-stage --deny-glob <csv>`):** Any matched source path fails closed with exit `2` (`--skip-excluded` cannot bypass `--deny-glob`).
2. **Pre-line-numbering & post-pack byte scan + bound receipt (`dot-stage --needle-file <path>`):** `dot-stage` reads UTF-8 JSONL needle definitions (rejecting malformed JSONL lines fail-closed; `encoding: "hex"` with `in`/`input_hex`, `encoding: "repeat"` with `pattern_hex`/`pattern` + `count`, or `input_utf8`/`utf8`/`in`/`input_hex`/`hex`/`repeat`/raw string lines; per-file cap `16 MiB`, per-record repeat cap `1,048,576`, and aggregate decoded-byte ceiling `32 MiB` / `33,554,432` bytes summed across all supplied `--needle-file` inputs before derived hex/SHA-256 expansion; empty needle files fail closed with `empty-needle-file`). It expands raw bytes, JSON-escaped forms, hex encodings, and SHA-256 hashes, scans raw source buffers **before** line-number prefix insertion (tracking unified diff `@@` hunk line counts so literal `---`/`+++` lines inside active hunks cannot spoof file paths), and re-scans 100% of final `pack-*.txt`, `manifest.json`, and `prompt-*.md` bytes before creating `--out`. `--contract heal-v2` always requires `--needle-file` (plus explicit `--expected-output` under `--delivery local-disk`). Any match exits `2` with **zero echo** of the needle file, index, or matched text. Only when `--needle-file` is supplied and passes cleanly does `dot-stage` write `witness-receipt.json` (including `policyBindingSha256` binding policy content):

```json
{
  "schemaVersion": 1,
  "manifestSha256": "<64-hex>",
  "needleCount": 42,
  "needleFileCount": 1,
  "scannedArtifactsSha256": "<64-hex>",
  "verified": true
}
```

   `scannedArtifactsSha256` is computed deterministically as `sha256(UTF-8(JSON.stringify(scannedArtifacts.map(a => [a.label, sha256(a.buf)]))))` over `[pack-1.txt, ..., pack-N.txt, manifest.json, prompt-<mode>.md]` in that exact order (`scripts/stage-dot-pack.mjs`).

3. **Queue admission, staging, and send-permission gate (`dot-queue`):** For repair jobs (`contract: "heal-v2"`, enforced across all tiers), `dot-queue enqueue` refuses a bare `witness_firewall_verified: true` boolean and requires a manifest-bound `witnessFirewallReceipt`. At `dot-queue stage` (optionally exporting packs to a clean disjoint `--stage-dir`), those jobs require policy `--needle-file` configured at `init`; `dot-queue` invokes `dot-stage` internally and verifies that the fresh receipt has `verified === true` and matches `staged.manifestSha256` before committing `SEALED` (and checks that binding whenever policy `needleFiles` produce a receipt). At `dot-queue permit`, those attempts re-validate stored `witness_receipt_json` against `attempts.manifest_sha256` and enforce width-aware in-flight capacity before granting `SEND_INTENT` (exit `2` on any missing or mismatched receipt). Stale pre-send `RESERVED`/`SEALED` attempts auto-expire cleanly without mutating `SEND_INTENT`, `ACCEPTED`, or `UNKNOWN_DELIVERY` attempts.

---

## 4. SQLite WAL Queue State Machine (`dot-queue`)

`dot-queue` serializes state transitions in `queue.sqlite` (WAL mode, bounded busy-retry deadline) across seven tables: `meta`, `policy_binding` (binding control/repo/sink policy inside SQLite so `queue.sqlite` without `policy.json` fails closed as `partial-queue-state`), `jobs`, `attempts`, `attempt_slices`, `idempotency_keys`, and `events`.

### Ordered lifecycle (pseudocode; handoff separated from consumption)

```text
1. Reserve & seal:   init -> enqueue --request-id <key> -> pop-burst -> stage --attempt <id> --rev <n>
2. Permit & handoff: permit --attempt <id> --rev <n> --request-id <key> (require exit 0 AND sendAllowed===true; any replay exits 5 / sendAllowed===false)
                     -> [manual handoff] -> receipt --attempt <id> --event accepted | unknown_delivery | blocked --rev <n> --request-id <key>
3. Watch & triage:   dot-watch --manifest <sealed-manifest> --expected-manifest-sha256 <pin> --report-dir <sink> --verified-dir <vdir> --receipt-dir <rdir>
                     + dot-triage --report-dir <vdir> --manifest <sealed-manifest> --root <repo> --strict --separate-drift
4. Record & consume: (only after triage exit 0, ok===true, taskDisposition==='RESOLVED')
                     receipt --attempt <id> --event batch_valid (--sha256 or --slice-digests) --rev <n> --request-id <key>
                     -> ack --attempt <id> --sha256 <batchSha256> --consumer <name> --rev <post-batch-valid-rev>
```

- **Attempt states (`attempts.state`):** `RESERVED` -> `SEALED` -> `SEND_INTENT` -> `ACCEPTED` -> `FINISHED` (plus `UNKNOWN_DELIVERY`, `BLOCKED`, `CANCELLED`).
- **Result states (`attempts.result_state`):** `NONE` -> `SLICE_READY` -> `BATCH_VALID` -> `CONSUMED`.
- **Job states (`jobs.state`):** `QUEUED` -> `RESERVED` -> `CONSUMED` (plus `CANCELLED`, `EXPIRED`, `FAILED`). Transitioning an attempt to `BLOCKED` (refused once `result_state` is `BATCH_VALID` or `CONSUMED`) atomically marks its attached `RESERVED` jobs `FAILED` so active deduplication keys are freed; `finished` requires `result_state` in `BATCH_VALID` or `CONSUMED`.

### Enqueue job JSON schema

`enqueue --job <file.json> --request-id <key>` rejects duplicate JSON keys, unknown top-level fields (without echoing untrusted keys), and any secret detected in the serialized payload.

Minimal standard job vs protected repair job:

```json
{ "consumer": "ci-audit", "task": "Audit error handling", "files": ["src/a.js", "src/b.js"] }
```

```json
{
  "consumer": "repair-bot",
  "task": "Fix parser edge case",
  "tier": 0,
  "contract": "heal-v2",
  "isolation": "BLIND",
  "gitTree": "<40-or-64-hex-oid>",
  "paths": ["src/slot.c"],
  "witnessFirewallReceipt": {
    "schemaVersion": 1,
    "manifestSha256": "<64-hex>",
    "needleCount": 12,
    "scannedArtifactsSha256": "<64-hex>",
    "verified": true
  }
}
```

- **Required:** `consumer` (non-empty string), `task` (non-empty string), and exactly one input scope: `files` (non-empty array of relative paths or `{ rel, sha256?, hashDomain? }`), `gitTree` (OID string, with optional `paths` and `base`), or explicit `allowWholeRepo: true` (combining `files` with `gitTree`, or `paths` without `gitTree`, is refused).
- **Optional (with defaults):** `projectId` (`"default"`), `scopeId` (`"default"`), `tier` (`0..4`, default `1`), `contract` (`audit-findings-v2` | `design-md` | `heal-v2`, default `audit-findings-v2`), `duration` (`standard` | `heavy`, default `standard`), `mode` (`direct` | `light` | `deep` | `persistent` | `sharded` | `ultra`), `effort` (`low` | `medium` | `high` | `max`), `isolation` (`SCOPED_ONLY` | `BLIND`, default `SCOPED_ONLY`), `requiredWidth` (`1..4`, default `1`; `> 1` refused on `tier: 0` `BLIND` or unpartitioned jobs), `estInputTokens` (positive integer, default `10000`, capped at `100000` or `180000` with `--allow-heavy`), `ttlSec` (`1..2592000`), `expectedOutput` (flat `.md` name), `hostChecks`, `qualityBar`, `exitCriterion`, and `witnessFirewallReceipt` (required on `tier: 0` `heal-v2`, where policy `--needle-file` must also be configured at `init`).

### Integrity invariants and canonical batch digests

- **Width, consumer, and slice binding:** `pop-burst` checks `requiredWidth` against the actual chosen slice count before mutating the database and only batches compatible disjoint jobs owned by the same `consumer`. `stage` preserves per-job file assignments across multi-job bursts and verifies single-consumer ownership, slice membership, and caller-pinned file hashes before committing `SEALED`.
- **Bootstrap vs compare-and-update revisions (`--rev`):** Creation and reservation commands (`init`, `enqueue`, `pop-burst`) do not take `--rev`. Compare-and-update commands require `--rev <n>` obtained from the prior command's JSON output or `dot-queue status`:
  - Attempt revision (`attempts.rev`): `stage`, `permit`, `receipt`, `ack`.
  - Job revision (`jobs.rev`): `cancel --job <id> --rev <n>`.
  - Queue meta revision (`meta.rev`): `pause`, `resume`.
  - `enqueue`, `permit`, and `receipt` also require `--request-id <key>` for idempotency.
- **Zero auto-retry on `UNKNOWN_DELIVERY` (exit `5`) and strict `sendAllowed` check:** `permit` checks `attempts.state` **before** replaying historical idempotency records:
  - In `UNKNOWN_DELIVERY`: returns exit `5`, `sendAllowed: false`, `reason: "UNKNOWN_DELIVERY_NO_AUTO_RETRY"` — even when replaying a previously succeeded `requestId`. The attempt continues holding capacity (`UNKNOWN_DELIVERY_OCCUPIED`, exit `6` on `pop-burst`) until reconciled via `receipt`.
  - In `SEND_INTENT` (while `result_state === 'NONE'`): replaying the same `requestId` returns exit `5`, `sendAllowed: false`, `reason: "AMBIGUOUS_REPLAY_RECONCILE_REQUIRED"`, and `ambiguousReplay: true` (only the first committed `SEALED -> SEND_INTENT` transition ever returns `sendAllowed: true`; stop, inspect the original handoff/sink, and record an explicit receipt). Once any slice or batch receipt exists (`SLICE_READY`, `BATCH_VALID`, `CONSUMED`), replay also returns `sendAllowed: false`.
  - For all other states past `SEND_INTENT` (`ACCEPTED`, `FINISHED`, `BLOCKED`, `CANCELLED`): replay returns exit `0` with `sendAllowed: false`. Operators and automation must perform a manual handoff **only** when `permit` exits `0` **and** returns `sendAllowed === true`.
- **Canonical `batch_sha256` & consumer-scoped `ack`:**
  - **Single-slice attempt (`1` slice):** Pass either `--sha256 <64-hex>` or a 1-item `--slice-digests`. Both normalize to `batch_sha256 = lowercase(slice_1_sha256)`.
  - **Multi-slice attempt (`2..4` slices):** `--slice-digests` is required (JSON array `[{"output":"slice-1.md","sha256":"..."}, ...]` or object map covering every `expected_output`). `dot-queue` orders slices by `slice_id ASC`, builds `orderedPairs = [[expected_output_1, sha256_1], [expected_output_2, sha256_2], ...]` with lowercase 64-hex digests, and computes `batch_sha256 = sha256(UTF-8(JSON.stringify(orderedPairs)))` (compact JSON, no whitespace).
  - **Worked 2-slice vector (165-byte preimage):** Using the exact copyable preimage expression `JSON.stringify([['slice-1.md', 'a'.repeat(64)], ['slice-2.md', 'b'.repeat(64)]])` (abbreviated display: `[["slice-1.md","aaaa..."],["slice-2.md","bbbb..."]]` — hash the full 165-byte expanded string, not the ellipses), `batchSha256` is `13b5fb2674716afdfea606d6ad2ad9ae300a3d11637df12372a86c8399db2047`.
  - **Acknowledgement:** The owning consumer passes that exact recorded `batchSha256` (returned in `receipt --event batch_valid` output) and the post-`batch_valid` attempt revision to `dot-queue ack --attempt <id> --sha256 <batchSha256> --consumer <name> --rev <n>`. `ack` verifies `result_state === 'BATCH_VALID'`, exact `batch_sha256` match, non-empty per-slice `output_sha256`, and consumer ownership.
- **Safe cancellation (`cancel --job <id> --rev <n>`):** Cancels only `QUEUED` or `RESERVED` jobs and refuses any job attached to a submitted, in-flight, or finished attempt (`SEND_INTENT`, `ACCEPTED`, `UNKNOWN_DELIVERY`, `FINISHED`, or any non-`NONE` `result_state`).
- **Queue hold (`HOLD`, exit `6`):** `pop-burst` exits `6` without mutating state when the queue is paused (`QUEUE_PAUSED`), empty (`QUEUE_EMPTY`), waiting on unconsumed verified batches (`BACKPRESSURE_UNCONSUMED_BATCHES`), occupied by an active attempt (`DOT_ROOM_BUSY` — another review attempt already occupies the single active slot for the default executor, `UNKNOWN_DELIVERY_OCCUPIED`, or `NO_CAPACITY`), or unable to satisfy `requiredWidth` (`REQUIRED_WIDTH_UNMET`).

---

## 5. Arrival Watching and Verified Copy Publication (`dot-watch`)

`dot-watch` monitors `--report-dir` strictly read-only using `fs.watch` plus a periodic fallback scan (`--scan-ms`, default `5000` ms). When `--expected-manifest-sha256 <64-hex>` is supplied, a manifest mismatch aborts immediately with exit `2`.

### Open-handle checks and 3-second quiescence

`dot-watch` requires a manifest staged with `--delivery local-disk` so `manifest.delivery.expectedOutputs[]` is populated (a missing `delivery.expectedOutputs` array fails closed). For each entry in `manifest.delivery.expectedOutputs[]`:

1. Validate flat filename and confirm canonical `realpath` stays directly inside `--report-dir`.
2. Open the file once: POSIX opens use kernel-enforced `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (atomic symlink refusal and non-blocking FIFO protection). Windows opens use `O_RDONLY` paired with pre-open `inspectNoReparsePath` / `lstat` / `realpath` reparse checks and post-open `fstat` checks — best-effort rather than kernel-atomic `O_NOFOLLOW` under a hostile same-user local process.
3. Assert via `fstatSync(fd, { bigint: true })` that the open handle is a regular file with **`nlink === 1n`** (refusing hardlinks) and size within contract limits (`<= 16 MiB`, or `<= 1 MiB` for `heal-v2`).
4. Stream bounded bytes from that open handle and re-check `fstatSync(fd)` after reading to confirm `(dev, ino, size, nlink === 1n)` did not change during the read.
5. Check raw bytes: reject UTF-8 BOM (`0xEF 0xBB 0xBF`), bare CR (`0x0D` not followed by `0x0A` — **always** rejected, even with `--allow-crlf`), CRLF (`0x0D 0x0A` — rejected by default; permitted only when `--allow-crlf` is set), NUL bytes, interior invalid UTF-8 (an incomplete trailing multibyte sequence at EOF stays `partial` until settled or timed out), and any stray bytes after the standalone final literal `<!-- END_OF_REPORT -->` (at most one trailing `\n` — or `\r\n` only when `--allow-crlf` is set — is permitted; trailing spaces, tabs, or extra lines fail closed).
6. Require `(dev, ino, size, sha256)` to remain identical for at least `--settle-ms` measured per slice on a monotonic clock. In publish mode (`--verified-dir`, `--receipt-dir`, or both supplied), `--settle-ms` must be **`>= 3000` ms**.

### Publication and bounded revocation window

- `--verified-dir` and `--receipt-dir` must be mutually disjoint from each other, from `--report-dir`, from `--manifest`'s directory, and from `--root`. `--verified-dir` publish mode **requires** `--receipt-dir` so `dot-watch` can hold an exclusive `.watch.lock` lease (`WATCH_BUSY` exit `6` on active contention, dead-PID reclaim, crash-restart adoption or `RECONCILE_REQUIRED` failure on mismatch/orphans) and emit `batch-receipt.json`. Receipt-only publication (`--receipt-dir` without `--verified-dir`) is permitted and writes JSON receipts without copying report files.
- `--once` runs a single non-publishing inspection pass (exits `0`, `2`, `3`, or `4`) and never publishes verified copies or receipts from one unsettled observation.
- Any unexpected stray file inside `--report-dir` outside `manifest.delivery.expectedOutputs[]` fails closed with `UNEXPECTED_SINK_ENTRY` (exit `2`) across wait, `--once`, and timeout paths. Opt-in `--wait-all` defers non-security slice citation/contract failures until remaining slices arrive or time out (still exiting `2`).
- Slices settle in memory until every expected slice passes per-slice hygiene, contract, and citation checks; only after the final cross-file batch triage and `(dev, ino, size, sha256)` re-check pass does publish mode write exclusive copies into `--verified-dir` (`flag: 'wx'`, POSIX `0700`/`0600`) and atomic per-slice + `batch-receipt.json` files into `--receipt-dir`. **Revocation window:** On a change detected between settlement and final batch verification (or on a batch-level failure such as a cross-file SHA conflict), `dot-watch` revokes any verified copy written by that attempt (if `--verified-dir` was set), records `REVOKED_MUTATED` (or batch failure), and exits `2`. Once `dot-watch` exits, later edits in the mutable sink cannot change its prior exit status — always consume the verified snapshot in `--verified-dir`, never the mutable sink.

---

## 6. Report Contracts and Producer Specification (`dot-triage`)

`dot-triage` validates either a single file (`--report <file>`) or a batch directory (`--report-dir <dir>`) against `--manifest <manifest.json>`, defaulting `--contract` to `manifest.contract` (`audit-findings-v2` if unset).

### 6.1 `audit-findings-v2` (default, `<= 16 MiB`)

A report ends with standalone literal `<!-- END_OF_REPORT -->` (outside code fences) and contains either a fenced JSON block with `"findings": [...]`, anchored prose/table citations, or an unresolved `UNSAT` / `SPEC_CONFLICT` declaration.

- **Finding JSON object schema (`findings[]`):**
  - **Schema-required fields (hard-checked in both normal and `--strict` modes):** `file` (safe relative path matching `manifest.files[].rel`, exact case on Linux), `title` (non-empty single-line string), `scenario` (non-empty string). Missing any of these triggers `invalid-finding-schema` (hard failure, exit `2` even without `--strict`).
  - **Anchor fields (required for verification — missing values fail `--strict`):**
    - `lines`: positive integer or inclusive range matching `/^(?:L)?([1-9]\d*)(?:\s*[-–—]\s*(?:L)?([1-9]\d*))?$/i` (no leading zeros, no `:` separator) with `1 <= start <= end <= manifestFile.lines`. Omitting `lines` (or giving an invalid range) puts the finding into `unverifiedOrOutOfRange` (`missing-line-number`), failing `--strict` with exit `2` (in non-strict mode, reported as unverified with exit `0`).
    - `sha256`: exact 12-hex prefix or full 64-hex string matching `manifestFile.packedSha256`. Omitting `sha256` puts the finding into `staleOrIncompleteAnchors` (`missing-sha256`), failing `--strict` with exit `2` (never exit `3` under `--separate-drift`; in non-strict mode, reported as incomplete with exit `0`).
  - **Optional fields:** `priority` (`P0`..`P3`, defaults to `P3`), `category` (defaults to `"correctness"`), `evidence`, `fix`, `confidence` (`dot-stage` prompts request numeric `0..100`; `dot-triage` normalizes missing or unparseable values to `50` and `(0, 1)` fractions to percentages), `origin`.
  - **Strict empty-result rule:** Valid `{"findings": []}` passes `--strict`. A report with **neither** a structured findings JSON block **nor** anchored citations (nor `UNSAT`/`SPEC_CONFLICT`) fails with `missing-findings-payload`.
  - **Multi-slice batch metadata:** When `execution_meta.slices_completed` is present in a multi-slice batch, each slice must declare its own 1-based slice index without duplicating another slice's coverage.

Minimal accepted `audit-findings-v2` report (matching `examples/offline-roundtrip/src/a.js`; note that `dot-triage` verifies only the envelope and anchor, not the technical truth of the prose claim):

````markdown
```json
{
  "findings": [
    {
      "priority": "P2",
      "category": "correctness",
      "file": "src/a.js",
      "lines": "5-7",
      "sha256": "85b8170b5943",
      "title": "Possible integer precision loss for large digit strings",
      "scenario": "Passing \"9007199254740993\" exceeds Number.MAX_SAFE_INTEGER and rounds silently when multiplied by 100 in IEEE 754 arithmetic.",
      "confidence": 92
    }
  ]
}
```
<!-- END_OF_REPORT -->
````

Minimal rejected `audit-findings-v2` report (out-of-range line `999` and wrong SHA-256 -> exit `2` under `--strict`):

````markdown
```json
{
  "findings": [
    {
      "priority": "P0",
      "file": "src/a.js",
      "lines": "999",
      "sha256": "deadbeef1234",
      "title": "Fabricated line and hash",
      "scenario": "Line 999 does not exist in src/a.js."
    }
  ]
}
```
<!-- END_OF_REPORT -->
````

Two separate missing-anchor failures under `--strict` (both exit `2`; non-strict exits `0` while reporting the failure bucket):

- **Missing `lines`:** `{ "file": "src/a.js", "sha256": "85b8170b5943", "title": "Missing range", "scenario": "Line omitted." }` -> `unverifiedOrOutOfRange` (`missing-line-number`).
- **Missing `sha256`:** `{ "file": "src/a.js", "lines": "5-7", "title": "Missing digest", "scenario": "Digest omitted." }` -> `staleOrIncompleteAnchors` (`missing-sha256`, never exit `3`).

### 6.2 `design-md` (`<= 16 MiB`)

Requires standalone trailing `<!-- END_OF_REPORT -->` plus both `checked:` and `not checked:` header lines. Any cited manifest `file:line` anchors are checked against line bounds (and against SHA if provided; omitted SHAs are reported explicitly as bounds-only, not SHA-matched). When no manifest anchors appear, `citationCheck` is reported as `"envelope-only"`.

- **Minimal accepted `design-md`:**
  ```markdown
  checked: src/a.js
  not checked: src/b.js
  Summary of design trade-offs.
  <!-- END_OF_REPORT -->
  ```
- **Minimal rejected `design-md`:** Omitting `not checked:` (or omitting `<!-- END_OF_REPORT -->`) fails with `missing-checked-header` (or `missing-end-marker`), exit `2` under `--strict`.

### 6.3 `heal-v2` (`<= 1 MiB`, canonical `lib/heal-v2.mjs`)

Parsed canonically by `lib/heal-v2.mjs` (`parseHealV2Reply`). Requires strict UTF-8 (no BOM, no NUL, strict LF-only), `<= 1 MiB`, at most 5 leading prose lines before Block 1, zero stray text afterward, standalone trailing `<!-- END_OF_REPORT -->`, and **exactly two** triple-backtick fenced blocks:

- **Block 1 (`json`):** Strict bounded-depth JSON with zero duplicate keys at any nesting depth containing only `{ binding, root_cause? }`, where `binding` carries exact `spec_sha256`, `abi_h_sha256`, `base_gen` (decimal `u64`), `base_bank` (`"A"` | `"B"`), `base_wasm_sha256`, `base_source_sha256`, `attempt`, and `max_attempts`.
- **Block 2 (mutually exclusive):** Either a `c` block containing exactly one `/* SPECBANK_CANDIDATE_BEGIN */` and one `/* SPECBANK_CANDIDATE_END */` with non-empty candidate code (requiring non-empty `file:line` citations in `root_cause`), or a negative `UNSAT` / `SPEC_CONFLICT` block with non-empty rationale (`citationCheck: "envelope-only"`).
- **Rejected layouts:** Tilde/4-backtick/indented fences, duplicate JSON keys, missing/malformed `binding`, missing candidate markers, bare single-block `UNSAT`, `> 5` prose lines, CRLF/BOM/NUL, or size `> 1 MiB` fail closed with `heal-contract-invalid` or `oversized-report` (exit `2`).

### 6.4 Unresolved (`UNSAT` / `SPEC_CONFLICT`) grammar & mutually exclusive disposition order

`dot-triage` recognizes unresolved declarations in three forms outside code fences (or as a dedicated fence):

1. Fenced block with info string `` ```UNSAT `` or `` ```SPEC_CONFLICT ``.
2. Fenced JSON object containing `"status": "UNSAT"` or `"status": "SPEC_CONFLICT"` (with optional `"reason"` or `"detail"`).
3. Standalone line `UNSAT: <reason>`, `SPEC_CONFLICT: <reason>`, `## UNSAT`, or `## SPEC_CONFLICT`.

`dot-triage` always computes `deliveryOk` and **`taskDisposition`** using the following **mutually exclusive precedence order** (`triageDotOutput` and `triageDotReportDir` in `scripts/triage-dot-output.mjs`) — consumers must handle all three `taskDisposition` values explicitly:

| Precedence | Condition | `taskDisposition` | `ok` | `--strict` / `--separate-drift` exit |
|---|---|---|---|---|
| **1 (highest)** | `hasUnsatOrConflict === true` (regardless of `deliveryOk` or live drift) | `UNSAT_OR_CONFLICT` | `false` | Always `2` (never `3`) |
| **2** | `hasUnsatOrConflict === false` and `deliveryOk === true` | `RESOLVED` | `true` | `0` |
| **3** | `hasUnsatOrConflict === false` and `deliveryOk === false` | `NOT_EVALUATED` | `false` | `2` (or `3` strictly on pure live-tree drift with `--separate-drift` + `--root`) |

Combined-case examples under this exact precedence:

- **`UNSAT` + live workspace drift:** `deliveryOk: false`, `hasUnsatOrConflict: true`, `taskDisposition: "UNSAT_OR_CONFLICT"`, `driftOnly: false`, exit `2` (even with `--separate-drift`).
- **`UNSAT` + malformed/truncated delivery:** `deliveryOk: false`, `hasUnsatOrConflict: true`, `taskDisposition: "UNSAT_OR_CONFLICT"`, exit `2`.
- **Valid anchors + live drift (no `UNSAT`):** `deliveryOk: false`, `hasUnsatOrConflict: false`, `taskDisposition: "NOT_EVALUATED"`, `driftOnly: true`, exit `2` with `--strict` alone or exit `3` with `--separate-drift`.

When `--root <dir>` is passed, live-tree drift is checked **after** validating citations against the original manifest snapshot (applying matching redaction if the manifest was staged with `--redact`). A wrong snapshot digest or out-of-range line is always a hard failure (exit `2` under `--strict`), even if the live file also changed.

---

## 7. Unified Exit-Code Contract (`0..6`)

| Code | Producers | Meaning | Operator action |
|---|---|---|---|
| `0` | All commands | Requested operation succeeded (non-strict `dot-triage` without hard failures also exits `0`, including `UNSAT_OR_CONFLICT` or `NOT_EVALUATED`). | Inspect publication status, `citationCheck`, and `taskDisposition` (`RESOLVED`, `UNSAT_OR_CONFLICT`, `NOT_EVALUATED`) separately before acting. |
| `1` | All commands | Usage error, bad arguments, missing file, I/O error, or `--clip` failure after staging. | Fix flags/paths; check already-written staged paths if `--clip` failed. |
| `2` | `stage`, `queue`, `watch`, `triage` | Hard policy, secret/witness, symlink/hardlink, contract, tamper, or mutation-revocation failure — or any `--strict` / `--separate-drift` failure (including `UNSAT_OR_CONFLICT`). | Fail closed; preserve diagnostics without leaking protected data. |
| `3` | `watch`, `triage` | Pure workspace drift only (`DRIFT_ONLY`) when `--separate-drift` + `--root` are passed. | Compare findings against current files or re-stage a fresh snapshot. |
| `4` | `watch` | Missing/partial slices under `--once`, or watcher soft timeout (`--timeout-sec`). | Inspect outstanding outputs; do not mark batch complete. |
| `5` | `queue` | `UNKNOWN_DELIVERY` on `permit` or `receipt --event unknown_delivery`. | Reconcile original handoff first; never auto-resend. |
| `6` | `queue`, `watch` | `HOLD` on `pop-burst` (paused, empty, backpressure, busy slot, or `requiredWidth` unmet), or `WATCH_BUSY` when another process holds `.watch.lock` in `--receipt-dir`. | Check `dot-queue status` or active `.watch.lock` holder and wait for capacity or resume. |
