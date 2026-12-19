# dot-harness

**English** · [Русский](README.ru.md) · [Protocol](docs/protocol.md) · [Agent Skill](skills/dot-harness/SKILL.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md) · [Notes on X](https://x.com/Vladimir_Human)

[![CI](https://github.com/Vladimir-Human/dot-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/Vladimir-Human/dot-harness/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Vladimir-Human/dot-harness)](https://github.com/Vladimir-Human/dot-harness/releases) [![Node 24.15.0+, zero dependencies](https://img.shields.io/badge/Node-%3E%3D24.15.0%20%C2%B7%200%20deps-417e38)](package.json) [![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Work with all GPT models (`GPT-6.3 Astra Max / Persistent`, `GPT-6.2`, and the rest of the GPT lineup) in parallel through OpenAI Dots (`chatgpt.com/dots`) without burning your local Codex CLI 5h/weekly quota.**

`dot-harness` is an independent, unofficial local **Node.js >= 24.15.0** CLI (zero npm dependencies) and Agent Skill built as a clean, reliable local pipeline for working with **all GPT models through OpenAI Dots parallel subagents** — while working equally well with any other cloud assistant, local model, or human reviewer. As of December 2026, OpenAI Dots currently runs parallel subagents in a separate cloud workspace pool outside your local Codex CLI 5h/weekly quota, making it a practically unlimited offload lane for heavy multi-file audits, architecture specs, and deep analysis under current OpenAI limits. **You pick the GPT model and tier inside your signed-in Dots UI; Dots' pool, concurrency, and quota rules are OpenAI's live runtime behavior (subject to your plan and live terms).** `dot-harness` strictly stages and verifies local files via manual handoff — it never alters billing or quotas, reads zero browser cookies or `auth.json`, calls zero undocumented private APIs, and never bypasses limits or CAPTCHAs.

Instead of pasting huge diffs into a web chat by hand and guessing whether line numbers are real, `dot-harness` packs secret-screened, line-numbered slices with pinned `manifest.json` SHA-256 digests (`dot-stage`, with prompt modes such as `--mode sharded` or `--mode persistent` kept separate from `--effort low|medium|high|max`), tracks repeat multi-slice handoffs in an optional SQLite WAL queue (`dot-queue`), watches a disjoint local output directory until every slice settles (`dot-watch`), and verifies cited paths, line bounds, and SHA-256 hashes against the staged snapshot (`dot-triage --strict`), checking the live working tree when `--root` is passed and isolating pure workspace drift as exit `3` (`DRIFT_ONLY`) with `--root --separate-drift`. A real line can still support a bad argument, so read the cited code before acting.

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-replay-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-replay-light.svg">
  <img src="docs/assets/hero-replay-light.svg" width="680" alt="Terminal replay of dot-harness: secret and witness scan clears with zero hits, dot-stage pins a git-tree HEAD snapshot and manifestSha256, dot-watch verifies nlink==1 and 3-second SHA-256 settlement, dot-triage --strict verifies END_OF_REPORT and file:line SHA anchors, and the pipeline finishes BATCH_VALID with exit 0.">
</picture></p>

*Independent, unofficial offline CLI; not affiliated with OpenAI or Graphviz. Works strictly with local files and manual prompt handoffs into your signed-in OpenAI Dots session or any other reviewer — zero browser cookies, zero `auth.json` reads, zero undocumented private APIs, and zero limit or CAPTCHA bypasses (full notice below).*

## Why use `dot-harness` with OpenAI Dots (`chatgpt.com/dots`)

Running multi-file tasks directly in OpenAI Dots by hand breaks down fast: giant prompts exceed the composer cap, secrets slip into copy-pasted diffs, parallel subagents overwrite or truncate output files, and local edits make returned line numbers stale. `dot-harness` builds a clean, repeatable local pipeline around your signed-in Dots workflow.

Prerequisites for the walkthrough below: **Node.js >= 24.15.0**, **Git**, and the global bins on `PATH` (without a global install, replace `dot-stage`, `dot-watch`, and `dot-triage` with `node bin/dot-harness.mjs stage`, `watch`, and `triage`).

1. **Create an empty disjoint sink and stage secret-screened slices + a compact prompt.** `--compact-prompt` enforces a local `<= 4,096` UTF-8 byte ceiling (exiting `1` if exceeded) to keep prompts compact for web chat composers (a local CLI guard, not an OpenAI UI guarantee). `dot-stage` prints `manifestSha256` for pinning in step 3:

```sh
mkdir ../dot-sink

dot-stage \
  --diff ./my-repo \
  --mode sharded --slices 4 \
  --delivery local-disk --local-out ../dot-sink \
  --compact-prompt \
  --out ../dot-stage \
  --task "Audit error handling, concurrency, and security boundaries"
```

`--diff` scans the entire Git working tree from `--base` (default `HEAD`; use `--files ... --root ./my-repo` or `--git-tree <oid> --paths ...` for narrower scope), and `--slices 4` requests **up to 4 disjoint logical slices** (actual slice count, pack files, and expected outputs are recorded in `../dot-stage/manifest.json`).

2. **Paste `../dot-stage/prompt-sharded.md` into your OpenAI Dots chat**, choose your GPT model/tier in the Dots UI, and let Dots fan out parallel subagents across the slices listed in `manifest.json`. `--delivery local-disk` requires a Dots/host session with read access to `../dot-stage` and write access to the pre-created `../dot-sink`; for attachment-only web chat with no local disk writes, stage with `--delivery cloud-chat`, attach the packs and `manifest.json`, and save replies locally. For deep single-thread work, `--mode persistent --exit-criterion "..."` embeds a prompt stop condition (not a host-side watchdog).

3. **Wait with manifest pinning and verify mechanically on disk.** `dot-watch` verifies `--expected-manifest-sha256`, acquires an exclusive `.watch.lock` lease in `--receipt-dir` (required alongside `--verified-dir` for publish mode; returns `WATCH_BUSY` exit `6` if another watcher is active), rejects stray files in the sink (`UNEXPECTED_SINK_ENTRY`), waits for every expected slice (`>= 3,000 ms` SHA-256 quiescence + `<!-- END_OF_REPORT -->`, default `720 s` soft timeout returning exit `4`; add `--wait-all` to defer non-security slice failures until all slices arrive), and publishes write-once copies into `--verified-dir` + `batch-receipt.json` into `--receipt-dir` only after the full batch passes. Continue only after terminal exit `0` (`BATCH_VALID`), then run strict triage on the published copies (`exit 0` valid, `exit 2` hallucinated/tampered, `exit 3` local disk drift):

```sh
dot-watch \
  --manifest ../dot-stage/manifest.json \
  --expected-manifest-sha256 <manifestSha256> \
  --report-dir ../dot-sink \
  --verified-dir ../dot-verified \
  --receipt-dir ../dot-receipts \
  --root ./my-repo \
  --separate-drift

dot-triage \
  --report-dir ../dot-verified \
  --manifest ../dot-stage/manifest.json \
  --root ./my-repo \
  --strict --strict-schema --separate-drift
```

The CLI runs on **Node.js >= 24.15.0** — chosen for unflagged built-in `node:sqlite` with **zero npm runtime dependencies** and no native `node-gyp` builds. It stages explicit files (`--files`), a working-tree delta (`--diff <repo>`, which includes changed tracked files, non-ignored untracked files, and a synthetic unified diff patch when eligible tracked diffs exist — always inspect the staged file list and packs before sharing, or use `--files` for narrow selection), or immutable Git tree blobs (`--git-tree`, the mode that avoids reading the working tree). It screens inputs for common credentials and blocked filenames before writing anything out, optionally tracks manual handoffs in a local SQLite WAL queue and watches a separate report directory, and verifies returned citations and live drift.

## Offline quickstart

Requires **Node.js >= 24.15.0** (Linux, macOS, or Windows). No account, API key, global install, or npm registry access is needed.

Start from a cloned checkout (`cd dot-harness`) or unpack a checksum-verified [v0.2.0 release](https://github.com/Vladimir-Human/dot-harness/releases/tag/v0.2.0) tarball into an empty temporary directory after checking `SHA256SUMS.txt`:

```sh
tar -xf ./vladimir-human-dot-harness-0.2.0.tgz
cd package
node bin/dot-harness.mjs --version
```

`node examples/catch.mjs --ask` — 15 seconds, no account, network, or model: three model citations, one edited file; commit to an exit code before the real CLI prints it (omit `--ask` for a non-interactive replay):

```sh
node examples/catch.mjs --ask
# Non-interactive replay (zero TTY required):
node examples/catch.mjs
```

You can also run the bundled 5-step smoke demo (`stage` -> `watch --once` -> clean `triage` -> drift -> tampered) in an isolated temp directory without modifying package files:

```sh
npm run demo
```

To step through clean verification, drift isolation, and tampered citation rejection manually, copy `examples/offline-roundtrip/` into a fresh, non-existent folder and invoke the local `node bin/dot-harness.mjs` dispatcher. Before copying, make sure `./demo-roundtrip` and `./demo-pack` do not already exist (re-running `cp -R` over an existing folder nests `offline-roundtrip/` inside it; use new names or remove only the folders created in this session).

POSIX (Linux / macOS):

```sh
cp -R examples/offline-roundtrip ./demo-roundtrip

node bin/dot-harness.mjs stage \
  --root ./demo-roundtrip \
  --files ./demo-roundtrip/src/a.js ./demo-roundtrip/src/b.js \
  --out ./demo-pack \
  --task "Audit error handling"

node bin/dot-harness.mjs triage \
  --report ./demo-roundtrip/canned-report.md \
  --manifest ./demo-pack/manifest.json \
  --root ./demo-roundtrip \
  --strict
echo "clean exit: $?"
```

Windows (PowerShell):

```powershell
Copy-Item -Recurse examples/offline-roundtrip .\demo-roundtrip

node bin/dot-harness.mjs stage `
  --root .\demo-roundtrip `
  --files .\demo-roundtrip\src\a.js .\demo-roundtrip\src\b.js `
  --out .\demo-pack `
  --task "Audit error handling"

node bin/dot-harness.mjs triage `
  --report .\demo-roundtrip\canned-report.md `
  --manifest .\demo-pack\manifest.json `
  --root .\demo-roundtrip `
  --strict
Write-Output "clean exit: $LASTEXITCODE"
```

The clean triage exits **0**: every `file:line` range and SHA-256 anchor matches `./demo-pack/manifest.json`, and `taskDisposition` is `RESOLVED`.

Next, append a line to `./demo-roundtrip/src/a.js` without re-staging and check the exit code immediately after each command.

POSIX (Linux / macOS):

```sh
node -e "require('node:fs').appendFileSync('demo-roundtrip/src/a.js','// edited\n')"

node bin/dot-harness.mjs triage \
  --report ./demo-roundtrip/canned-report.md \
  --manifest ./demo-pack/manifest.json \
  --root ./demo-roundtrip \
  --strict --separate-drift
echo "drift exit: $?"
# Expect 3 (DRIFT_ONLY): snapshot anchors matched, only live disk bytes changed.

node bin/dot-harness.mjs triage \
  --report ./demo-roundtrip/canned-tampered.md \
  --manifest ./demo-pack/manifest.json \
  --root ./demo-roundtrip \
  --strict
echo "tamper exit: $?"
# Expect 2: out-of-range line and wrong SHA-256 rejected hard.
```

Windows (PowerShell):

```powershell
node -e "require('node:fs').appendFileSync('demo-roundtrip/src/a.js','// edited\n')"

node bin/dot-harness.mjs triage `
  --report .\demo-roundtrip\canned-report.md `
  --manifest .\demo-pack\manifest.json `
  --root .\demo-roundtrip `
  --strict --separate-drift
Write-Output "drift exit: $LASTEXITCODE"
# Expect 3 (DRIFT_ONLY): snapshot anchors matched, only live disk bytes changed.

node bin/dot-harness.mjs triage `
  --report .\demo-roundtrip\canned-tampered.md `
  --manifest .\demo-pack\manifest.json `
  --root .\demo-roundtrip `
  --strict
Write-Output "tamper exit: $LASTEXITCODE"
# Expect 2: out-of-range line and wrong SHA-256 rejected hard.
```

Remove the `./demo-roundtrip` and `./demo-pack` directories created in this session when finished.

### Optional global install

To place `dot-harness`, `dot-stage`, `dot-queue`, `dot-watch`, and `dot-triage` on your `PATH`, choose either the checksum-verified release tarball (to verify the packed archive bytes against `SHA256SUMS.txt`) or a GitHub source install (requires network access; `#v0.2.0` is a convenience lookup because Git tags can move — for a fixed source revision use a verified full 40-hex commit SHA, which pins source commits rather than the separately built `.tgz` archive bytes):

```sh
# Offline from the directory holding the verified .tgz
# (if you are still inside package/, use ../vladimir-human-dot-harness-0.2.0.tgz):
npm install -g --offline --ignore-scripts --no-audit --no-fund \
  ./vladimir-human-dot-harness-0.2.0.tgz

# Convenience lookup by tag from GitHub (network; for a fixed source pin, replace #v0.2.0 with #<40-hex-commit-sha>):
npm install -g github:Vladimir-Human/dot-harness#v0.2.0

dot-harness --version
```

*(In PowerShell, join the wrapped `npm install -g` line onto one line or replace `\` with `` ` ``.)*

Global installation places executables on `PATH`, not `examples/offline-roundtrip/` in your current directory. To run the manual commands above after a global install, replace `node bin/dot-harness.mjs` with `dot-harness`, copy `examples/offline-roundtrip/` from a cloned checkout or unpacked tarball into a fresh working folder (such as `./demo-roundtrip`), and point `--root`, `--files`, and both `--report` paths at that copy.

## Architecture and 3-zone directory split

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
  <img src="docs/assets/architecture-light.svg" width="860" alt="Three disjoint directories in dot-harness: Read-Only Git Repo streams blobs to dot-stage, Trusted Control Plane runs dot-queue SQLite WAL and stores staged, verified-copies, and receipts separate from Untrusted Output Sink, and dot-watch plus dot-triage verify arrivals.">
</picture></p>

`dot-harness` keeps three directories strictly disjoint so untrusted output cannot overlap repository files or control state:

1. **Read-only source repository:** Read via `--files`, `--diff <repo>`, or immutable `--git-tree <oid> --git-repo <dir>`.
2. **Trusted control plane:** Holds `queue.sqlite` (SQLite WAL), `policy.json`, `staged/`, `verified-copies/`, and `receipts/`. Pass `--control-dir <dir>` to choose an explicit directory outside the repo and sink, or let `dot-queue init` create `<base>/<repo-slug>-<hash8>` under the OS base directory: `%LOCALAPPDATA%\dot-harness` on Windows, `$XDG_STATE_HOME/dot-harness` (or `~/Library/Application Support/dot-harness`) on macOS, and `$XDG_STATE_HOME/dot-harness` (or `~/.local/state/dot-harness`) on Linux.
3. **Untrusted output sink (`--local-out` / `--report-dir`):** Receives flat `*.md` reports only. `dot-watch` never writes temp files or sidecars into the sink.

Shared path validation (`lib/paths.mjs`) refuses symlinks, junctions, UNC paths, and control characters on control directories (`--control-dir`, `--receipt-dir`, `--verified-dir`), staging output (`--out`), sinks (`--local-out`, `--report-dir`), `--root`, and `--needle-file` (permitting macOS depth-1 system symlinks `/var`, `/tmp`, and `/etc` while still blocking user symlinks below depth 1). For source inputs, `--git-tree` refuses symlink and submodule objects outright, while live `--files` and `--diff` walks refuse escaping or unresolvable symlinks while allowing contained in-root aliases. In addition, `dot-queue` blocks OneDrive-synced folders on Windows (where cloud sync can corrupt SQLite WAL — avoid Dropbox, iCloud, and Google Drive sync folders too) and protected dot-directories (`.git`, `.ssh`, `.codex`, `.claude`, `.agents`) on `--control-dir`, while `dot-stage` blocks root, home, OS, and protected dot-directories on `--local-out`.

## Core commands and exit codes

**`dot-stage` and `dot-triage` work 100% standalone** — you never have to initialize `dot-queue` or run `dot-watch` for single-shot manual reviews. `dot-queue` and `dot-watch` are optional plumbing for multi-slice (1–4) parallel reviews, repeat handoff tracking, or local file-drop pipelines.

The unified `dot-harness` binary (`./bin/dot-harness.mjs`) dispatches `stage`, `queue`, `watch`, `triage`, and `install-skill`. The first four commands also ship as shorthand bins (`dot-stage`, `dot-queue`, `dot-watch`, `dot-triage`) so Graphviz's `dot` binary stays untouched.

| Command | Shorthand | What it does |
|---|---|---|
| `dot-harness stage` | `dot-stage` | Stages `--files`, `--diff <repo>`, or `--git-tree <oid>` into numbered packs, `manifest.json`, and `prompt-<mode>.md` (`--compact-prompt` keeps prompts `<= 4,096` UTF-8 bytes; optional `--requested-model <id>` records the requested model in manifest/prompt headers) inside an empty or fresh `--out`. Screens inputs for common secrets (failing closed exit `2` by default; opt-in `--redact` scrubs content matches without overriding built-in blocked filenames). Optional `--deny-glob` and `--needle-file` run a raw-buffer multiline + unified-diff-hunk Witness Firewall with zero echo (mandatory for `--contract heal-v2`, emitting a manifest-bound `witness-receipt.json`). |
| `dot-harness queue` | `dot-queue` | Optional single-writer local SQLite WAL queue (`init`, `enqueue`, `pop-burst`, `stage [--stage-dir <dir>]`, `permit`, `receipt [--slice-digests-file <file.json>] [--receipt-file <batch-receipt.json> \| --manual-reconcile [--actor <name>]]`, `ack`, `status`, `pause`, `resume`, `cancel`, `gc --dry-run`). Enforces width-aware in-flight caps, auto-expires stale pre-send attempts, verifies manifest-bound witness receipts on `heal-v2` jobs across all tiers, validates `batch_valid` against trusted `dot-watch` receipts, and records `SEND_INTENT` before manual handoff. |
| `dot-harness watch` | `dot-watch` | Optional read-only sink watcher (`fs.watch` + 5 s fallback scan). Acquires an exclusive `.watch.lock` lease in `--receipt-dir` (`WATCH_BUSY` exit `6`, dead-PID reclaim, crash-restart adoption), rejects stray sink entries (`UNEXPECTED_SINK_ENTRY`), opens handles with `O_NOFOLLOW` on POSIX plus `nlink === 1` and pre/post `(dev, ino, size)` checks, enforces `>= 3,000 ms` SHA-256 quiescence in publish mode (`--verified-dir` requires `--receipt-dir`), supports opt-in `--wait-all` and `--strict-schema`, and publishes exclusive verified copies from memory only after the full batch passes (revoking copies and exiting `2` on mutation). |
| `dot-harness triage` | `dot-triage` | Verifies report framing (`audit-findings-v2` strict manifest anchors + optional `--strict-schema` for opening `checked:`/`not checked:` headers, fenced-JSON-only findings, and `execution_meta.slices_completed`, `design-md` manifest anchors when present, `heal-v2` canonical strict grammar via `lib/heal-v2.mjs`), literal trailing `<!-- END_OF_REPORT -->`, per-slice `allowedSliceFiles` ownership (`--slice` or mapped filename), `file:line` citations and SHA-256 anchors against `manifest.json`, separates `deliveryOk` from `taskDisposition` (`RESOLVED`, `UNSAT_OR_CONFLICT`, `NOT_EVALUATED`), and isolates live workspace drift via `--separate-drift` when `--root` is supplied. |

`dot-triage` checks line bounds and the full-file SHA-256 against the staged manifest (note that `files[].lines` is `0` for empty 0-byte files and uses `split('\n').length` for non-empty files, so a non-empty file ending with LF includes a terminal empty coordinate that downstream annotation tools should skip). It intentionally enforces fail-closed line + SHA-256 matching rather than fuzzy `tree-sitter` re-anchoring: exit `3` (`DRIFT_ONLY`) refuses to silently slide an old finding onto modified logic where the bug may have moved or disappeared.

Only the first committed `SEALED -> SEND_INTENT` transition returns `sendAllowed: true` (exit **0**). Replaying an older `permit` request ID while delivery is unconfirmed exits **5** with `sendAllowed: false` (`AMBIGUOUS_REPLAY_RECONCILE_REQUIRED` in `SEND_INTENT`, or `UNKNOWN_DELIVERY_NO_AUTO_RETRY` once recorded via `dot-queue receipt --event unknown_delivery`) and holds capacity until you inspect the original handoff and reconcile it explicitly.

| Exit code | Meaning | Next step |
|---|---|---|
| `0` | Requested operation succeeded (non-strict `dot-triage` without hard failures also exits `0`, even when `taskDisposition` is `UNSAT_OR_CONFLICT` or `NOT_EVALUATED`). | Inspect publication status, citation coverage (`citationCheck`), and `taskDisposition` (`RESOLVED`, `UNSAT_OR_CONFLICT`, `NOT_EVALUATED`) separately before acting. |
| `1` | Usage error, missing path, I/O error, or opt-in `--clip` clipboard failure. | Fix arguments or permissions. On `--clip` failure, staged files remain written at the printed paths. |
| `2` | Hard policy, security, hygiene, contract, tamper, or mutation-revocation failure — or any non-drift `--strict` / `--separate-drift` failure (including `UNSAT_OR_CONFLICT`). | Reject the input or output; check diagnostics without copying sensitive values. |
| `3` | Pure workspace drift only (`DRIFT_ONLY`, requires `--separate-drift` + `--root`). | Citations matched the original snapshot; compare against the modified working tree or re-stage. |
| `4` | Partial arrival, missing slices under `--once`, or watcher soft deadline (`--timeout-sec`). | Wait for remaining outputs or investigate the incomplete batch; do not acknowledge it as complete. |
| `5` | `UNKNOWN_DELIVERY` or unconfirmed `SEND_INTENT` permit replay in `dot-queue` (`sendAllowed: false`). | Inspect the original handoff and sink; record a receipt and never auto-resend. |
| `6` | Queue hold (`HOLD`) in `dot-queue pop-burst` (paused, empty, backpressure, busy slot, or unmet `requiredWidth`), or active watcher lock contention (`WATCH_BUSY`) in `dot-watch`. | Check `dot-queue status` or active `.watch.lock` holder and wait for capacity, backlog drain, or resume. |

## Agent skill and host integration

The repository and npm tarball include a portable [Agent Skill](skills/dot-harness/SKILL.md) under `skills/dot-harness/SKILL.md`.

**Copy-safe offline installer (local CLI):** Copies physical skill files with zero symlinks and writes a `.dot-harness-install.json` ownership marker so `--uninstall` never removes unrelated skill directories. Run `--scope project` from your target repository (never inside the `dot-harness` package itself, which `install-skill` refuses to overlap). `--host` accepts `claude`, `codex`, `cursor`, `agents` (default), or `all`, and `--dest <dir>` installs into any custom directory outside the package:

```sh
# From your target project directory (with global dot-harness on PATH):
dot-harness install-skill --host all --scope project --dry-run
dot-harness install-skill --host all --scope project
dot-harness install-skill --dest ../custom-skills/dot-harness --dry-run

# Or without a global install (run from inside a cloned checkout or unpacked package/):
node bin/dot-harness.mjs install-skill --dest ../custom-skills/dot-harness --dry-run
```

**Network skill installer (requires network access):**

```sh
npx skills add Vladimir-Human/dot-harness
```

**Native repository plugin manifests:** Separately from `install-skill --host` and the npm tarball, the GitHub repository root ships native discovery manifests for Claude Code (`.claude-plugin/`), Codex (`.codex-plugin/`), Cursor (`.cursor-plugin/`), and Gemini CLI (`gemini-extension.json`). The skill documents the local workflow for coding agents; it does not grant extra filesystem or network permissions.

## When NOT to use

`dot-harness` adds structure for read-only multi-file reviews, immutable snapshots, and local citation verification. Skip it when a simpler tool fits better:

- **Live workspace coding agents:** If the model is allowed to read files, run tests, and edit your working tree directly, an agentic CLI or IDE agent is faster and simpler.
- **One short public file:** Copy and paste it directly.
- **You need a DLP guarantee before any external handoff:** Regex secret screening catches common credential shapes and explicit witness needles, not arbitrary confidential prose or custom passwords.
- **Hard isolation inside a shared cloud account:** Local scripts cannot govern session history or server-side retention in an external service.
- **Hands-off automated patching:** `triage` checks framing and snapshot anchors, never whether a suggested fix is correct or safe to merge.

| Alternative | Strength | Choose it instead when |
|---|---|---|
| Agentic CLIs / IDE agents (Claude Code, Codex, Cursor, Aider, MCP) | Direct tool access to your live workspace and tests | The model is permitted to browse and edit your repository directly, rather than reviewing a read-only snapshot that excludes private test cases (with manual handoff). |
| Repomix | Fast single-file repo packing | You only want one bundled text file without secret/witness firewalls, file watching, or citation checks. |
| Direct copy-paste | Zero setup | You have a quick question about one or two files and do not need snapshot drift tracking. |
| Official provider APIs | Programmatic dispatch and token billing | You already script reviews through an official SDK and do not use manual file handoffs. |

## Threat model and limitations

- **Clipboard egress (`--clip`):** Clipboard copying is opt-in and off by default. `dot-harness` never clears the clipboard afterward; OS clipboard history, cloud sync, or other desktop applications running as your user can retain or read the prompt. Leave `--clip` off whenever clipboard history crosses a trust boundary.
- **Heuristic screening limits:** `dot-stage` blocks common secret patterns and credential filenames, and optional `--deny-glob` / `--needle-file` guard known protected files and test vectors, but no regex scanner proves a pack is safe to disclose. Pair `dot-stage` with dedicated pre-stage secret scanners such as `gitleaks` or `trufflehog` on sensitive repositories, and inspect staged files before sharing.
- **Bounded arrival snapshot check, not remote authorship:** `dot-watch` performs a bounded check over observed snapshots during watching (`O_NOFOLLOW` on POSIX, best-effort pre-open/post-open checks on Windows, `nlink === 1`), enforcing `>= 3,000 ms` SHA-256 quiescence in **publish mode** (`--receipt-dir`, plus optional `--verified-dir` which requires `--receipt-dir` for the `.watch.lock` lease and terminal `batch-receipt.json`). `--once` performs a single point-in-time inspection with no stability window and no publication, and receipt-only mode (`--receipt-dir` without `--verified-dir`) writes JSON receipts without copying report files. To obtain a verified snapshot independent of later sink edits, pass both `--verified-dir` and `--receipt-dir`, require final batch verification to succeed, and consume from `--verified-dir` (re-verifying its recorded SHA-256 digest on deferred reads). Once `dot-watch` exits, later edits in the mutable sink cannot change its prior exit status. Neither `dot-watch` nor `dot-triage` can cryptographically prove which remote model or account wrote the bytes.
- **Contract scope:** Contract modes differ by design (`design-md` validates envelope and any manifest anchors present; `heal-v2` validates strict 2-block framing, binding fields, and candidate markers via `lib/heal-v2.mjs`, not patch correctness; valid empty `{"findings": []}` audits pass `--strict`); `dot-harness` verifies anchors and framing, not reasoning, authorship, or claim truth.
- **Single-user host boundary:** All commands run as the invoking OS user. Another process running as the same user or root/administrator can alter both the control plane and the sink.

See [docs/protocol.md](docs/protocol.md) for the wire format, contract schemas, and state-machine specification, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Platforms, packaging, and documentation

PR and `main` CI (`ci.yml`) runs `node --test` on source without dependency installation, runs the offline demo and citation quiz, installs a freshly packed npm tarball offline, and previews `install-skill --dry-run` on **Linux**, **Windows**, and **macOS** under **Node.js >= 24.15.0**. Release tag builds (`release.yml`) also assemble, checksum-verify, and smoke-test both the release `.tgz` and standalone skill `.zip` across all three OSes and publish build provenance attestations.

`package.json` `"files"` selects `bin/`, `lib/`, `scripts/`, `skills/`, `examples/`, `docs/`, `README.md`, `README.ru.md`, `CHANGELOG.md`, `ROADMAP.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `LICENSE` for the npm tarball (exact packed membership is verified by `npm pack` in CI). Native host plugin manifests (`.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `gemini-extension.json`) are repository-only.

- [Review protocol & contract schemas](docs/protocol.md)
- [Portable Agent Skill](skills/dot-harness/SKILL.md)
- [Roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [MIT License](LICENSE)

## How this was built

AI coding models assisted in drafting the implementation, test cases, and documentation. Trust boundaries, refusal rules, and release scope were designed and reviewed by the maintainer. PR and `main` CI verify source tests, adversarial symlink/tamper/drift fixtures, the offline demo and citation quiz, and an installed npm tarball across Linux, Windows, and macOS; tag releases additionally verify both published archives and emit provenance attestations.

## Notice

> *`dot-harness` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by OpenAI or Graphviz. OpenAI, ChatGPT, and Codex are trademarks of OpenAI, L.L.C. It works offline with local files and manual copy/upload — it never reads browser cookies or `auth.json`, never calls undocumented private APIs, and never bypasses CAPTCHAs.*
