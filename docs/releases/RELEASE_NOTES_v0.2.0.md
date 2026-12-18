# dot-harness v0.2.0

Major hardening and feature release for `@vladimir-human/dot-harness`, shipping the canonical `lib/heal-v2.mjs` parser, raw-buffer multiline and diff-hunk Witness Firewall hardening, single-writer `.watch.lock` leases with crash-restart adoption and stray-sink rejection, width-aware `dot-queue` capacity and trusted receipt verification, per-slice `allowedSliceFiles` + `--strict-schema` triage enforcement, and 36/36 automated tests.

> *`dot-harness` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by OpenAI or Graphviz. OpenAI, ChatGPT, and Codex are trademarks of OpenAI, L.L.C. It works offline with local files and manual copy/upload — it never reads browser cookies or `auth.json`, never calls undocumented private APIs, and never bypasses CAPTCHAs.*

## Highlights

- **Canonical `heal-v2` parser (`lib/heal-v2.mjs`):** Unified strict parser used by both `dot-triage` and `dot-watch` with recursive JSON duplicate-key rejection, exact `u64` decimal handling for `binding.base_gen`, exact 2-block framing (`` ```json `` + `` ```c `` with `SPECBANK_CANDIDATE_BEGIN`/`SPECBANK_CANDIDATE_END` markers, or `UNSAT`/`SPEC_CONFLICT` with rationale), `<= 5` leading prose lines, and strict UTF-8/LF-only byte limits (`<= 1 MiB`).
- **Multiline & diff-hunk Witness Firewall (`dot-stage`):** Scans raw source bytes before line numbering so multiline needles cannot split across line prefixes, tracks unified diff `@@` hunk line counts so literal `---`/`+++` lines inside active hunks cannot spoof file headers, rejects malformed JSONL needle entries fail-closed, binds policy content with `policyBindingSha256`, requires `--needle-file` (and explicit `--expected-output` under `local-disk`) for `heal-v2`, and adds `--requested-model <id>`.
- **Single-writer watcher & stray-sink gate (`dot-watch`):** Acquires an exclusive `.watch.lock` lease in `--receipt-dir` (`WATCH_BUSY` exit `6` on active contention, dead-PID reclaim), adopts valid prior verified copies on crash restart (or fails closed with `RECONCILE_REQUIRED` on mismatch/orphans), requires `--receipt-dir` whenever `--verified-dir` publish mode is enabled, publishes verified copies only after full batch verification passes, rejects stray files in `--report-dir` (`UNEXPECTED_SINK_ENTRY`), and adds opt-in `--wait-all` and `--strict-schema`.
- **Queue capacity, trusted receipts, and TTL sweep (`dot-queue`):** Adds width-aware in-flight permit caps, non-destructive `--stage-dir` export, shell-safe `--slice-digests-file`, trusted `dot-watch` `batch-receipt.json` verification on `batch_valid` (`--receipt-file` or explicit `--manual-reconcile` with `--actor`), automatic expiry of stale pre-send `RESERVED`/`SEALED` attempts (preserving non-expired sibling jobs and never mutating `SEND_INTENT`/`ACCEPTED`/`UNKNOWN_DELIVERY`), and all-tier Witness Firewall enforcement for `heal-v2`.
- **Per-slice ownership & strict schema (`dot-triage`):** Enforces single-file and batch `allowedSliceFiles` citation ownership (`--slice <id>` or mapped `expectedOutputs` basename) and adds `--strict-schema` (opening `checked:`/`not checked:` headers, fenced-JSON-only findings, and `execution_meta.slices_completed` checks on single- and multi-slice manifests).

Requires **Node.js >= 24.15.0** with built-in `node:sqlite` (zero npm runtime dependencies). CI verifies all 6 matrix cells (Node `24.15.0` and current `24` across Linux, Windows, and macOS), and release builds verify and attest both archives below before publication.

## Release Artifacts

| Artifact | Contents & purpose |
|---|---|
| `vladimir-human-dot-harness-0.2.0.tgz` | npm tarball selected by `package.json` `files`. Unpack to run offline (`tar -xf ... && cd package && node examples/catch.mjs --ask`) or install globally (`npm install -g --offline --ignore-scripts --no-audit --no-fund ./vladimir-human-dot-harness-0.2.0.tgz`). |
| `dot-harness-skill-v0.2.0.zip` | Standalone `dot-harness/` skill bundle (`SKILL.md`, `docs/protocol.md`, `bin/`, `lib/`, `scripts/`, `LICENSE`, `package.json`). |
| `SHA256SUMS.txt` | SHA-256 checksums for verifying downloads before unpacking (paired with GitHub build provenance attestations). |

Start with the [offline quickstart](https://github.com/Vladimir-Human/dot-harness/blob/v0.2.0/README.md#offline-quickstart) or read the full [Review Protocol](https://github.com/Vladimir-Human/dot-harness/blob/v0.2.0/docs/protocol.md).

Licensed under the [MIT License](https://github.com/Vladimir-Human/dot-harness/blob/v0.2.0/LICENSE).
