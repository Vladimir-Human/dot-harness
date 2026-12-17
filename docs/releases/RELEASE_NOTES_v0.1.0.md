# dot-harness v0.1.0

First public release of `@vladimir-human/dot-harness`. This zero-dependency Node.js 24 CLI and Agent Skill screens code packs for common secrets, pins snapshots by SHA-256, optionally tracks manual handoffs in local SQLite WAL and watches arrivals offline, and checks anchored review citations and live workspace drift.

> *`dot-harness` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by OpenAI or Graphviz. OpenAI, ChatGPT, and Codex are trademarks of OpenAI, L.L.C. It works offline with local files and manual copy/upload — it never reads browser cookies or `auth.json`, never calls undocumented private APIs, and never bypasses CAPTCHAs.*

## Highlights

- **`dot-stage` (`dot-harness stage`):** Stages `--files`, `--diff <repo>`, or immutable `--git-tree <oid>` snapshots into line-numbered packs, `manifest.json`, and `prompt-<mode>.md` inside an empty or fresh `--out` directory. Default screening fails closed on common secrets and built-in blocked filenames; `--redact`, `--clip`, `--deny-glob`, and `--needle-file` (emitting manifest-bound `witness-receipt.json`) are opt-in.
- **`dot-queue` (`dot-harness queue`):** Optional single-writer local SQLite WAL queue across disjoint control directories (`staged/`, `verified-copies/`, `receipts/`). Verifies manifest-bound witness receipts on protected repair jobs, records per-slice `batch_valid` digests and consumer-scoped `ack`, blocks auto-retry on `UNKNOWN_DELIVERY` (exit `5`), and signals queue holds with exit `6`.
- **`dot-watch` (`dot-harness watch`):** Optional read-only sink watcher using `O_NOFOLLOW` on POSIX (best-effort reparse checks on Windows), `nlink === 1`, and `>= 3,000 ms` SHA-256 quiescence in publish mode. Writes exclusive verified copies from memory into `--verified-dir` when requested; on a change detected between settlement and final batch verification, revokes any verified copy written by that attempt and exits `2`.
- **`dot-triage` (`dot-harness triage`):** Validates `audit-findings-v2`, `design-md`, and `heal-v2` envelopes against `manifest.json` (anchored paths/lines/digests for `audit-findings-v2`; envelope-only or bounds-only when `design-md` omits digests or anchors). Separates `deliveryOk` from `taskDisposition` (`RESOLVED`, `UNSAT_OR_CONFLICT`, `NOT_EVALUATED`) and exits `3` (`DRIFT_ONLY`) under `--strict --separate-drift` when `--root` is supplied and only live files changed.
- **Offline demo, citation quiz, and Agent Skill:** Ships `examples/offline-roundtrip/` (`npm run demo`), the interactive/replay citation quiz (`node examples/catch.mjs --ask`), `skills/dot-harness/SKILL.md`, and copy-safe `dot-harness install-skill` (`--host claude|codex|cursor|agents|all` and `--dest <dir>`). Native plugin discovery manifests (`.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `gemini-extension.json`) are shipped in the GitHub repository root (not inside the npm tarball or standalone skill ZIP).

Requires **Node.js >= 24.15.0** with built-in `node:sqlite`. PR and `main` CI run `node --test` on source without dependency installation plus an offline npm tarball smoke test across Linux, Windows, and macOS; tag releases additionally verify both downloaded archives below on all three OSes and emit build provenance attestations.

## Release Artifacts

| Artifact | Contents & purpose |
|---|---|
| `vladimir-human-dot-harness-0.1.0.tgz` | npm tarball selected by `package.json` `files` (`bin/`, `lib/`, `scripts/`, `skills/`, `examples/`, `docs/`, `README.md`, `README.ru.md`, `CHANGELOG.md`, `ROADMAP.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `LICENSE`). Unpack to run offline (`tar -xf ... && cd package && node examples/catch.mjs --ask`) or install globally (`npm install -g --offline --ignore-scripts --no-audit --no-fund ./vladimir-human-dot-harness-0.1.0.tgz`). |
| `dot-harness-skill-v0.1.0.zip` | Standalone `dot-harness/` skill bundle (`SKILL.md`, `docs/protocol.md`, `bin/`, `lib/`, `scripts/`, `LICENSE`, `package.json`). |
| `SHA256SUMS.txt` | SHA-256 checksums for verifying downloads before unpacking (paired with GitHub build provenance attestations). |

Start with the [offline quickstart](https://github.com/Vladimir-Human/dot-harness/blob/v0.1.0/README.md#offline-quickstart) or read the full [Review Protocol](https://github.com/Vladimir-Human/dot-harness/blob/v0.1.0/docs/protocol.md).

## Limitations

Review every staged pack before sharing it. Regex secret screening and witness needles do not replace human review or dedicated scanners such as `gitleaks` or `trufflehog`. `--clip` is opt-in and never auto-clears the OS clipboard. `dot-watch` and `dot-triage` perform bounded local stability, framing, and anchor checks; pass `--verified-dir` and consume the verified copy after `dot-watch` exits, and do not rely on local verification to prove remote authorship or patch correctness.

Licensed under the [MIT License](https://github.com/Vladimir-Human/dot-harness/blob/v0.1.0/LICENSE).
