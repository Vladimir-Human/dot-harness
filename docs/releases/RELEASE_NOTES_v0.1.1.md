# dot-harness v0.1.1

Maintenance and hardening release for `@vladimir-human/dot-harness`, fixing a SQLite schema bug in prompt-overflow reservation rollback plus six edge-case correctness and fail-closed contract improvements across `dot-queue`, `dot-triage`, `install-skill`, tests, and documentation.

> *`dot-harness` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by OpenAI or Graphviz. OpenAI, ChatGPT, and Codex are trademarks of OpenAI, L.L.C. It works offline with local files and manual copy/upload — it never reads browser cookies or `auth.json`, never calls undocumented private APIs, and never bypasses CAPTCHAs.*

## Highlights

- **SQLite prompt-overflow recovery (`dot-queue`):** Fixed the `jobs` table rollback statement when a post-pack compact prompt exceeds 4,096 bytes (removing the nonexistent `updated_at` column, verifying row counts, and surfacing recovery errors) so failed single-job (`BLOCKED`/`FAILED`) and multi-job (`CANCELLED`/`QUEUED`) attempts cleanly release the lane for unrelated jobs.
- **Strict fail-closed `SEND_INTENT` replay (`dot-queue`):** Only the first committed `SEALED -> SEND_INTENT` transition returns `sendAllowed: true` (exit `0`). Replaying a `permit` request ID while delivery is unconfirmed now exits `5` with `sendAllowed: false` (`AMBIGUOUS_REPLAY_RECONCILE_REQUIRED`) and holds capacity until explicitly reconciled.
- **Explicit mode & Unicode output parity (`dot-queue`):** Kept explicit `ultra` jobs isolated from implicit seeds regardless of arrival order and aligned output filename deduplication with `dot-stage` using Unicode NFC + lowercase keys.
- **Stricter `audit-findings-v2` triage (`dot-triage`):** Enforced `execution_meta.slices_completed` checks on 1-output batches and single-file triage (refusing empty `[]` without `UNSAT`/`SPEC_CONFLICT`) and rejected malformed or competing top-level JSON findings fences instead of silently falling back to an earlier draft.
- **Concurrent-edit protection (`install-skill`):** Verified displaced directories against preflight marker/file inventories before committing `--force` upgrades or deleting uninstalled trees, restoring automatically if a local edit landed mid-operation.
- **Docs & test hardening:** Clarified tag lookup vs 40-hex commit-SHA source pinning in `README.md`, separated `--once` from `--receipt-dir`-only mode in `README.ru.md`, moved contract-mode caveats into Limitations, and tightened regression checks across all five test suites.

Requires **Node.js >= 24.15.0** with built-in `node:sqlite` (zero npm runtime dependencies). CI verifies all 6 matrix cells (Node `24.15.0` and current `24` across Linux, Windows, and macOS), and release builds verify and attest both archives below before publication.

## Release Artifacts

| Artifact | Contents & purpose |
|---|---|
| `vladimir-human-dot-harness-0.1.1.tgz` | npm tarball selected by `package.json` `files`. Unpack to run offline (`tar -xf ... && cd package && node examples/catch.mjs --ask`) or install globally (`npm install -g --offline --ignore-scripts --no-audit --no-fund ./vladimir-human-dot-harness-0.1.1.tgz`). |
| `dot-harness-skill-v0.1.1.zip` | Standalone `dot-harness/` skill bundle (`SKILL.md`, `docs/protocol.md`, `bin/`, `lib/`, `scripts/`, `LICENSE`, `package.json`). |
| `SHA256SUMS.txt` | SHA-256 checksums for verifying downloads before unpacking (paired with GitHub build provenance attestations). |

Start with the [offline quickstart](https://github.com/Vladimir-Human/dot-harness/blob/v0.1.1/README.md#offline-quickstart) or read the full [Review Protocol](https://github.com/Vladimir-Human/dot-harness/blob/v0.1.1/docs/protocol.md).

Licensed under the [MIT License](https://github.com/Vladimir-Human/dot-harness/blob/v0.1.1/LICENSE).
