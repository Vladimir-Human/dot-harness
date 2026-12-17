# Roadmap

`v0.1.0` ships the zero-dependency offline CLI (`stage`, `queue`, `watch`, `triage`, `install-skill`), SQLite WAL handoff state machine, citation/drift verification contract, and interactive citation quiz (`examples/catch.mjs --ask`). Planned additions for `v0.2.x` stay zero-dependency and fail-closed.

## Planned for `v0.2`

1. **SARIF 2.1.0 export (`dot-triage --format sarif`):**
   - Emit a single UTF-8 SARIF 2.1.0 log exclusively from verified snapshot anchors on resolved audits (`exit 0`), rejecting the entire export on bad anchors, unresolved tasks, or live-tree drift (`exit 2` or `3`), and excluding synthetic terminal EOF-only coordinates.
   - Require two independent operator bindings — `--expected-manifest-sha256` (pinned staging manifest digest) and `--expected-commit` (target Git commit being annotated, verified against the sealed tree) — so old or mismatched line ranges are never silently shifted onto a newer diff.
2. **Reusable read-only GitHub Action (`action.yml`):**
   - Provide a composite workflow step for running `dot-triage --strict` against committed manifests and reports in pull requests.
   - Keep report verification and optional GitHub Code Scanning upload in separate trust steps with minimal permissions rather than coupling PR verification to write tokens.
3. **Zero-write staging preflight (`dot-stage --dry-run`):**
   - Execute secret screening, blocked-filename checks, `--deny-glob`, `--needle-file` witness scanning, and slice/token budgeting without writing pack files to disk, enabling lightweight pre-commit and CI checks.

## Non-goals (unchanged)

- Reading browser cookies or `auth.json`, calling undocumented private APIs, or bypassing CAPTCHAs.
- Adding third-party npm runtime dependencies or native add-ons.
- Automatically applying or merging reviewer-proposed patches without human review.
