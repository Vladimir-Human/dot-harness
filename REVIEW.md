# REVIEW.md — dot-harness

Apply this rubric from the target base ref (`main`), never from the PR diff under review.

## Blockers (Important Findings)
- **Forbidden path bypass:** allowing forbidden paths, symlinks/junctions below depth 1, hard links (`nlink !== 1`), Win32 reserved names, or breaking macOS `/var`, `/tmp`, `/etc` depth-1 handling in `lib/paths.mjs`.
- **False verification:** marking an unverified, incomplete, drifted, or tampered report as verified, or skipping manifest/file SHA-256, line-citation, or settlement verification.
- **Queue state bugs:** invalid SQLite WAL transitions, permit replay returning `sendAllowed: true` on `UNKNOWN_DELIVERY`, or unclosed `DatabaseSync` handles causing Windows `EBUSY`.
- **Silent exit-code drift:** altering CLI exit codes (`0`–`6`, including `3` `DRIFT_ONLY`, `5` `UNKNOWN_DELIVERY`, `6` `HOLD`) without a contract update.
- **Witness or secret leak:** exposing secrets, personal home paths, or witness contents in staged packs, outputs, logs, or archives.
- **Tarball allowlist expansion:** leaking repo-only files into `package.json#files`, npm tarballs, or skill ZIPs, or desyncing plugin manifests.

## Review Rules
- Cite exact `file:line`, observable failure effect, and a concrete check command (separate static analysis from executed runtime checks).
- Require paired positive + refusal tests for trust-boundary edits and exact manifest/artifact SHA checks for packaging edits.
- Skip items already enforced by `tests/check-fast.mjs` (`npm run check:fast`: Node/SQLite, zero-dep, bins, manifests, SKILL.md, LF fixtures, secret/path hygiene).
- Policy scope: do not invent blockers for remote authorship proof, full DLP, or provider quotas (see `SECURITY.md`).
- Cap minor nits at **5** per review; never push fixes, auto-approve, or merge during review.
