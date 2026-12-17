## Summary

<!-- Explain what this change does and why. Link related issues (e.g., Closes #12). -->

## Trust Boundary and Compatibility

- [ ] Preserves CLI exit-code contract (`0`–`6`, including `5` `UNKNOWN_DELIVERY` and `6` `HOLD`) and manifest compatibility
- [ ] Touches security boundaries (secret/witness scanning, `lib/paths.mjs`, SQLite queue transitions, or triage verification)
- [ ] Updates skill or plugin manifests (`skills/dot-harness/`, `.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `gemini-extension.json`)

## Verification

<!-- Note your Node.js version, OS(es) tested, and exact commands run. -->

- OS / Node.js version:
- Commands run:

## Checklist

- [ ] No npm runtime or dev dependencies added (`"dependencies": {}` explicitly present and `"devDependencies"` absent or empty in `package.json`)
- [ ] `node --test tests/*.test.mjs` passes on Node `>= 24.15.0` with zero `node:sqlite` stderr warnings
- [ ] `examples/offline-roundtrip` workflow verified (and `npm pack --ignore-scripts --json` checked if packaging changed)
- [ ] 3-OS portability checked (Linux, Windows junctions, macOS system symlinks `/var`, `/tmp`, `/etc`, hard links (`nlink == 1`), and SQLite handle cleanup)
- [ ] Regression tests added or updated (no real or literal synthetic credentials in source or fixtures)
- [ ] Documentation updated where CLI behavior, exit codes, or threat model changed
