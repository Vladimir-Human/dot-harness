## Summary

<!-- Explain what this change does and why. Link related issues (e.g., Closes #12). -->

## Trust Boundary and Compatibility

- [ ] Preserves CLI exit-code contract (`0`–`6`, including `3` `DRIFT_ONLY`, `5` `UNKNOWN_DELIVERY`, `6` `HOLD`) and manifest compatibility
- [ ] Touches security boundaries (secret/witness scanning, `lib/paths.mjs`, SQLite queue transitions, or triage verification)
- [ ] Updates skill or plugin manifests (`skills/dot-harness/`, `.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `gemini-extension.json`)
- [ ] Zero npm dependencies (`"dependencies": {}`; `dev`/`optional`/`peer`/`bundled` absent or `{}`)

## Verification Evidence

- **Contract changed:** <!-- Behavior, exit code, schema, or docs/packaging scope -->
- **Paired normal + refusal check:** <!-- Expected pass + expected fail/drift/tamper behavior -->
- **Commands, outcome & head/digest:** <!-- OS, Node.js version, `npm run check:fast`, `npm test`, `npm run demo`, and `npm pack` SHA if packaging changed -->
- **Not checked:** <!-- Explicitly list any unrun OS or scenario -->
- **Rollback (high-risk changes):** <!-- How to safely revert if this regresses -->

Review rubric: [REVIEW.md](REVIEW.md). Report security vulnerabilities privately per [SECURITY.md](SECURITY.md).
