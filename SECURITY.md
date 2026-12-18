# Security Policy

> `dot-harness` is an independent, unofficial open-source project and is not affiliated with, endorsed by, or sponsored by OpenAI or Graphviz. OpenAI, ChatGPT, and Codex are trademarks of OpenAI, L.L.C. It works offline with local files and manual copy/upload — it never reads browser cookies or `auth.json`, never calls undocumented private APIs, and never bypasses CAPTCHAs.

## Supported Versions

Security fixes are provided for the current release line only.

| Version | Supported |
| ------- | --------- |
| `0.2.0` | Yes       |
| `< 0.2.0` | No      |

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting:

- **Private Security Advisory:** https://github.com/Vladimir-Human/dot-harness/security/advisories/new

Include as much of the following as you can (without attaching real secrets or credentials):

- Affected `dot-harness` version (`dot-harness --version`) or commit SHA.
- Node.js version (`node --version`) and operating system (Linux, Windows, or macOS).
- Minimal offline reproduction steps (CLI command sequence and synthetic fixture).
- Clear statement of which security boundary is bypassed and the practical impact.

### Response Process

- **Initial acknowledgement:** Target within 3 business days in the private advisory thread.
- **Triage and remediation:** Confirmed issues are investigated and patched privately with a regression test.
- **Disclosure:** Coordinated disclosure via a GitHub Security Advisory once a fixed release is published. Reporters are credited in the advisory and release notes unless they prefer to remain anonymous.

## Security Scope

The following boundaries are **in scope** for security reports:

1. **Secret and Witness Leakage (`dot-stage`, `lib/findings.mjs`, `dot-queue`)**
   - Bypassing fail-closed content secret scanning, opt-in `--redact` literal-token scrubbing, blocked credential filenames (for example `.env*`, `auth.json`, `settings.json`, or private key files), binary-file refusal, or `--needle-file` witness checks during pack staging.
   - Leaking blocked secret or witness values into stderr, JSON diagnostics, generated manifests, staged prompts, or SQLite queue records.
   - Bypassing manifest-bound `witnessFirewallReceipt` verification at `dot-queue` admission or `SEALED` / `permit` transitions.

2. **Filesystem Containment and Copy-Race Protection (`lib/paths.mjs`, `dot-stage`, `dot-watch`, `dot-triage`)**
   - Bypassing ancestor symlink, junction, or reparse-point checks (including below depth-1 macOS system symlinks (`/var`, `/tmp`, `/etc`)), POSIX `O_NOFOLLOW` atomic opens (or best-effort pre-open `inspectNoReparsePath` + post-open `fstat` reparse checks on Windows), hardlink (`nlink > 1`) refusal, or special-file (FIFO/device) refusal.
   - Escaping disjointness checks between `--root`, `--out`, `--report-dir`, `--verified-dir`, and `--receipt-dir`, or bypassing portable filename validation (traversal, control characters, Win32 reserved names).
   - Exploiting a validation-to-copy race (TOCTOU) in `dot-watch` so mutated replacement bytes are accepted or published after final triage.

3. **SQLite WAL Queue State Integrity (`dot-queue`)**
   - Corrupting SQLite queue state or bypassing `SEND_INTENT` / `UNKNOWN_DELIVERY` (exit `5`) double-send protection.
   - Forging or overwriting per-slice SHA-256 digests on `batch_valid` receipts, hijacking another consumer's `ack`, or flipping cancelled/finished jobs into inconsistent states.
   - Mutating or auto-creating the SQLite database on read-only commands (`status`, `pop-burst --dry-run`, `gc --dry-run`).

4. **Citation and Drift Verification Integrity (`dot-triage`)**
   - Bypassing `file:line` anchor verification or manifest SHA-256 pin checks to make fabricated citations pass `--strict`.
   - Masking `UNSAT_OR_CONFLICT`, missing slices, or truncated reports as passing verdicts under `--strict`.
   - Injecting unescaped markup or control characters through untrusted report content into Markdown triage summaries.

## Clipboard Egress Caveats and Out-of-Scope Limitations

`dot-harness` is a local file-staging and verification harness, not a host isolation sandbox or enterprise DLP suite. See [docs/protocol.md](docs/protocol.md) for the full protocol and trust boundaries. The following caveats and limitations are explicitly **out of scope**:

- **Clipboard egress (`--clip`):** Clipboard copy is opt-in and off by default. Once staged text is written to the OS clipboard, `dot-harness` does not auto-clear it; OS clipboard history, cloud clipboard sync, or other desktop applications running as your user can read it. Do not pass `--clip` on shared or clipboard-synced desktops when staging sensitive code.
- **Heuristic secret scanning and opt-in `--redact` limits:** Fail-closed secret screening is the default (`dot-stage` blocks common credential patterns, private keys, blocked filenames such as `.env*`, `auth.json`, `settings.json`, and key files, binary files, and symlinks escaping target roots); an opt-in `--redact` mode can scrub matched literal tokens instead of failing, while still blocking forbidden filenames and binary inputs. Pattern-based screening reduces accidental leakage and catches common credential formats and explicit witness needles, not arbitrary confidential business logic, proprietary prose, or unknown secret formats. It does not replace human review before manual upload.
- **Local arrival integrity, not remote authorship:** Verified-copy integrity guarantees apply only to successful settled publication with `--verified-dir` and final cross-file batch validation (which copies from the validated in-memory buffer and checks local byte stability, single-link `nlink=1` regular files, and manifest consistency). Receipt-only publication (`--receipt-dir` without `--verified-dir`) does not produce a verified copy, and `--once` is a single non-publishing inspection pass only. `dot-watch` cannot cryptographically attest which remote service or account produced a downloaded report.
- **Same-host local OS user compromise:** All CLI commands run under the invoking OS user. Another process running as the same OS user (or administrator/root) with direct access to the control plane or output sink directories is outside the threat model.
- **Third-party services and hosts:** Vulnerabilities, policy changes, or outages in external web interfaces, cloud sandboxes, or coding-agent hosts are outside the scope of `dot-harness`.
