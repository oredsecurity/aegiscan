# AegiScan Security & Trust Policy

**AegiScan by ORED Security** (ORED Labs OÜ) is engineered for defensive static analysis, isolated emulation, and high-volume malware triage across untrusted directory trees (including multi-hundred-GB archives, backups, and incident-response collections).

## Core Safety Invariants

1. **Zero Host Execution:** AegiScan never executes, imports, loads via `LoadLibrary`, or passes scanned files to a shell. All inspection is strictly passive byte parsing. Optional Unicorn CPU emulation runs strictly inside an isolated synthetic RAM VM with zero host OS syscalls.
2. **Read-Only by Design:** Target directories and files are opened read-only. AegiScan never modifies, deletes, or silently quarantines scanned files. When the optional Windows Defender cross-check is enabled, `MpCmdRun.exe` is always invoked with `-DisableRemediation` so Defender reports verdicts without mutating disk state.
3. **Offline by Default:** Zero telemetry, zero analytics, and zero outbound network calls by default. Optional threat-intelligence lookups (VirusTotal v3 / MalwareBazaar) and optional community ruleset syncs (YARA-Forge / Mandiant `capa-rules`) are strictly opt-in; hash lookups transmit **SHA-256 hashes only** — never file contents, filenames, or metadata.
4. **Loopback-Only Web UI:** The local API/UI server binds strictly to `127.0.0.1` (never `0.0.0.0`) and enforces a pure-ASGI DNS-rebinding `Host` header guard.
5. **Adversarial Input Hardening:**
   - **Symlink & Reparse Point Defense:** Directory traversal never follows symlinks or Windows NTFS junctions/reparse points.
   - **Archive Bomb & ZipSlip Defense:** ZIP/TAR/GZIP inspection enforces strict bounds on compression ratio (`100:1`), entry count, recursion depth, and per-entry/total uncompressed byte limits in memory without extracting untrusted files to disk, and rejects path traversal (`../` / absolute member names).
   - **Memory-Safe Pattern Engine:** Pattern matching runs on VirusTotal's Rust-based `yara-x` engine with per-file byte limits and timeouts.
   - **Auto-Defanged IOCs:** All extracted URLs and IP addresses are defanged (`hxxps://`, `[.]`) in UI views and exported reports to prevent accidental analyst clicks.
6. **Auditability & Chain of Custody:** Every scan records the AegiScan version, scan profile, ruleset SHA-256 manifest, timestamps, and per-file SHA-256 digests. Exports support OASIS **SARIF 2.1.0**, JSON, CSV, and self-contained zero-CDN offline HTML.
7. **AI Agent / MCP Server Isolation:** The built-in `aegiscan mcp` server communicates strictly over private `stdio` pipes with zero network sockets, exposes strictly read-only offline tools (never mutating, executing, or uploading files), and attaches an explicit untrusted-evidence notice to all file-derived tool outputs to mitigate prompt injection.

## Reporting a Vulnerability

If you discover a security vulnerability in AegiScan (for example, a parser crash/DoS, archive traversal bypass, DNS-rebinding bypass, or UI XSS), please report it responsibly rather than opening a public issue:

- **GitHub Private Vulnerability Reporting:** Use the **Security → Advisories → Report a vulnerability** button on [github.com/oredsecurity/aegiscan](https://github.com/oredsecurity/aegiscan/security/advisories).
- **Email:** `security@oredsecurity.com` (fallback: `contact@oredsecurity.com`).

Please include reproduction steps or a minimal proof-of-concept sample (never attach live destructive malware directly — provide a minimal structural PoC or password-protected archive with password `infected`). We aim to acknowledge reports within 48 hours.
