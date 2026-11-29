<p align="center">
  <img src="frontend/public/aegiscan-icon.png" alt="AegiScan Icon" width="112" />
</p>

<h1 align="center">AegiScan by ORED Security</h1>

<p align="center">
  <strong>Local-first, read-only static malware triage, disassembly, CPU emulation &amp; real-time folder monitoring built for large-scale directories.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-00E5FF.svg" alt="License: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-2DD48F.svg" alt="Python 3.11-3.13" />
  <img src="https://img.shields.io/badge/YARA--X-Rust_Engine-00E5FF.svg" alt="YARA-X" />
  <img src="https://img.shields.io/badge/Exports-SARIF_2.1.0_%7C_HTML_%7C_JSON_%7C_CSV-2DD48F.svg" alt="SARIF 2.1.0" />
  <a href="https://oredsecurity.com"><img src="https://img.shields.io/badge/ORED_Security-oredsecurity.com-0A0F1C.svg" alt="ORED Security" /></a>
</p>

---

## Why AegiScan?

Traditional antivirus tools are black boxes that quietly delete files or return cryptic labels, while DFIR static analysis tools (`YARA`, `capa`, `pefile`, `oletools`, `Capstone`, `Unicorn`) are scattered across separate CLIs that struggle to triage **large mixed directories (hundreds of gigabytes)** cleanly.

**AegiScan** unifies industry-standard static analysis engines behind a fast, multi-core, resumable pipeline, a full CLI, and a loopback-only **Local Triage Console** — strictly **read-only**, **zero host execution**, and **100% offline by default**.

---

## Local Triage Console Preview

### Deep Lab — Single-File Reverse-Engineering Workbench (`powershell.exe`)
![Deep Lab Overview — Signed Valid, Logistic PE Attribution, and Unicorn Win32 API Trace](docs/screenshots/deeplab-overview.png)

### Capstone x86-64 Entry-Point Disassembly & Mandiant FLARE `capa`
![Capstone x86-64 Disassembly and Mandiant FLARE capa Capabilities](docs/screenshots/deeplab-disasm-capa.png)

---

## Core Capabilities

- **Engineered for Large-Scale Directory Audits:** Multi-stage smart triage funnel (`fast_triage`, `balanced`, `forensic`), magic-byte routing, multi-core worker pool, bounded streaming I/O, SQLite WAL persistence, live pause/resume/cancel, and incremental rescan caching (`mtime + size + ruleset SHA-256`). *(Benchmarked on a 224 GB mixed directory in ~8 minutes at ~466 MB/s in `fast_triage` mode.)*
- **Built-in AI Agent MCP Server (`aegiscan mcp`):** Native, zero-dependency, strictly read-only **Model Context Protocol (`stdio`)** server exposing **8 analysis tools**, **3 reusable prompt workflows**, and **2 resources** to Claude Desktop, Cursor, Antigravity, Windsurf, Codex, and custom MCP bots — 100% offline with built-in prompt-injection evidence notices and 1-click setup inside **AI & Plugins** (`aegiscan mcp-config`).
- **VirusTotal YARA-X (Rust Core):** Ships with **50 curated MITRE ATT&CK–mapped YARA rules** (tested with 0 false positives across our signed Windows OS & benign test suite — covering LummaC2, RedLine/Vidar, Sliver, Havoc Demon, Remcos, LockBit/ALPHV/Akira, HTML/SVG smuggling, HTA/MSI droppers, indirect syscall gadgets, ETW/AMSI patchers, Linux `LD_PRELOAD` rootkits, and macOS AppleScript stealers) + a built-in Ruleset Manager supporting custom rule authoring/live compilation, local `.yar`/`.zip` pack import, and explicit one-click opt-in sync of **YARA-Forge Core**.
- **Deep Static Analyzers (Zero Execution):**
  - **Windows PE & Native OS Trust:** Section Shannon entropy, RWX detection, abnormal EntryPoint, `.rsrc` embedded secondary PE carving, TLS callbacks, overlays, Winsock (`ws2_32.dll`) **import-by-ordinal stealth resolution**, unsigned **DLL sideloading proxy** export forwarder detection, Mandiant `imphash`, Rich Header hash, `/Brepro` deterministic build detection, MITRE-mapped Win32 API capability clusters, and offline native Windows **`WinVerifyTrust`** verification (both embedded Authenticode **and** Windows System Catalog `.cat` trust).
  - **Static Evasion & De-obfuscation Decoder (Offline):** Precomputed WinAPI-hash resolver (`ROR13`, Stephen Fewer `ROR13`, `DJB2`, `FNV-1a`, `CRC32` across ~105 sensitive Win32/NT APIs), direct & indirect x64 syscall stub detector (`Hell's Gate` / `SysWhispers`), FLARE FLOSS–style stack-string reconstructor (byte/word/dword + `-O2` `movabs` qword), 255-key single-byte XOR + **O(N) multi-byte repeating XOR (2–8 byte key)** differential crib recovery, **embedded Base64 / Base64+Gzip payload carver**, and static **Cobalt Strike Beacon v3/v4 TLV config carver** — automatically feeding recovered payloads back into **YARA-X** and defanged **IOC extraction**, plus Go & Rust offensive binary fingerprinting.
  - **Smart Auto-Escalation:** Keeps bulk directory triage fast (~466 MB/s) on clean/signed binaries while automatically escalating suspicious, sparse-IAT, high-entropy, or RWX unsigned PEs into static de-obfuscation and optional isolated **Unicorn Engine** CPU emulation.
  - **Transparent Logistic PE Anomaly Scorer:** `<1 ms` per binary deterministic logistic regression model over 18 EMBER-inspired structural PE features, producing a calibrated anomaly score (`0–100%`) with exact **per-feature log-odds attributions** — zero black-box scoring.
  - **`.NET` CLR Metadata (`dnfile`):** Parses ECMA-335 `TypeRef`, `MemberRef`, `ImplMap` unmanaged P/Invokes, obfuscators (ConfuserEx, SmartAssembly, .NET Reactor, Costura.Fody), and `#US` UTF-16LE user strings.
  - **Source-Repo & Supply-Chain Auditing:** Passive Python AST with constant-folding (`"o"+"s"`, `"".join(...)`, `chr(...)`, `[::-1]`), JS structural obfuscation, `setup.py` / `package.json` / `.csproj` / `.cargo/config.toml` / `build.rs` / GitHub Actions workflow auditing, **Trojan Source (CVE-2021-42574)** BiDi & Unicode Tag smuggling detection, unexpected NUL-byte checks in source files, optional clickable **Targeted `.git` Config & Hooks Audit** (`--audit-git`, skipping `.git/objects/`), and forensic-mode `INFO` capability tagging.
  - **Initial-Access Lures, Documents, Shortcuts & Archives:** Passive `.bat`/`.cmd` caret & `%var:~i,n%` de-obfuscation, weaponized `.hta` droppers, HTML/SVG smuggling (`atob` + `Blob`/`Uint8Array`), ClickFix LOLBin chains, `.msi` OLE2 `CustomAction` inspection, Office VBA macro extraction (`oletools`), OOXML external template injection, raw PDF `/JavaScript`/`/OpenAction`/`/Launch`/hex-obfuscated keywords, binary MS-SHLLINK (`.lnk`) command-line parsing, and in-memory ZIP/JAR/TAR inspection with zip-bomb and ZipSlip defenses.
  - **Masquerading & Spoofing:** Magic-byte vs. extension mismatch, double extensions (`invoice.pdf.exe`), and Unicode Right-to-Left Override (`U+202E`) filename detection.
- **Deep Lab — Drag-and-Drop Workbench, Disassembly, Mandiant `capa` & Optional CPU Emulation:**
  - **Local Drag-and-Drop & File Picker:** Drop any file up to 100 MB straight into Deep Lab (analyzed strictly locally on loopback with guaranteed temp-file cleanup).
  - **Capstone Disassembler + Mandiant FLARE `capa`:** On-demand x86/x64/ARM64 entry-point disassembly, opcode threat sweeps, 13 built-in offline `capa` YAML rules, and one-click opt-in sync of the official `mandiant/capa-rules` library (~1,000+ ATT&CK/MBC rules).
  - **Isolated CPU Emulation & Static Unpacker:** PyInstaller `MEI` CArchive TOC inspection, secondary `MZ/PE` payload carving, XOR deobfuscation sweep, and optional separate **GPLv2 Unicorn CPU Emulation subprocess plugin** (1-click SHA-256-verified install under **AI & Plugins** or `aegiscan plugin-install unicorn`, keeping AegiScan Core 100% Apache-2.0).
- **ORED Live Guard & Read-Only Host Audit:**
  - Rust-backed `watchfiles` real-time folder watchdog for newly dropped/downloaded files.
  - One-click read-only Windows Startup persistence (HKCU/HKLM `Run`/`RunOnce` + Startup folders) and active running process Authenticode audit.
- **Forensic Reporting & Optional Cross-Checks:**
  - Exports **OASIS SARIF 2.1.0**, **JSON** (with chain-of-custody manifest, ruleset SHA-256 & clean-run `ioc_summary`), **CSV**, and zero-CDN standalone offline **HTML** reports — including a grouped **Observed Domains & IOCs Inventory** (Code/Binaries, Manifests/Lockfiles, Docs) with all IOCs automatically defanged (`hxxps://`, `[.]`).
  - Strictly opt-in **Read-Only Windows Defender Bridge** (`MpCmdRun.exe -DisableRemediation`) and hash-only **VirusTotal v3 / MalwareBazaar** lookups (files never leave disk).

---

## Quick Start

### 1. Install
```powershell
git clone https://github.com/oredsecurity/aegiscan.git
cd aegiscan

# Create Python 3.12 virtualenv & install core (100% permissive Apache-2.0 / MIT / BSD deps)
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -e .

# Optional: enable isolated Unicorn CPU emulator (GPLv2-only optional plugin)
uv pip install --python .venv\Scripts\python.exe -e ".[emulator]"

# Build the React Local Triage Console
pnpm --dir frontend install
pnpm --dir frontend run build
```

### 2. Launch the Local Triage Console (`http://127.0.0.1:8765`)
```powershell
# Windows one-click launcher
.\start_aegisscan.ps1

# Or cross-platform CLI
.\.venv\Scripts\aegiscan ui --port 8765
```

### 3. Headless CLI Usage
```powershell
# Audit a large directory tree in Fast Triage mode and export SARIF + offline HTML
aegiscan scan "D:\LargeArchive" --profile fast_triage --export-sarif audit.sarif --export-html audit.html

# Deep static inspection of a single file
aegiscan inspect "C:\path\to\sample.exe"

# Capstone disassembly + Mandiant capa capability breakdown
aegiscan deep-inspect "C:\path\to\sample.exe"

# Isolated CPU emulation + static PyInstaller / PE carver / XOR unpacker
aegiscan emulate "C:\path\to\sample.exe"

# Read-only Windows Startup persistence & running process audit
aegiscan host-audit

# Optional opt-in community ruleset sync (YARA-Forge Core & official Mandiant capa-rules)
aegiscan rules-sync yara-forge
aegiscan rules-sync capa

# Start built-in read-only MCP server for AI agents (Claude / Cursor / Antigravity / Windsurf)
aegiscan mcp
aegiscan mcp-config

# Manage optional separate GPLv2 Unicorn CPU emulation plugin (SHA-256 verified)
aegiscan plugin-status
aegiscan plugin-install unicorn

# Verify engine health & active ruleset SHA-256 manifest
aegiscan self-test
```

---

## Security & Trust Model

See [SECURITY.md](SECURITY.md) for our complete security invariants, adversarial parser hardening guarantees, and responsible vulnerability disclosure policy (`security@oredsecurity.com`).

## Open Source & ORED Enterprise

**AegiScan** is open source under the [Apache License 2.0](LICENSE) (`Copyright 2026 ORED Labs OÜ`) so any security practitioner can audit every line of detection logic, scoring math, and I/O safety.

For organizations seeking centralized fleet scanning across hundreds or thousands of endpoints, daily curated private ORED threat-intelligence feeds, SIEM/SOAR connectors, SSO/RBAC, EV-signed enterprise installers, and dedicated SLA support, visit **[oredsecurity.com](https://oredsecurity.com)** or reach out at **contact@oredsecurity.com**.

## License & Trademarks

- Source code: [Apache License 2.0](LICENSE) — Copyright © 2026 **ORED Labs OÜ**.
- Brand assets: See [TRADEMARKS.md](TRADEMARKS.md). **ORED Security**, **AegiScan**, and associated logos remain trademarks of **ORED Labs OÜ**.
