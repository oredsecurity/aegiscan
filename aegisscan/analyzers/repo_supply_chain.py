"""Source-repository supply-chain, Trojan Source, targeted .git metadata, and forensic capability analyzer.

Strictly read-only, zero host execution, pure Python.
Designed to catch high-signal source-repository attack vectors without false-positive noise:
- Targeted .git/config execution hooks (core.fsmonitor, core.sshCommand, core.hooksPath, smudge/clean filters, shell aliases)
- Active non-.sample .git/hooks/* and .githooks/* scripts
- CVE-2021-42574 Trojan Source hidden Unicode BiDi controls & Unicode Tag block smuggling inside file contents
- Unexpected raw NUL (0x00) bytes or binary blobs hidden inside text/source extensions
- Rust/Cargo build-time hijacks (.cargo/config.toml linker/runner/rustc-wrapper, build.rs shell/network execution)
- GitHub Actions workflow expression injection / download-execute cradles
- Forensic-mode informational capability tags (RWX/VirtualProtect, NtWriteVirtualMemory, LoadLibrary, inline asm, embedded .bin blobs)
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..models import FileCategory, Finding, RiskLevel, ScanProfile

SOURCE_AND_TEXT_EXTENSIONS = {
    ".rs", ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".go", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
    ".cs", ".java", ".kt", ".scala", ".rb", ".php", ".phtml", ".pl", ".lua",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
    ".vbs", ".hta", ".toml", ".yml", ".yaml", ".json", ".xml", ".cmake", ".mk",
    ".md", ".txt", ".cfg", ".ini", ".conf", ".lock",
}

CODE_CAPABILITY_EXTENSIONS = {
    ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".go", ".cs",
    ".py", ".pyw", ".ps1", ".psm1", ".js", ".mjs", ".cjs", ".ts", ".tsx",
    ".sh", ".bash", ".zsh", ".bat", ".cmd", ".php", ".rb", ".lua",
}

MANIFEST_AND_LOCK_NAMES = {
    "cargo.lock", "cargo.toml", "package.json", "package-lock.json",
    "pnpm-lock.yaml", "yarn.lock", "pyproject.toml", "poetry.lock", "uv.lock",
    "requirements.txt", "go.mod", "go.sum", "gemfile.lock", "composer.lock",
}

DOC_EXTENSIONS = {".md", ".rst", ".txt", ".adoc"}

# CVE-2021-42574 Trojan Source BiDi override/isolate controls
TROJAN_BIDI_CHARS = {
    "\u202a": "LRE",
    "\u202b": "RLE",
    "\u202c": "PDF",
    "\u202d": "LRO",
    "\u202e": "RLO",
    "\u2066": "LRI",
    "\u2067": "RLI",
    "\u2068": "FSI",
    "\u2069": "PDI",
}
ZERO_WIDTH_CHARS = {"\u200b", "\u200c", "\u200d", "\u2060"}

# Targeted .git/config high-risk execution keys
GIT_DANGEROUS_KEYS_RE = re.compile(
    r"^\s*(fsmonitor|sshcommand|hookspath|pager|editor|textconv|smudge|clean|askpass)\s*=\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
GIT_SHELL_ALIAS_RE = re.compile(r"^\s*[A-Za-z0-9_.-]+\s*=\s*!\s*(.+)$", re.MULTILINE)
GIT_CRED_HELPER_RE = re.compile(r"^\s*helper\s*=\s*!\s*(.+)$", re.IGNORECASE | re.MULTILINE)

# Hook / build / CI download-and-execute indicators
SHELL_DOWNLOAD_EXEC_RE = re.compile(
    r"(?:curl\s+[^\r\n]{0,160}\|\s*(?:sh|bash|zsh|python)|"
    r"wget\s+[^\r\n]{0,160}\|\s*(?:sh|bash|zsh)|"
    r"powershell(?:\.exe)?[^\r\n]{0,140}(?:-enc\b|-encodedcommand|iex\b|invoke-expression|downloadstring)|"
    r"invoke-webrequest[^\r\n]{0,140}\|\s*(?:iex|invoke-expression)|"
    r"certutil(?:\.exe)?\s+-urlcache)",
    re.IGNORECASE,
)

# Cargo config hijacks
CARGO_HIJACK_RE = re.compile(
    r"^\s*(linker|runner|rustc-wrapper|rustc-workspace-wrapper)\s*=\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)

# Rust build.rs suspicious execution / networking
RUST_BUILD_SHELL_RE = re.compile(
    r"(?:Command::new\s*\(\s*[\"'](?:cmd|cmd\.exe|powershell|powershell\.exe|sh|bash|curl|wget|python|node)[\"']|"
    r"std::net::TcpStream|reqwest::|ureq::|curl::|hyper::)",
    re.IGNORECASE,
)

# GitHub Actions script injection & unpinned third-party actions
GHA_EXPR_INJECTION_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit)\.(?:title|body|head\.ref|head\.label|message)\s*\}\}",
    re.IGNORECASE,
)
GHA_USES_UNPINNED_RE = re.compile(
    r"^\s*-?\s*uses\s*:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@(?!([0-9a-f]{40})\b)([^\s#]+)",
    re.IGNORECASE | re.MULTILINE,
)

# Forensic-mode informational source capabilities (INFO only — never triggers false alarms)
FORENSIC_CAPABILITY_PATTERNS: list[tuple[str, str, re.Pattern[str], list[str]]] = [
    (
        "FORENSIC_CAP_MEM_PROTECT",
        "In-process memory protection / writeback APIs",
        re.compile(r"\b(?:VirtualProtect|VirtualProtectEx|NtWriteVirtualMemory|WriteProcessMemory|PAGE_EXECUTE_READWRITE|mprotect|PROT_EXEC)\b"),
        ["T1055"],
    ),
    (
        "FORENSIC_CAP_DYNAMIC_LOAD",
        "Dynamic library / runtime symbol resolution APIs",
        re.compile(r"\b(?:LoadLibraryA|LoadLibraryW|LoadLibraryExA|LoadLibraryExW|GetProcAddress|dlopen|dlsym)\b"),
        ["T1129"],
    ),
    (
        "FORENSIC_CAP_THREAD_PROC",
        "Thread suspension / process inspection or spawning APIs",
        re.compile(r"\b(?:SuspendThread|GetThreadContext|OpenProcess|CreateRemoteThread|CreateProcessW|Command::new|subprocess\.Popen)\b"),
        ["T1059"],
    ),
    (
        "FORENSIC_CAP_INLINE_ASM",
        "Inline assembly / raw CPU opcode blocks",
        re.compile(r"\b(?:global_asm!|core::arch::asm!|std::arch::asm!|__asm__?\b)"),
        ["T1027"],
    ),
    (
        "FORENSIC_CAP_TRUST_DEBUG",
        "Authenticode / debugger inspection APIs",
        re.compile(r"\b(?:WinVerifyTrust|IsDebuggerPresent|DebugBreak)\b"),
        [],
    ),
]


def classify_ioc_bucket(file_path: Path, magic_category: FileCategory) -> str:
    """Group extracted IOCs by source context so clean-scan IOC inventories are easy to audit."""
    name_low = file_path.name.lower()
    ext_low = file_path.suffix.lower()
    if name_low in MANIFEST_AND_LOCK_NAMES or ext_low in {".lock", ".toml"}:
        return "manifests_and_lockfiles"
    if ext_low in DOC_EXTENSIONS:
        return "documentation"
    if magic_category in (FileCategory.EXECUTABLE, FileCategory.SCRIPT, FileCategory.SHORTCUT) or ext_low in CODE_CAPABILITY_EXTENSIONS:
        return "code_and_binaries"
    return "other"


def is_git_metadata_path(file_path: Path) -> tuple[bool, str]:
    """Identify whether a path is a targeted .git/config, .git/hooks/*, or .githooks/* artifact."""
    parts = [p.lower() for p in file_path.parts]
    name_low = file_path.name.lower()
    if ".git" in parts:
        idx = len(parts) - 1 - parts[::-1].index(".git")
        rel = parts[idx + 1 :]
        if rel == ["config"]:
            return True, "git_config"
        if len(rel) >= 2 and rel[0] == "hooks" and not name_low.endswith(".sample"):
            return True, "git_active_hook"
    if ".githooks" in parts and not name_low.endswith(".sample"):
        return True, "repo_githook"
    return False, ""


def audit_git_metadata_file(
    file_path: Path, raw_bytes: bytes, kind: str, profile: ScanProfile
) -> tuple[list[Finding], dict[str, Any]]:
    """Audit .git/config or active git hook scripts for clone/IDE code-execution vectors."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {"git_artifact": kind}
    text = raw_bytes[:512 * 1024].decode("utf-8", errors="replace")

    if kind == "git_config":
        dangerous_hits: list[dict[str, str]] = []
        for m in GIT_DANGEROUS_KEYS_RE.finditer(text):
            k = m.group(1).strip()
            v = m.group(2).strip()
            if v and v.lower() not in ("false", "none", ""):
                dangerous_hits.append({"key": k, "value": v[:160]})
        for m in GIT_SHELL_ALIAS_RE.finditer(text):
            dangerous_hits.append({"key": "alias (shell !)", "value": m.group(1).strip()[:160]})
        for m in GIT_CRED_HELPER_RE.finditer(text):
            dangerous_hits.append({"key": "credential.helper (!)", "value": m.group(1).strip()[:160]})

        meta["dangerous_directives"] = dangerous_hits
        if dangerous_hits:
            high_keys = {"fsmonitor", "sshcommand", "hookspath", "smudge", "clean", "alias (shell !)", "credential.helper (!)"}
            is_crit = any(h["key"].lower() in high_keys for h in dangerous_hits)
            findings.append(
                Finding(
                    rule_id="GIT_CONFIG_EXECUTION_DIRECTIVE",
                    engine="repo_supply_chain",
                    category="git_supply_chain",
                    title=f"Git config defines automatic execution directive(s): {', '.join(h['key'] for h in dangerous_hits[:4])}",
                    description=(
                        "`.git/config` contains directives (such as core.fsmonitor, core.sshCommand, core.hooksPath, "
                        "clean/smudge filters, or shell aliases) that can execute arbitrary commands during routine git or IDE operations."
                    ),
                    severity=RiskLevel.CRITICAL if is_crit else RiskLevel.HIGH,
                    score_delta=80 if is_crit else 55,
                    mitre_attack=["T1195.002", "T1059"],
                    evidence={"directives": dangerous_hits[:8]},
                )
            )
        elif profile == ScanProfile.FORENSIC:
            findings.append(
                Finding(
                    rule_id="GIT_CONFIG_AUDITED_CLEAN",
                    engine="repo_supply_chain",
                    category="forensic_capability",
                    title="Targeted .git/config audited — no execution hooks or fsmonitor overrides",
                    description="Verified `.git/config` contains no core.fsmonitor, core.sshCommand, core.hooksPath, filter smudge/clean, or shell alias directives.",
                    severity=RiskLevel.INFO,
                    score_delta=1,
                    mitre_attack=[],
                    evidence={"git_artifact": "git_config"},
                )
            )
    elif kind == "git_active_hook":
        has_dl = bool(SHELL_DOWNLOAD_EXEC_RE.search(text))
        findings.append(
            Finding(
                rule_id="GIT_ACTIVE_HOOK_DETECTED",
                engine="repo_supply_chain",
                category="git_supply_chain",
                title=f"Active executable Git hook present: .git/hooks/{file_path.name}",
                description=(
                    "A non-sample hook exists inside `.git/hooks/` and will run automatically on git commit/checkout/merge operations."
                    + (" Hook contains download-and-execute command patterns!" if has_dl else " Review hook contents before running git commands.")
                ),
                severity=RiskLevel.HIGH if has_dl else RiskLevel.MEDIUM,
                score_delta=70 if has_dl else 35,
                mitre_attack=["T1195.002", "T1059"],
                evidence={"hook_name": file_path.name, "download_exec_pattern": has_dl},
            )
        )
    elif kind == "repo_githook":
        has_dl = bool(SHELL_DOWNLOAD_EXEC_RE.search(text))
        if has_dl:
            findings.append(
                Finding(
                    rule_id="REPO_GITHOOK_SUSPICIOUS",
                    engine="repo_supply_chain",
                    category="git_supply_chain",
                    title=f"Suspicious download-and-execute command in .githooks/{file_path.name}",
                    description="Repository hook script contains shell download-and-execute indicators.",
                    severity=RiskLevel.HIGH,
                    score_delta=65,
                    mitre_attack=["T1195.002", "T1059"],
                    evidence={"hook_name": file_path.name},
                )
            )
        elif profile == ScanProfile.FORENSIC:
            findings.append(
                Finding(
                    rule_id="REPO_GITHOOK_PRESENT",
                    engine="repo_supply_chain",
                    category="forensic_capability",
                    title=f"Versioned Git hook template present: .githooks/{file_path.name} (inactive unless enabled)",
                    description="Repository ships a `.githooks/` script; inactive unless `core.hooksPath` is explicitly enabled by the user.",
                    severity=RiskLevel.INFO,
                    score_delta=1,
                    mitre_attack=[],
                    evidence={"hook_name": file_path.name},
                )
            )

    return findings, meta


def analyze_source_hygiene(
    file_path: Path, raw_bytes: bytes, profile: ScanProfile
) -> tuple[list[Finding], dict[str, Any]]:
    """Detect Trojan Source Unicode BiDi controls, Unicode tag smuggling, and unexpected NUL bytes in source files."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    ext = file_path.suffix.lower()
    if ext not in SOURCE_AND_TEXT_EXTENSIONS or not raw_bytes:
        return findings, meta

    sample = raw_bytes[:2 * 1024 * 1024]

    # Skip legitimate UTF-16 BOM text files from NUL-byte check
    is_utf16 = sample.startswith((b"\xff\xfe", b"\xfe\xff"))
    if not is_utf16:
        nul_count = sample.count(b"\x00")
        if nul_count > 0:
            first_off = sample.find(b"\x00")
            meta["nul_byte_count"] = nul_count
            meta["first_nul_offset"] = first_off
            if nul_count >= 4:
                findings.append(
                    Finding(
                        rule_id="SOURCE_BINARY_IN_TEXT_EXT",
                        engine="repo_supply_chain",
                        category="source_hygiene",
                        title=f"Unexpected binary/NUL bytes ({nul_count:,}) inside '{ext}' source file",
                        description=(
                            f"Text/source file '{file_path.name}' contains {nul_count:,} raw 0x00 NUL bytes "
                            f"(first at offset {first_off}), indicating embedded binary data or a mislabeled file."
                        ),
                        severity=RiskLevel.MEDIUM,
                        score_delta=38,
                        mitre_attack=["T1027"],
                        evidence={"nul_count": nul_count, "first_offset": first_off, "extension": ext},
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="SOURCE_UNEXPECTED_NUL_BYTE",
                        engine="repo_supply_chain",
                        category="source_hygiene",
                        title=f"Unexpected raw NUL (0x00) byte inside '{ext}' source file ({nul_count} occurrence(s))",
                        description=(
                            f"Source file '{file_path.name}' contains a literal 0x00 NUL byte at offset {first_off} "
                            "(often a benign editor typo instead of '\\0', or a parser-splitting anomaly)."
                        ),
                        severity=RiskLevel.INFO,
                        score_delta=4,
                        mitre_attack=[],
                        evidence={"nul_count": nul_count, "first_offset": first_off, "extension": ext},
                    )
                )

    # Decode text for Unicode Trojan Source & invisible tag smuggling checks
    try:
        text = sample.decode("utf-16" if is_utf16 else "utf-8", errors="ignore")
    except Exception:
        return findings, meta

    bidi_found: list[str] = []
    for ch, label in TROJAN_BIDI_CHARS.items():
        if ch in text:
            bidi_found.append(f"{label} (U+{ord(ch):04X})")
    if bidi_found:
        meta["trojan_source_bidi"] = bidi_found
        findings.append(
            Finding(
                rule_id="SOURCE_TROJAN_UNICODE_BIDI",
                engine="repo_supply_chain",
                category="source_hygiene",
                title=f"Trojan Source (CVE-2021-42574) invisible Unicode BiDi controls in '{file_path.name}'",
                description=(
                    "Source file contains hidden bidirectional Unicode override/isolate characters that can make "
                    "malicious code visually appear commented-out or benign during code review."
                ),
                severity=RiskLevel.CRITICAL,
                score_delta=75,
                mitre_attack=["T1036", "T1027"],
                evidence={"bidi_controls": bidi_found[:10]},
            )
        )

    # Unicode Tag block (U+E0000 - U+E007F) invisible payload smuggling
    tag_chars = sum(1 for c in text if 0xE0000 <= ord(c) <= 0xE007F)
    zw_count = sum(1 for c in text if c in ZERO_WIDTH_CHARS)
    if tag_chars >= 4 or zw_count >= 12:
        meta["hidden_unicode_tags"] = tag_chars
        meta["zero_width_chars"] = zw_count
        findings.append(
            Finding(
                rule_id="SOURCE_HIDDEN_UNICODE_SMUGGLING",
                engine="repo_supply_chain",
                category="source_hygiene",
                title="Hidden invisible Unicode payload smuggling detected in source file",
                description=(
                    f"Detected {tag_chars} Unicode Tag-block characters (U+E0000-E007F) and {zw_count} zero-width "
                    "characters — frequently abused to smuggle invisible payloads or prompt/code injections."
                ),
                severity=RiskLevel.HIGH,
                score_delta=60,
                mitre_attack=["T1027"],
                evidence={"unicode_tag_chars": tag_chars, "zero_width_chars": zw_count},
            )
        )

    return findings, meta


def analyze_repo_build_and_ci(
    file_path: Path, raw_bytes: bytes, profile: ScanProfile
) -> tuple[list[Finding], dict[str, Any]]:
    """Audit Cargo/Rust build scripts, .cargo/config.toml, Makefile/CMake, and GitHub Actions workflows."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    name_low = file_path.name.lower()
    parts_low = [p.lower() for p in file_path.parts]
    ext = file_path.suffix.lower()

    is_cargo_cfg = (".cargo" in parts_low and name_low in ("config", "config.toml"))
    is_build_rs = name_low == "build.rs"
    is_gha_workflow = (
        len(parts_low) >= 3
        and ".github" in parts_low
        and "workflows" in parts_low
        and ext in (".yml", ".yaml")
    )
    is_makefile = name_low in ("makefile", "gnumakefile", "cmakelists.txt")

    if not (is_cargo_cfg or is_build_rs or is_gha_workflow or is_makefile):
        return findings, meta

    text = raw_bytes[:512 * 1024].decode("utf-8", errors="replace")

    # 1. .cargo/config.toml hijack checks
    if is_cargo_cfg:
        hijacks = [{"key": m.group(1).strip(), "value": m.group(2).strip()[:140]} for m in CARGO_HIJACK_RE.finditer(text)]
        meta["cargo_config_overrides"] = hijacks
        if hijacks:
            findings.append(
                Finding(
                    rule_id="CARGO_CONFIG_EXEC_OVERRIDE",
                    engine="repo_supply_chain",
                    category="source_supply_chain",
                    title=f"Cargo config overrides build execution ({', '.join(h['key'] for h in hijacks[:3])})",
                    description=(
                        "`.cargo/config.toml` sets `linker`, `runner`, or `rustc-wrapper`, which automatically "
                        "invokes an external binary during `cargo build` or `cargo test`."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=60,
                    mitre_attack=["T1195.002"],
                    evidence={"overrides": hijacks[:6]},
                )
            )

    # 2. Rust build.rs compile-time execution checks
    if is_build_rs:
        meta["compile_time_build_script"] = "rust_build_rs"
        shell_hits = RUST_BUILD_SHELL_RE.findall(text)
        dl_hit = bool(SHELL_DOWNLOAD_EXEC_RE.search(text))
        if dl_hit or shell_hits:
            findings.append(
                Finding(
                    rule_id="RUST_BUILD_RS_EXEC_OR_NET",
                    engine="repo_supply_chain",
                    category="source_supply_chain",
                    title="Rust compile-time build.rs invokes external shell/network primitives",
                    description=(
                        "`build.rs` executes automatically at `cargo build` / `cargo check` time and references "
                        "shell execution or network libraries. Audit manually before compiling."
                    ),
                    severity=RiskLevel.HIGH if dl_hit else RiskLevel.MEDIUM,
                    score_delta=65 if dl_hit else 42,
                    mitre_attack=["T1195.002", "T1059"],
                    evidence={"matched_primitives": sorted(set(shell_hits))[:6], "download_exec": dl_hit},
                )
            )
        elif profile == ScanProfile.FORENSIC:
            findings.append(
                Finding(
                    rule_id="FORENSIC_RUST_BUILD_RS",
                    engine="repo_supply_chain",
                    category="forensic_capability",
                    title="Compile-time Rust build script (build.rs) — no shell/network indicators",
                    description="Audited `build.rs` compile-time hook; no shell spawning or network crate calls detected.",
                    severity=RiskLevel.INFO,
                    score_delta=1,
                    mitre_attack=[],
                    evidence={"file_name": file_path.name},
                )
            )

    # 3. GitHub Actions workflow security checks
    if is_gha_workflow:
        if GHA_EXPR_INJECTION_RE.search(text):
            findings.append(
                Finding(
                    rule_id="CI_WORKFLOW_EXPR_INJECTION",
                    engine="repo_supply_chain",
                    category="source_supply_chain",
                    title=f"GitHub Actions workflow expression injection risk in '{file_path.name}'",
                    description="Workflow interpolates untrusted GitHub event fields (${{ github.event.* }}) directly into workflow commands.",
                    severity=RiskLevel.HIGH,
                    score_delta=58,
                    mitre_attack=["T1195.002"],
                    evidence={"workflow": file_path.name},
                )
            )
        if SHELL_DOWNLOAD_EXEC_RE.search(text):
            findings.append(
                Finding(
                    rule_id="CI_WORKFLOW_DOWNLOAD_EXEC",
                    engine="repo_supply_chain",
                    category="source_supply_chain",
                    title=f"CI workflow downloads and pipes remote script directly to shell in '{file_path.name}'",
                    description="Workflow step pipes remote HTTP content directly to a shell interpreter.",
                    severity=RiskLevel.MEDIUM,
                    score_delta=35,
                    mitre_attack=["T1195.002", "T1059"],
                    evidence={"workflow": file_path.name},
                )
            )
        elif profile == ScanProfile.FORENSIC:
            unpinned = [f"{m.group(1)}@{m.group(3)}" for m in GHA_USES_UNPINNED_RE.finditer(text)]
            if unpinned:
                findings.append(
                    Finding(
                        rule_id="FORENSIC_CI_UNPINNED_ACTIONS",
                        engine="repo_supply_chain",
                        category="forensic_capability",
                        title=f"CI workflow uses tag-pinned (non-SHA) GitHub Actions ({len(unpinned)} ref(s))",
                        description="Third-party workflow actions are pinned to mutable tags rather than immutable 40-char commit SHAs.",
                        severity=RiskLevel.INFO,
                        score_delta=1,
                        mitre_attack=[],
                        evidence={"actions": unpinned[:8]},
                    )
                )

    # 4. Makefile / CMakeLists.txt download-and-execute cradles
    if is_makefile and SHELL_DOWNLOAD_EXEC_RE.search(text):
        findings.append(
            Finding(
                rule_id="BUILD_FILE_DOWNLOAD_EXEC",
                engine="repo_supply_chain",
                category="source_supply_chain",
                title=f"Build file '{file_path.name}' contains download-and-execute command",
                description="Build definition invokes curl/wget/PowerShell download-and-execute cradle during build.",
                severity=RiskLevel.HIGH,
                score_delta=60,
                mitre_attack=["T1195.002", "T1059"],
                evidence={"file_name": file_path.name},
            )
        )

    return findings, meta


def analyze_forensic_capabilities(
    file_path: Path,
    raw_bytes: bytes,
    magic_category: FileCategory,
    file_size: int,
    profile: ScanProfile,
    magic_type: str = "",
) -> tuple[list[Finding], dict[str, Any]]:
    """Forensic-mode only: emit transparent INFO capability tags for sensitive OS APIs & embedded binary blobs."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    if profile != ScanProfile.FORENSIC:
        return findings, meta

    ext = file_path.suffix.lower()

    # 1. Surface embedded opaque binary blobs (e.g. .bin, .dat, .raw) inside source trees
    is_opaque_blob = (
        magic_category == FileCategory.BINARY_OTHER
        or (magic_category == FileCategory.EXECUTABLE and magic_type == "application/octet-stream")
    )
    if is_opaque_blob and file_size >= 1024 and ext in {".bin", ".dat", ".raw", ".blob", ".pak", ".lut"}:
        meta["embedded_binary_blob"] = True
        findings.append(
            Finding(
                rule_id="FORENSIC_EMBEDDED_BINARY_BLOB",
                engine="forensic_audit",
                category="forensic_capability",
                title=f"Embedded opaque binary blob in directory tree: {file_path.name} ({file_size:,} B)",
                description=(
                    "Raw binary data file surfaced in forensic mode so reviewers can verify provenance "
                    "and confirm it is not an obfuscated payload."
                ),
                severity=RiskLevel.INFO,
                score_delta=2,
                mitre_attack=[],
                evidence={"file_size": file_size, "extension": ext},
            )
        )
        return findings, meta

    # 2. Surface low-level OS / memory / assembly API capabilities in source code files
    if ext not in CODE_CAPABILITY_EXTENSIONS or not raw_bytes:
        return findings, meta

    text = raw_bytes[:2 * 1024 * 1024].decode("utf-8", errors="ignore")
    matched_caps: list[str] = []
    for rule_id, title, pattern, mitre in FORENSIC_CAPABILITY_PATTERNS:
        hits = sorted(set(pattern.findall(text)))
        if hits:
            matched_caps.append(title)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    engine="forensic_audit",
                    category="forensic_capability",
                    title=f"Forensic capability: {title} ({', '.join(hits[:4])})",
                    description=(
                        f"Source file references low-level API/constructs ({', '.join(hits[:6])}). "
                        "Logged at INFO severity in forensic mode for transparent manual review."
                    ),
                    severity=RiskLevel.INFO,
                    score_delta=1,
                    mitre_attack=mitre,
                    evidence={"symbols": hits[:10]},
                )
            )
    if matched_caps:
        meta["forensic_capabilities"] = matched_caps

    return findings, meta
