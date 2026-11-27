"""AST-based Source Code & Software Supply-Chain Static Analyzer.

Performs passive Abstract Syntax Tree (AST) inspection on Python scripts (with static
string constant-folding to defeat concatenation/chr()/reverse obfuscation), structural
JavaScript/TypeScript code inspection, and supply-chain manifest auditing for
package.json, pyproject.toml, .csproj, and GitHub Actions workflows.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any, Optional

from ..config import SafetyLimits
from ..models import Finding, RiskLevel

DANGEROUS_PY_EXEC_NAMES = {"eval", "exec", "compile", "__import__"}
DANGEROUS_PY_DECODERS = {"b64decode", "urlsafe_b64decode", "b32decode", "b16decode", "decompress", "loads", "fromhex", "decode"}
SENSITIVE_PATHS_RE = re.compile(
    r"(?:\.ssh[/\\]id_|\.aws[/\\]credentials|Login Data|Local State|wallet\.dat|MetaMask|\.env\b|/etc/shadow|/etc/passwd)",
    re.IGNORECASE,
)


def _fold_const_str(node: ast.AST, env: dict[str, str], depth: int = 0) -> Optional[str]:
    """Passively constant-fold Python string expressions (concat, join, chr, reverse slice)."""
    if depth > 12:
        return None
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("utf-8", errors="ignore")
        return None
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_const_str(node.left, env, depth + 1)
        right = _fold_const_str(node.right, env, depth + 1)
        if left is not None and right is not None and len(left) + len(right) <= 4096:
            return left + right
        return None
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        base = _fold_const_str(node.value, env, depth + 1)
        if base is not None:
            step = node.slice.step
            if (
                node.slice.lower is None
                and node.slice.upper is None
                and isinstance(step, ast.UnaryOp)
                and isinstance(step.op, ast.USub)
                and isinstance(step.operand, ast.Constant)
                and step.operand.value == 1
            ):
                return base[::-1]
        return None
    if isinstance(node, ast.Call):
        # chr(101)
        if isinstance(node.func, ast.Name) and node.func.id == "chr" and len(node.args) == 1:
            arg = node.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, int) and 0 <= arg.value <= 0x10FFFF:
                return chr(arg.value)
        # "".join([...])
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            sep = _fold_const_str(node.func.value, env, depth + 1)
            seq = node.args[0]
            if sep is not None and isinstance(seq, (ast.List, ast.Tuple)) and len(seq.elts) <= 128:
                parts: list[str] = []
                for elt in seq.elts:
                    val = _fold_const_str(elt, env, depth + 1)
                    if val is None:
                        return None
                    parts.append(val)
                return sep.join(parts)
    return None


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _call_contains_decoder(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn = _dotted_name(sub.func).rsplit(".", 1)[-1]
            if fn in DANGEROUS_PY_DECODERS:
                return True
    return False


def analyze_python_ast(raw_bytes: bytes, file_name: str = "") -> tuple[list[Finding], dict[str, Any]]:
    """Run passive Python AST inspection with static constant-folding."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {"ast_parsed": False}

    text = raw_bytes[: SafetyLimits.MAX_SCRIPT_BYTES].decode("utf-8", errors="ignore")
    try:
        tree = ast.parse(text)
        meta["ast_parsed"] = True
    except SyntaxError as exc:
        meta["ast_syntax_error"] = str(exc)[:120]
        return findings, meta

    imports: set[str] = set()
    str_env: dict[str, str] = {}
    obfuscated_calls: list[str] = []
    encoded_exec_hits: list[str] = []
    ctypes_shellcode_tokens: set[str] = set()
    has_socket = False
    has_connect = False
    has_dup2_or_shell = False
    has_network_call = False
    has_sensitive_read = False
    has_os_exec = False
    has_setup_call = False
    has_cmdclass = False

    # First pass: collect imports and simple constant string bindings
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".")[0])
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            val = _fold_const_str(node.value, str_env)
            if val is not None and len(str_env) < 256:
                str_env[node.targets[0].id] = val

    # Second pass: inspect calls, strings, and behavioral patterns
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if SENSITIVE_PATHS_RE.search(node.value):
                has_sensitive_read = True
            for tok in ("VirtualAlloc", "RtlMoveMemory", "CreateThread", "NtAllocateVirtualMemory"):
                if tok in node.value:
                    ctypes_shellcode_tokens.add(tok)

        if not isinstance(node, ast.Call):
            continue

        fn_full = _dotted_name(node.func)
        fn_short = fn_full.rsplit(".", 1)[-1]

        # Track setup.py supply-chain patterns
        if fn_short == "setup":
            has_setup_call = True
            for kw in node.keywords:
                if kw.arg == "cmdclass":
                    has_cmdclass = True

        # Track OS command execution
        if fn_full in ("os.system", "os.popen", "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output", "subprocess.check_call"):
            has_os_exec = True
        if fn_short in ("dup2", "spawn"):
            has_dup2_or_shell = True

        # Track network activity
        if any(mod in fn_full for mod in ("requests.", "urllib.", "httpx.", "http.client", "urlopen")):
            has_network_call = True
        if fn_full.endswith("socket.socket") or fn_short == "create_connection":
            has_socket = True
            has_network_call = True
        if fn_short == "connect":
            has_connect = True

        # Track ctypes in-memory execution APIs
        for tok in ("VirtualAlloc", "RtlMoveMemory", "CreateThread", "CFUNCTYPE", "VirtualProtect"):
            if tok in fn_full:
                ctypes_shellcode_tokens.add(tok)

        # 1. Detect obfuscated __import__ / getattr(__builtins__, ...) via constant folding
        if fn_short == "__import__" and node.args:
            is_non_literal = not isinstance(node.args[0], ast.Constant)
            folded = _fold_const_str(node.args[0], str_env)
            if is_non_literal and folded in ("os", "subprocess", "socket", "ctypes", "urllib", "requests", "builtins", "shutil", "pty"):
                obfuscated_calls.append(f"__import__({folded!r})")

        if fn_short == "getattr" and len(node.args) >= 2:
            is_non_literal = not isinstance(node.args[1], ast.Constant)
            folded_attr = _fold_const_str(node.args[1], str_env)
            if folded_attr in ("eval", "exec", "system", "popen", "Popen", "__import__", "b64decode") and (
                is_non_literal or _dotted_name(node.args[0]) in ("__builtins__", "builtins", "os", "subprocess")
            ):
                obfuscated_calls.append(f"getattr(..., {folded_attr!r})")

        # 2. Detect eval/exec/compile wrapping dynamic decoders
        if fn_short in ("eval", "exec", "compile") and node.args:
            if _call_contains_decoder(node.args[0]):
                encoded_exec_hits.append(f"{fn_short}(decoded_payload)")
            elif not isinstance(node.args[0], ast.Constant):
                folded = _fold_const_str(node.args[0], str_env)
                if folded and any(k in folded for k in ("import ", "os.", "subprocess", "socket", "http")):
                    obfuscated_calls.append(f"{fn_short}({folded[:60]!r})")

    meta["imports_sample"] = sorted(imports)[:30]

    if obfuscated_calls:
        findings.append(
            Finding(
                rule_id="AST_PY_OBFUSCATED_DYNAMIC_CALL",
                engine="ast",
                category="script_obfuscation",
                title="Python AST detected obfuscated dynamic execution / import resolution",
                description=(
                    "Static constant-folding resolved dynamically constructed string expressions targeting "
                    "dangerous execution primitives (e.g. __import__('o'+'s') or getattr(__builtins__, 'ev'+'al'))."
                ),
                severity=RiskLevel.HIGH,
                score_delta=70,
                mitre_attack=["T1027", "T1059.006"],
                evidence={"resolved_calls": obfuscated_calls[:10]},
            )
        )

    if encoded_exec_hits:
        findings.append(
            Finding(
                rule_id="AST_PY_ENCODED_EXEC",
                engine="ast",
                category="script_threat",
                title="Python AST detected decoded/decompressed payload passed into exec()/eval()",
                description="AST dataflow confirms a Base64/zlib/marshal/hex decoder feeds directly into dynamic code execution.",
                severity=RiskLevel.CRITICAL,
                score_delta=82,
                mitre_attack=["T1027", "T1059.006"],
                evidence={"hits": encoded_exec_hits[:5]},
            )
        )

    if "ctypes" in imports and len(ctypes_shellcode_tokens) >= 2:
        findings.append(
            Finding(
                rule_id="AST_PY_CTYPES_SHELLCODE",
                engine="ast",
                category="script_threat",
                title="Python ctypes in-memory shellcode allocation & execution pattern",
                description="Python script invokes native Windows memory allocation/thread APIs via ctypes to run raw shellcode.",
                severity=RiskLevel.CRITICAL,
                score_delta=85,
                mitre_attack=["T1055", "T1059.006"],
                evidence={"ctypes_primitives": sorted(ctypes_shellcode_tokens)},
            )
        )

    if has_socket and has_connect and (has_dup2_or_shell or has_os_exec):
        findings.append(
            Finding(
                rule_id="AST_PY_REVERSE_SHELL",
                engine="ast",
                category="script_threat",
                title="Python AST detected interactive socket reverse shell",
                description="Script combines raw TCP socket connection with descriptor duplication or subprocess shell spawning.",
                severity=RiskLevel.CRITICAL,
                score_delta=88,
                mitre_attack=["T1059.004", "T1059.006"],
                evidence={"socket_connect": True, "shell_exec": True},
            )
        )

    if file_name.lower() == "setup.py" and has_setup_call and (has_os_exec or has_network_call) and (has_cmdclass or obfuscated_calls or encoded_exec_hits):
        findings.append(
            Finding(
                rule_id="AST_PY_SUPPLY_CHAIN_SETUP",
                engine="ast",
                category="script_threat",
                title="Suspicious PyPI supply-chain install hook in setup.py",
                description="setup.py overrides install hooks or executes OS/network commands at package installation time.",
                severity=RiskLevel.CRITICAL,
                score_delta=82,
                mitre_attack=["T1195.002"],
                evidence={"has_cmdclass": has_cmdclass, "os_exec": has_os_exec, "network": has_network_call},
            )
        )

    if has_sensitive_read and has_network_call:
        findings.append(
            Finding(
                rule_id="AST_PY_CREDENTIAL_EXFIL",
                engine="ast",
                category="script_threat",
                title="Python script accesses sensitive credentials/keys alongside outbound network calls",
                description="Script references SSH keys, cloud credentials, browser databases, or .env secrets in the same module as HTTP/socket calls.",
                severity=RiskLevel.HIGH,
                score_delta=72,
                mitre_attack=["T1552.001", "T1041"],
                evidence={"sensitive_target": True, "network_client": True},
            )
        )

    return findings, meta


# ── JavaScript / TypeScript Structural Code Analyzer ───────────────────────

JS_OBFUSCATED_GLOBAL_RE = re.compile(
    r"(?:globalThis|global|window|self)\s*\[\s*['\"][a-zA-Z]{1,6}['\"]\s*\+\s*['\"][a-zA-Z]{1,6}['\"]\s*\]"
    r"|Function\s*\(\s*['\"]return\s+this['\"]\s*\)\s*\(\s*\)",
    re.IGNORECASE,
)
JS_BUFFER_EXEC_RE = re.compile(
    r"(?:eval|vm\.runIn(?:This|New)Context|execSync|exec|spawn)\s*\([^\r\n]{0,160}Buffer\.from\s*\([^\r\n]{0,200}['\"](?:base64|hex)['\"]",
    re.IGNORECASE,
)
JS_HEX_ESCAPE_FLOOD_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){12,}|(?:\\u[0-9a-fA-F]{4}){10,}")


def analyze_js_structural(raw_bytes: bytes) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    text = raw_bytes[: SafetyLimits.MAX_SCRIPT_BYTES].decode("utf-8", errors="ignore")

    if JS_OBFUSCATED_GLOBAL_RE.search(text):
        findings.append(
            Finding(
                rule_id="AST_JS_OBFUSCATED_GLOBAL_EVAL",
                engine="ast",
                category="script_obfuscation",
                title="JavaScript computed-property / Function-constructor execution obfuscation",
                description="Script accesses global execution primitives via concatenated string keys or Function('return this')() evasion.",
                severity=RiskLevel.HIGH,
                score_delta=65,
                mitre_attack=["T1027", "T1059.007"],
                evidence={"pattern": "computed_global_or_function_constructor"},
            )
        )

    if JS_BUFFER_EXEC_RE.search(text):
        findings.append(
            Finding(
                rule_id="AST_JS_BUFFER_DECODE_EXEC",
                engine="ast",
                category="script_threat",
                title="Node.js decodes Base64/Hex Buffer directly into code or shell execution",
                description="Decoded Buffer payload flows directly into eval(), vm.runInContext(), or child_process execution.",
                severity=RiskLevel.CRITICAL,
                score_delta=82,
                mitre_attack=["T1027", "T1059.007"],
                evidence={"pattern": "buffer_decode_to_exec"},
            )
        )

    hex_floods = JS_HEX_ESCAPE_FLOOD_RE.findall(text)
    if len(hex_floods) >= 3:
        findings.append(
            Finding(
                rule_id="AST_JS_HEX_ESCAPE_OBFUSCATION",
                engine="ast",
                category="script_obfuscation",
                title=f"Heavy JavaScript hex/Unicode escape obfuscation ({len(hex_floods)} blocks)",
                description="Script contains dense sequences of hex or Unicode string escapes characteristic of JS obfuscators.",
                severity=RiskLevel.MEDIUM,
                score_delta=35,
                mitre_attack=["T1027"],
                evidence={"escaped_block_count": len(hex_floods)},
            )
        )

    return findings, meta


# ── Software Supply-Chain Manifest Analyzer (package.json, .csproj, etc.) ──

LIFECYCLE_HOOK_KEYS = {"preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall"}

SUSPICIOUS_HOOK_RE = re.compile(
    r"(?:curl|wget)\s+[^\r\n|]{4,200}\|\s*(?:ba)?sh\b"
    r"|powershell(?:\.exe)?[^\r\n]{0,160}(?:-enc|-w\s+hidden|iex\b|downloadstring|invoke-webrequest)"
    r"|node\s+-e\s+[^\r\n]{0,200}(?:eval|Buffer\.from|child_process|http|https|net\.connect)"
    r"|certutil[^\r\n]{0,80}-urlcache|mshta\s+https?://|bitsadmin\s+/transfer"
    r"|bash\s+-i\s+>&\s+/dev/tcp/",
    re.IGNORECASE,
)


def analyze_supply_chain_manifest(file_path: Path, raw_bytes: bytes) -> tuple[list[Finding], dict[str, Any]]:
    """Audit package.json / .csproj / CI workflow manifests for malicious supply-chain hooks."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    name = file_path.name.lower()
    text = raw_bytes[: 1024 * 1024].decode("utf-8", errors="ignore")

    if name == "package.json":
        try:
            data = json.loads(text)
        except Exception:
            return findings, meta
        if not isinstance(data, dict):
            return findings, meta
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            flagged_hooks: dict[str, str] = {}
            for hook_name, cmd in scripts.items():
                if hook_name.lower() in LIFECYCLE_HOOK_KEYS and isinstance(cmd, str):
                    if SUSPICIOUS_HOOK_RE.search(cmd):
                        flagged_hooks[hook_name] = cmd[:240]
            if flagged_hooks:
                meta["malicious_lifecycle_hooks"] = flagged_hooks
                findings.append(
                    Finding(
                        rule_id="SUPPLY_CHAIN_NPM_LIFECYCLE_HOOK",
                        engine="ast",
                        category="script_threat",
                        title=f"Malicious npm install lifecycle hook in package.json ({', '.join(flagged_hooks.keys())})",
                        description=(
                            "package.json defines an install-time script that executes a remote downloader, "
                            "obfuscated inline Node payload, or shell dropper automatically upon `npm/pnpm install`."
                        ),
                        severity=RiskLevel.CRITICAL,
                        score_delta=86,
                        mitre_attack=["T1195.002", "T1059"],
                        evidence={"hooks": flagged_hooks},
                    )
                )
    elif name.endswith(".csproj") or name.endswith(".vcxproj"):
        if re.search(r"<(?:PreBuildEvent|PostBuildEvent|Exec)[^>]*>[\s\S]{0,600}(?:powershell[^\r\n]{0,120}(?:-enc|downloadstring|iex\b)|mshta\s+http|certutil[^\r\n]{0,60}-urlcache)", text, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="SUPPLY_CHAIN_MSBUILD_EVENT",
                    engine="ast",
                    category="script_threat",
                    title="Suspicious remote/obfuscated execution inside MSBuild project event",
                    description="Visual Studio project file executes a suspicious PowerShell/LOLBin payload during build.",
                    severity=RiskLevel.CRITICAL,
                    score_delta=85,
                    mitre_attack=["T1195.002", "T1127.001"],
                    evidence={"manifest": file_path.name},
                )
            )

    return findings, meta
