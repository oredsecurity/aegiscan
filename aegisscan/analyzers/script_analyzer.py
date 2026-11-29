"""Deep static analyzer for scripts & source code (PS1, BAT, VBS, JS, HTA, PY, SH, PHP, ASPX, JSP).

Detects obfuscation, encoded commands (with safe passive PowerShell Base64 inspection),
LOLBin execution chains, Defender/AMSI tampering, shadow-copy wiping, persistence hooks,
credential harvesting, reverse shells, and webshells — without ever executing the script.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from ..config import SafetyLimits
from ..models import Finding, RiskLevel
from ..safety import shannon_entropy

PS_ENCODED_CMD_RE = re.compile(
    r"(?:-[eE][nN][cC](?:[oO][dD][eE][dD][cC][oO][mM][mM][aA][nN][dD])?)\s+['\"]?([A-Za-z0-9+/=]{24,4096})['\"]?"
)
LONG_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
CHARCODE_CHAIN_RE = re.compile(r"(?:String\.fromCharCode|Chr\(|\[char\]\s*\d+)", re.IGNORECASE)
TICK_OBFUSCATION_RE = re.compile(r"(?:`[A-Za-z]){4,}")

SCRIPT_RULES: list[dict[str, Any]] = [
    {
        "id": "SCRIPT_PS_DOWNLOAD_EXEC",
        "title": "PowerShell remote download-and-execute cradle",
        "category": "script_threat",
        "severity": RiskLevel.CRITICAL,
        "score": 80,
        "mitre": ["T1059.001", "T1105"],
        "pattern": re.compile(
            r"(?:Invoke-Expression|\biex\b)[^\r\n]{0,200}(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|WebClient|iwr\b|irm\b)"
            r"|(?:DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|WebClient)[^\r\n]{0,200}(?:Invoke-Expression|\biex\b)",
            re.IGNORECASE,
        ),
        "description": "Script fetches remote content over the network and immediately executes it in memory via PowerShell.",
    },
    {
        "id": "SCRIPT_AMSI_BYPASS",
        "title": "AMSI (Antimalware Scan Interface) bypass attempt",
        "category": "script_threat",
        "severity": RiskLevel.CRITICAL,
        "score": 88,
        "mitre": ["T1562.001"],
        "pattern": re.compile(r"amsiInitFailed|AmsiUtils[^\r\n]{0,120}SetValue|AmsiScanBuffer[^\r\n]{0,160}VirtualProtect", re.IGNORECASE),
        "description": "Script attempts to disable or patch Windows AMSI to evade script inspection.",
    },
    {
        "id": "SCRIPT_DEFENDER_DISABLE",
        "title": "Windows Defender tampering or exclusion injection",
        "category": "script_threat",
        "severity": RiskLevel.CRITICAL,
        "score": 85,
        "mitre": ["T1562.001"],
        "pattern": re.compile(
            r"Set-MpPreference[^\r\n]{0,160}Disable(?:Realtime|Behavior|IOAV|ScriptScanning)Monitoring"
            r"|Add-MpPreference[^\r\n]{0,160}-Exclusion(?:Path|Process|Extension)",
            re.IGNORECASE,
        ),
        "description": "Script modifies Windows Defender settings to disable protection or add stealth exclusions.",
    },
    {
        "id": "SCRIPT_SHADOW_COPY_WIPE",
        "title": "Volume Shadow Copy deletion / recovery inhibition",
        "category": "script_threat",
        "severity": RiskLevel.CRITICAL,
        "score": 90,
        "mitre": ["T1490"],
        "pattern": re.compile(
            r"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete"
            r"|bcdedit(?:\.exe)?\s+/set\s+\{default\}\s+recoveryenabled\s+no|wbadmin\s+delete\s+catalog",
            re.IGNORECASE,
        ),
        "description": "Script destroys Windows backups/shadow copies or disables boot recovery — a classic ransomware indicator.",
    },
    {
        "id": "SCRIPT_LOLBIN_NETWORK",
        "title": "Suspicious LOLBin remote payload download / execution",
        "category": "script_threat",
        "severity": RiskLevel.HIGH,
        "score": 72,
        "mitre": ["T1218", "T1105"],
        "pattern": re.compile(
            r"certutil(?:\.exe)?\s+[^\r\n]{0,80}(?:-urlcache|-decode)"
            r"|mshta(?:\.exe)?\s+[^\r\n]{0,40}https?://"
            r"|regsvr32(?:\.exe)?\s+[^\r\n]{0,80}/i:https?://"
            r"|bitsadmin(?:\.exe)?\s+[^\r\n]{0,80}/transfer\s+",
            re.IGNORECASE,
        ),
        "description": "Script abuses native signed Windows binaries (LOLBins) to download or execute external payloads.",
    },
    {
        "id": "SCRIPT_CURL_PIPE_SHELL",
        "title": "Remote script piped directly into shell interpreter",
        "category": "script_threat",
        "severity": RiskLevel.HIGH,
        "score": 65,
        "mitre": ["T1059.004", "T1105"],
        "pattern": re.compile(r"(?:curl|wget)\s+[^\r\n|]{5,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b", re.IGNORECASE),
        "description": "Downloads remote content and pipes it directly into a shell without integrity verification.",
    },
    {
        "id": "SCRIPT_HIDDEN_PS_EXEC",
        "title": "Hidden-window ExecutionPolicy-bypass PowerShell launch",
        "category": "script_obfuscation",
        "severity": RiskLevel.MEDIUM,
        "score": 38,
        "mitre": ["T1059.001"],
        "pattern": re.compile(
            r"powershell(?:\.exe)?[^\r\n]{0,160}(?:-w(?:indowstyle)?\s+(?:hidden|1))[^\r\n]{0,160}(?:-ep|-exec(?:utionpolicy)?)\s+bypass"
            r"|powershell(?:\.exe)?[^\r\n]{0,160}(?:-ep|-exec(?:utionpolicy)?)\s+bypass[^\r\n]{0,160}(?:-w(?:indowstyle)?\s+(?:hidden|1))",
            re.IGNORECASE,
        ),
        "description": "Launches PowerShell silently in a hidden window while bypassing execution policy restrictions.",
    },
    {
        "id": "SCRIPT_PERSISTENCE_REG_RUN",
        "title": "Registry Run-key or Scheduled Task persistence mechanism",
        "category": "script_threat",
        "severity": RiskLevel.MEDIUM,
        "score": 34,
        "mitre": ["T1547.001", "T1053.005"],
        "pattern": re.compile(
            r"(?:reg(?:\.exe)?\s+add|Set-ItemProperty|New-ItemProperty)[^\r\n]{0,200}\\CurrentVersion\\Run"
            r"|schtasks(?:\.exe)?\s+/create\s+[^\r\n]{0,200}/tr\s+",
            re.IGNORECASE,
        ),
        "description": "Script establishes startup persistence via Windows Registry Run keys or Scheduled Tasks.",
    },
    {
        "id": "SCRIPT_PYTHON_EVAL_DECODE",
        "title": "Python obfuscated dynamic code execution (exec/eval + decode)",
        "category": "script_obfuscation",
        "severity": RiskLevel.HIGH,
        "score": 68,
        "mitre": ["T1059.006", "T1027"],
        "pattern": re.compile(
            r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\()?\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|marshal\.loads)",
            re.IGNORECASE,
        ),
        "description": "Python script dynamically decodes or decompresses an obfuscated payload directly into exec()/eval().",
    },
    {
        "id": "SCRIPT_CREDENTIAL_HARVEST_EXFIL",
        "title": "Browser credential/token harvesting with webhook exfiltration",
        "category": "script_threat",
        "severity": RiskLevel.CRITICAL,
        "score": 85,
        "mitre": ["T1555.003", "T1567"],
        "pattern": re.compile(
            r"(?:Login Data|Local State|discord\\Local Storage|AppData\\Roaming\\Exodus|MetaMask)[\s\S]{0,1200}(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot)"
            r"|(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot)[\s\S]{0,1200}(?:Login Data|Local State|leveldb|MetaMask)",
            re.IGNORECASE,
        ),
        "description": "Script targets browser credential databases or crypto wallets alongside Discord/Telegram exfiltration endpoints.",
    },
    {
        "id": "SCRIPT_WEBSHELL_PRIMITIVE",
        "title": "Server-side webshell execution primitive",
        "category": "script_threat",
        "severity": RiskLevel.CRITICAL,
        "score": 88,
        "mitre": ["T1505.003"],
        "pattern": re.compile(
            r"\b(?:eval|assert|system|passthru|shell_exec|popen|proc_open)\s*\(\s*(?:\$_(?:POST|GET|REQUEST|COOKIE)|base64_decode\s*\(\s*\$_)"
            r"|Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter",
            re.IGNORECASE,
        ),
        "description": "Passes untrusted HTTP request parameters directly into server-side command or code execution.",
    },
    {
        "id": "SCRIPT_VBS_WSHELL_EXEC",
        "title": "VBScript/JScript WScript.Shell execution of command interpreter",
        "category": "script_threat",
        "severity": RiskLevel.HIGH,
        "score": 60,
        "mitre": ["T1059.005"],
        "pattern": re.compile(
            r"CreateObject\s*\(\s*[\"']WScript\.Shell[\"']\s*\)[\s\S]{0,300}\.(?:Run|Exec)\s*\([^\r\n]{0,200}(?:powershell|cmd\.exe|mshta|certutil|http)",
            re.IGNORECASE,
        ),
        "description": "Script instantiates WScript.Shell to invoke PowerShell, cmd.exe, or a LOLBin downloader.",
    },
    {
        "id": "SCRIPT_HTA_MALICIOUS_DROPPER",
        "title": "Weaponized HTML Application (.hta) script execution dropper",
        "category": "script_threat",
        "severity": RiskLevel.CRITICAL,
        "score": 82,
        "mitre": ["T1218.005", "T1059"],
        "pattern": re.compile(
            r"<hta:application[\s\S]{0,4000}(?:WScript\.Shell|ActiveXObject|CreateObject\s*\(|powershell|cmd\.exe|mshta|XMLHTTP)",
            re.IGNORECASE,
        ),
        "description": "HTML Application (.hta) embeds ActiveX/WScript or shell execution — a primary phishing dropper format.",
    },
    {
        "id": "SCRIPT_HTML_SVG_SMUGGLING",
        "title": "HTML/SVG Smuggling payload delivery (atob + Blob/Uint8Array auto-download)",
        "category": "script_threat",
        "severity": RiskLevel.HIGH,
        "score": 74,
        "mitre": ["T1027.006"],
        "pattern": re.compile(
            r"(?:<svg|<html|<!doctype\s+html)[\s\S]{0,6000}(?:atob\s*\(|fromCharCode)[\s\S]{0,3000}(?:new\s+Blob\s*\(|Uint8Array|createObjectURL|msSaveOrOpenBlob)",
            re.IGNORECASE,
        ),
        "description": "HTML or SVG file decodes an embedded payload in JavaScript and synthesizes a local Blob/file download to bypass email/proxy gateways.",
    },
    {
        "id": "SCRIPT_CLICKFIX_LOLBIN_CHAIN",
        "title": "ClickFix / multi-stage LOLBin remote execution chain",
        "category": "script_threat",
        "severity": RiskLevel.HIGH,
        "score": 70,
        "mitre": ["T1204.004", "T1218"],
        "pattern": re.compile(
            r"(?:cmd(?:\.exe)?\s+/[ck]\s+[^\r\n]{0,160}(?:curl|mshta|certutil|bitsadmin|powershell)[^\r\n]{0,160}https?://)"
            r"|(?:conhost(?:\.exe)?\s+--headless\s+[^\r\n]{0,120}(?:powershell|cmd|mshta))",
            re.IGNORECASE,
        ),
        "description": "Matches modern ClickFix / headless-console LOLBin remote download-and-execute chains.",
    },
]

_BAT_SET_RE = re.compile(r'^\s*@?set\s+"?([A-Za-z0-9_]+)=([^"\r\n]*)"?\s*$', re.IGNORECASE)
_BAT_SLICE_RE = re.compile(r"%([A-Za-z0-9_]+):~(-?\d+)(?:,(-?\d+))?%")
_BAT_VAR_RE = re.compile(r"%([A-Za-z0-9_]+)%")


def _deobfuscate_batch(text: str) -> tuple[str, bool, dict[str, int]]:
    """Passively de-obfuscate Windows .bat/.cmd caret escaping and %var:~i,n% slicing."""
    env: dict[str, str] = {}
    slice_subs = 0
    caret_strips = 0
    empty_var_strips = 0
    out_lines: list[str] = []

    for raw_line in text.splitlines()[:1500]:
        # Strip inline carets outside comments (`rem`)
        stripped = raw_line.lstrip()
        if stripped.lower().startswith(("rem ", "::")):
            continue
        # Count caret obfuscation like p^o^w^e^r^s^h^e^l^l
        c_hits = len(re.findall(r"[A-Za-z]\^[A-Za-z]", raw_line))
        caret_strips += c_hits
        line = re.sub(r"\^([A-Za-z0-9_./:-])", r"\1", raw_line)

        # Expand %var:~start,len%
        def _repl_slice(m: re.Match[str]) -> str:
            nonlocal slice_subs
            vname = m.group(1).lower()
            if vname not in env:
                return m.group(0)
            val = env[vname]
            start = int(m.group(2))
            length = int(m.group(3)) if m.group(3) is not None else None
            slice_subs += 1
            if length is None:
                return val[start:]
            if length >= 0:
                return val[start : start + length]
            return val[start:length]

        line = _BAT_SLICE_RE.sub(_repl_slice, line)

        # Expand known %var% and strip undefined stealth vars like p%junk%o%junk%wershell
        def _repl_var(m: re.Match[str]) -> str:
            nonlocal empty_var_strips, slice_subs
            vname = m.group(1).lower()
            if vname in env:
                slice_subs += 1
                return env[vname]
            # Preserve standard Windows environment variables
            if vname in {
                "path", "temp", "tmp", "appdata", "localappdata", "userprofile",
                "systemroot", "windir", "comspec", "programfiles", "programdata",
                "computername", "username", "cd", "errorlevel", "date", "time", "random",
            }:
                return m.group(0)
            empty_var_strips += 1
            return ""

        line = _BAT_VAR_RE.sub(_repl_var, line)

        # Capture set assignments (including chained `set a=x&set b=y` on one line)
        if re.match(r"^\s*@?set\s+", line, re.IGNORECASE):
            for seg in re.split(r"&(?=\s*@?set\s+)", line, flags=re.IGNORECASE):
                sm = _BAT_SET_RE.match(seg)
                if sm and len(env) < 256:
                    env[sm.group(1).lower()] = sm.group(2)
        out_lines.append(line)

    normalized = "\n".join(out_lines)
    stats = {
        "caret_strips": caret_strips,
        "var_slice_expansions": slice_subs,
        "undefined_var_strips": empty_var_strips,
    }
    was_obfuscated = caret_strips >= 4 or slice_subs >= 4 or empty_var_strips >= 4
    return normalized, was_obfuscated, stats


def _try_decode_ps_b64(b64_token: str) -> str:
    """Passively decode PowerShell -EncodedCommand (UTF-16LE or UTF-8 Base64) for static inspection."""
    try:
        pad = "=" * ((4 - len(b64_token) % 4) % 4)
        raw = base64.b64decode(b64_token + pad, validate=False)
        if not raw:
            return ""
        # PowerShell -EncodedCommand uses UTF-16LE
        if len(raw) >= 4 and raw[1::2].count(0) >= len(raw) // 4:
            return raw.decode("utf-16le", errors="ignore")
        return raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def analyze_script(raw_bytes: bytes, extension: str) -> tuple[list[Finding], dict[str, Any]]:
    """Run deep static heuristic & deobfuscation analysis on script files."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}

    if not raw_bytes:
        return findings, meta

    bounded = raw_bytes[: SafetyLimits.MAX_SCRIPT_BYTES]
    if bounded.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = bounded.decode("utf-16", errors="ignore")
    else:
        text = bounded.decode("utf-8", errors="ignore")

    lines = text.splitlines()
    meta["line_count"] = len(lines)
    meta["max_line_length"] = max((len(ln) for ln in lines), default=0)
    ent = shannon_entropy(bounded)
    meta["script_entropy"] = ent

    # 1. Decode any PowerShell -EncodedCommand payloads passively & append to inspection buffer
    decoded_payloads: list[str] = []
    for m in PS_ENCODED_CMD_RE.finditer(text):
        b64_tok = m.group(1)
        decoded = _try_decode_ps_b64(b64_tok)
        if decoded:
            decoded_payloads.append(decoded[:500])

    if decoded_payloads:
        meta["decoded_ps_commands"] = decoded_payloads[:5]
        findings.append(
            Finding(
                rule_id="SCRIPT_PS_ENCODED_COMMAND",
                engine="script",
                category="script_obfuscation",
                title=f"PowerShell Base64 -EncodedCommand payload ({len(decoded_payloads)} block(s))",
                description="Script uses PowerShell Base64 -EncodedCommand to conceal command-line arguments.",
                severity=RiskLevel.HIGH,
                score_delta=45,
                mitre_attack=["T1059.001", "T1027"],
                evidence={"decoded_preview": decoded_payloads[0][:240]},
            )
        )

    # 1B. Passive Windows Batch (.bat/.cmd) caret & %var:~i,n% slicing de-obfuscation
    bat_normalized = ""
    if extension.lower() in (".bat", ".cmd"):
        norm_bat, bat_obf, bat_stats = _deobfuscate_batch(text)
        if bat_obf:
            bat_normalized = norm_bat
            meta["bat_deobfuscation"] = bat_stats
            meta["deobfuscated_preview"] = norm_bat[:500]
            # Also decode any newly revealed PowerShell -EncodedCommand inside de-obfuscated batch
            for m in PS_ENCODED_CMD_RE.finditer(norm_bat):
                dec_ps = _try_decode_ps_b64(m.group(1))
                if dec_ps and dec_ps[:500] not in decoded_payloads:
                    decoded_payloads.append(dec_ps[:500])
            if re.search(r"(?:powershell|cmd\.exe|mshta|certutil|bitsadmin|curl|http://|https://|vssadmin)", norm_bat, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="SCRIPT_BAT_OBFUSCATION",
                        engine="script",
                        category="script_obfuscation",
                        title="Obfuscated Windows Batch (.bat/.cmd) commands statically de-obfuscated",
                        description=(
                            "Batch script used caret escaping, variable slicing (%var:~i,n%), or dummy variable "
                            "insertion to conceal shell/LOLBin commands or URLs."
                        ),
                        severity=RiskLevel.HIGH,
                        score_delta=54,
                        mitre_attack=["T1027", "T1059.003"],
                        evidence={**bat_stats, "deobfuscated_preview": norm_bat[:240]},
                    )
                )

    extra_parts = []
    if decoded_payloads:
        extra_parts.extend(decoded_payloads)
    if bat_normalized:
        extra_parts.append(bat_normalized)
    if extra_parts:
        meta["deobfuscated_text"] = "\n".join(extra_parts)[:32768]
    inspection_text = text + ("\n" + "\n".join(extra_parts) if extra_parts else "")

    # 2. Pattern-based threat rules
    for rule in SCRIPT_RULES:
        m = rule["pattern"].search(inspection_text)
        if m:
            snippet = m.group(0).strip().replace("\r", " ").replace("\n", " ")[:180]
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    engine="script",
                    category=rule["category"],
                    title=rule["title"],
                    description=rule["description"],
                    severity=rule["severity"],
                    score_delta=rule["score"],
                    mitre_attack=rule["mitre"],
                    evidence={"matched_snippet": snippet},
                )
            )

    # 3. Obfuscation heuristics (skip minified frontend JS false positives where possible)
    is_minified_js = extension.lower() == ".js" and meta["line_count"] <= 5 and len(text) > 8000
    tick_hits = TICK_OBFUSCATION_RE.findall(text)
    if len(tick_hits) >= 2:
        findings.append(
            Finding(
                rule_id="SCRIPT_TICK_OBFUSCATION",
                engine="script",
                category="script_obfuscation",
                title="PowerShell backtick obfuscation detected",
                description="Repeated inline backtick escapes used to break static keyword signatures (e.g., I`n`v`o`k`e).",
                severity=RiskLevel.MEDIUM,
                score_delta=35,
                mitre_attack=["T1027"],
                evidence={"samples": tick_hits[:5]},
            )
        )

    charcode_hits = CHARCODE_CHAIN_RE.findall(text)
    if len(charcode_hits) >= 8 and not is_minified_js:
        findings.append(
            Finding(
                rule_id="SCRIPT_CHARCODE_OBFUSCATION",
                engine="script",
                category="script_obfuscation",
                title=f"Heavy character-code string construction ({len(charcode_hits)} calls)",
                description="Script reconstructs strings dynamically from numeric character codes to evade signature inspection.",
                severity=RiskLevel.MEDIUM,
                score_delta=30,
                mitre_attack=["T1027"],
                evidence={"charcode_call_count": len(charcode_hits)},
            )
        )

    long_b64 = LONG_BASE64_RE.findall(text)
    if long_b64 and not is_minified_js:
        longest = max(len(x) for x in long_b64)
        if longest >= 400 and ("frombase64" in text.lower() or "b64decode" in text.lower() or "base64_decode" in text.lower() or "atob(" in text.lower()):
            findings.append(
                Finding(
                    rule_id="SCRIPT_EMBEDDED_BASE64_BLOB",
                    engine="script",
                    category="script_obfuscation",
                    title=f"Large Base64-encoded blob ({longest} chars) paired with decoder",
                    description="Script embeds a substantial Base64 payload alongside decoding logic.",
                    severity=RiskLevel.MEDIUM,
                    score_delta=32,
                    mitre_attack=["T1027"],
                    evidence={"longest_blob_chars": longest, "blob_count": len(long_b64)},
                )
            )

    return findings, meta
