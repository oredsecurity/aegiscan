"""Static analyzers for Office documents (OLE2/OOXML), PDFs, Windows Shortcuts (.lnk), and Windows Installers (.msi).

100% passive binary/XML parsing — never opens documents in Office, never renders PDFs,
never resolves or executes .lnk targets, and never runs msiexec.
"""

from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from ..config import SafetyLimits
from ..models import Finding, RiskLevel
from ..safety import defang_url

# ── PDF Static Analysis ────────────────────────────────────────────────────

PDF_HEX_NAME_RE = re.compile(rb"/[A-Za-z0-9]*#[0-9A-Fa-f]{2}[A-Za-z0-9#]*")

PDF_INDICATORS: list[tuple[str, bytes, RiskLevel, int, str, list[str]]] = [
    ("PDF_JAVASCRIPT", b"/JavaScript", RiskLevel.MEDIUM, 30, "PDF contains /JavaScript action block", ["T1204.002"]),
    ("PDF_JS_SHORT", b"/JS", RiskLevel.LOW, 18, "PDF contains /JS script reference", ["T1204.002"]),
    ("PDF_OPEN_ACTION", b"/OpenAction", RiskLevel.LOW, 15, "PDF defines an automatic /OpenAction trigger", ["T1204.002"]),
    ("PDF_ADDITIONAL_ACTION", b"/AA", RiskLevel.LOW, 12, "PDF defines /AA (Additional Actions) trigger", ["T1204.002"]),
    ("PDF_LAUNCH_ACTION", b"/Launch", RiskLevel.HIGH, 55, "PDF contains a /Launch action capable of launching local programs", ["T1204.002"]),
    ("PDF_EMBEDDED_FILE", b"/EmbeddedFile", RiskLevel.MEDIUM, 25, "PDF embeds an attached file stream (/EmbeddedFile)", ["T1027.009"]),
    ("PDF_RICH_MEDIA", b"/RichMedia", RiskLevel.MEDIUM, 28, "PDF contains /RichMedia active content", ["T1204.002"]),
    ("PDF_XFA_FORM", b"/XFA", RiskLevel.LOW, 14, "PDF contains dynamic XML Forms Architecture (/XFA)", ["T1204.002"]),
]


def _decode_pdf_hex_name(raw_name: bytes) -> str:
    def _repl(m: re.Match[bytes]) -> bytes:
        return bytes([int(m.group(1), 16)])

    decoded = re.sub(rb"#([0-9A-Fa-f]{2})", _repl, raw_name)
    return decoded.decode("ascii", errors="ignore")


def analyze_pdf(file_path: Path, raw_bytes: bytes | None = None) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    meta: dict[str, Any] = {}

    data = raw_bytes if raw_bytes is not None else file_path.read_bytes()[: SafetyLimits.MAX_PDF_BYTES]
    data = data[: SafetyLimits.MAX_PDF_BYTES]

    # Normalize hex-obfuscated PDF keywords like /J#61vaScript -> /JavaScript
    hex_names = PDF_HEX_NAME_RE.findall(data)
    obfuscated_sensitive: list[str] = []
    normalized_additions = bytearray()
    for hn in hex_names[:100]:
        dec = _decode_pdf_hex_name(hn)
        if dec in {"/JavaScript", "/JS", "/OpenAction", "/Launch", "/EmbeddedFile", "/AA", "/URI"}:
            obfuscated_sensitive.append(f"{hn.decode('ascii', errors='ignore')} -> {dec}")
            normalized_additions.extend(dec.encode("ascii") + b" ")

    if obfuscated_sensitive:
        findings.append(
            Finding(
                rule_id="PDF_OBFUSCATED_KEYWORDS",
                engine="document",
                category="document_pdf",
                title="Hex-obfuscated dangerous PDF keywords detected",
                description="PDF hides active-content keywords using PDF hex-escape encoding to evade simple scanners.",
                severity=RiskLevel.HIGH,
                score_delta=45,
                mitre_attack=["T1027"],
                evidence={"obfuscated_keywords": obfuscated_sensitive[:10]},
            )
        )

    scan_buf = data + b"\n" + bytes(normalized_additions)
    found_tags: set[str] = set()
    for rule_id, token, sev, score, title, mitre in PDF_INDICATORS:
        # Match token followed by PDF delimiter/whitespace to avoid random binary false hits
        if re.search(re.escape(token) + rb"(?=[\s/\[\(<>\{\}])", scan_buf):
            found_tags.add(token.decode("ascii"))
            findings.append(
                Finding(
                    rule_id=rule_id,
                    engine="document",
                    category="document_pdf",
                    title=title,
                    description=f"Static PDF inspection detected {token.decode('ascii')} structure.",
                    severity=sev,
                    score_delta=score,
                    mitre_attack=mitre,
                    evidence={"pdf_keyword": token.decode("ascii")},
                )
            )

    # High-signal combo: Auto-run + JavaScript
    if ({"/OpenAction", "/AA"} & found_tags) and ({"/JavaScript", "/JS"} & found_tags):
        findings.append(
            Finding(
                rule_id="PDF_AUTORUN_JS_COMBO",
                engine="document",
                category="document_pdf",
                title="PDF auto-executes embedded JavaScript on open",
                description="Document combines an automatic open trigger (/OpenAction or /AA) with JavaScript execution.",
                severity=RiskLevel.HIGH,
                score_delta=55,
                mitre_attack=["T1204.002"],
                evidence={"tags": sorted(found_tags)},
            )
        )

    meta["pdf_tags"] = sorted(found_tags)
    return findings, meta


# ── Office Document Static Analysis (OLE2 + OOXML via oletools) ────────────

EXTERNAL_REL_RE = re.compile(
    r'Target\s*=\s*"([^"]+)"[^>]*TargetMode\s*=\s*"External"|TargetMode\s*=\s*"External"[^>]*Target\s*=\s*"([^"]+)"',
    re.IGNORECASE,
)


def analyze_office_document(file_path: Path, magic_type: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    meta: dict[str, Any] = {"has_vba_macros": False}

    # 1. OOXML External Template Injection & DDE inspection (for ZIP-based Office docs)
    if magic_type == "application/ooxml":
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = zf.namelist()[:300]
                meta["ooxml_entries"] = len(names)
                external_targets: list[str] = []
                for name in names:
                    low = name.lower()
                    if low.endswith(".rels") and ("settings" in low or "document" in low or "oleobject" in low):
                        try:
                            info = zf.getinfo(name)
                            if info.file_size <= 1024 * 1024:
                                xml_text = zf.read(name).decode("utf-8", errors="ignore")
                                for m in EXTERNAL_REL_RE.finditer(xml_text):
                                    target = (m.group(1) or m.group(2) or "").strip()
                                    if target and (
                                        target.lower().startswith(("http://", "https://", "ftp://", "\\\\", "mhtml:", "ms-msdt:"))
                                    ):
                                        # Ignore standard hyperlink rels; flag attachedTemplate / oleObject / frame
                                        if any(k in xml_text.lower() for k in ("attachedtemplate", "oleobject", "frame", "subdocument")) or "ms-msdt:" in target.lower():
                                            external_targets.append(defang_url(target))
                        except Exception:
                            continue
                    elif low.endswith("document.xml"):
                        try:
                            info = zf.getinfo(name)
                            if info.file_size <= 4 * 1024 * 1024:
                                doc_xml = zf.read(name).decode("utf-8", errors="ignore")
                                if "DDEAUTO" in doc_xml.upper() or "MS-MSDT:" in doc_xml.upper():
                                    findings.append(
                                        Finding(
                                            rule_id="OFFICE_DDE_OR_MSDT",
                                            engine="document",
                                            category="document_macro",
                                            title="Office XML contains DDEAUTO or ms-msdt exploit payload",
                                            description="Document XML contains DDE command execution or Follina (ms-msdt) URI scheme indicators.",
                                            severity=RiskLevel.CRITICAL,
                                            score_delta=80,
                                            mitre_attack=["T1559.002", "T1203"],
                                            evidence={"xml_part": name},
                                        )
                                    )
                        except Exception:
                            continue

                if external_targets:
                    meta["external_template_targets"] = external_targets[:10]
                    findings.append(
                        Finding(
                            rule_id="OFFICE_EXTERNAL_TEMPLATE_INJECTION",
                            engine="document",
                            category="document_macro",
                            title="Office OOXML remote template / OLE external relationship detected",
                            description=(
                                "Document references an external remote template or OLE object over HTTP/SMB/ms-msdt — "
                                "a high-confidence phishing/Follina delivery technique."
                            ),
                            severity=RiskLevel.HIGH,
                            score_delta=72,
                            mitre_attack=["T1221"],
                            evidence={"targets_defanged": external_targets[:10]},
                        )
                    )
        except Exception:
            pass

    # 2. VBA Macro static inspection via oletools (strictly passive)
    try:
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from oletools.olevba import VBA_Parser

        vba = VBA_Parser(str(file_path))
        try:
            if vba.detect_vba_macros():
                meta["has_vba_macros"] = True
                analysis = vba.analyze_macros()
                autoexec_hits: list[str] = []
                suspicious_hits: list[str] = []
                iocs_hits: list[str] = []
                for kw_type, keyword, desc in analysis:
                    if kw_type == "AutoExec":
                        autoexec_hits.append(str(keyword))
                    elif kw_type == "Suspicious":
                        suspicious_hits.append(f"{keyword} ({desc})")
                    elif kw_type == "IOC":
                        iocs_hits.append(str(keyword))

                meta["vba_autoexec"] = autoexec_hits[:10]
                meta["vba_suspicious"] = suspicious_hits[:15]

                if autoexec_hits and suspicious_hits:
                    findings.append(
                        Finding(
                            rule_id="OFFICE_VBA_AUTOEXEC_SUSPICIOUS",
                            engine="document",
                            category="document_macro",
                            title="Malicious-pattern VBA macro (AutoExec + Suspicious execution APIs)",
                            description=(
                                f"Document contains VBA macros that auto-trigger ({', '.join(autoexec_hits[:4])}) "
                                f"and invoke suspicious execution/obfuscation APIs ({len(suspicious_hits)} indicators)."
                            ),
                            severity=RiskLevel.CRITICAL,
                            score_delta=80,
                            mitre_attack=["T1204.002", "T1059.005"],
                            evidence={
                                "autoexec": autoexec_hits[:8],
                                "suspicious": suspicious_hits[:10],
                            },
                        )
                    )
                elif suspicious_hits:
                    findings.append(
                        Finding(
                            rule_id="OFFICE_VBA_SUSPICIOUS",
                            engine="document",
                            category="document_macro",
                            title=f"Office document contains VBA macros with {len(suspicious_hits)} suspicious API(s)",
                            description="VBA macro references shell execution, download, or obfuscation primitives.",
                            severity=RiskLevel.HIGH,
                            score_delta=58,
                            mitre_attack=["T1059.005"],
                            evidence={"suspicious": suspicious_hits[:10]},
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            rule_id="OFFICE_VBA_PRESENT",
                            engine="document",
                            category="document_macro",
                            title="Office document contains VBA macros",
                            description="Document embeds VBA macro code (verify origin before enabling macros).",
                            severity=RiskLevel.LOW,
                            score_delta=18,
                            mitre_attack=["T1204.002"],
                            evidence={"autoexec": autoexec_hits[:5]},
                        )
                    )
        finally:
            vba.close()
    except Exception as exc:
        meta["oletools_note"] = str(exc)[:120]

    return findings, meta


# ── Windows Shell Link (.lnk) Binary Parser (MS-SHLLINK Spec) ──────────────

LNK_SUSPICIOUS_TARGET_RE = re.compile(
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|"
    r"cscript(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|"
    r"curl(?:\.exe)?|forfiles(?:\.exe)?|msiexec(?:\.exe)?)\b",
    re.IGNORECASE,
)

LNK_MALICIOUS_ARG_RE = re.compile(
    r"(?:-enc(?:odedcommand)?|-w(?:indowstyle)?\s+hidden|-ep\s+bypass|http://|https://|\\\\[0-9a-zA-Z._-]+\\|"
    r"Invoke-Expression|\biex\b|DownloadString|frombase64|mshta\s+http|certutil\s+.*-urlcache)",
    re.IGNORECASE,
)


def _read_lnk_string_data(data: bytes, offset: int, is_unicode: bool) -> tuple[str, int]:
    if offset + 2 > len(data):
        return "", offset
    count = struct.unpack_from("<H", data, offset)[0]
    offset += 2
    byte_len = count * 2 if is_unicode else count
    if offset + byte_len > len(data):
        return "", len(data)
    raw = data[offset : offset + byte_len]
    offset += byte_len
    try:
        text = raw.decode("utf-16le" if is_unicode else "cp1252", errors="ignore")
    except Exception:
        text = ""
    return text, offset


def analyze_lnk(file_path: Path, raw_bytes: bytes | None = None) -> tuple[list[Finding], dict[str, Any]]:
    """Parse binary Windows .lnk Shell Link structures per MS-SHLLINK specification."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}

    data = raw_bytes if raw_bytes is not None else file_path.read_bytes()[: SafetyLimits.MAX_LNK_BYTES]
    if len(data) < 76 or data[:4] != b"\x4c\x00\x00\x00":
        return findings, meta

    link_flags = struct.unpack_from("<I", data, 0x14)[0]
    show_command = struct.unpack_from("<I", data, 0x3C)[0]
    has_idlist = bool(link_flags & 0x01)
    has_link_info = bool(link_flags & 0x02)
    has_name = bool(link_flags & 0x04)
    has_rel_path = bool(link_flags & 0x08)
    has_working_dir = bool(link_flags & 0x10)
    has_arguments = bool(link_flags & 0x20)
    has_icon = bool(link_flags & 0x40)
    is_unicode = bool(link_flags & 0x80)

    offset = 76
    if has_idlist and offset + 2 <= len(data):
        idlist_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + idlist_size

    if has_link_info and offset + 4 <= len(data):
        link_info_size = struct.unpack_from("<I", data, offset)[0]
        # Extract printable paths from LinkInfo block safely
        li_blob = data[offset : min(len(data), offset + link_info_size)]
        ascii_paths = re.findall(rb"[A-Za-z]:\\[\x20-\x7e]{3,200}|\\\\[A-Za-z0-9._-]+\\[\x20-\x7e]{2,200}", li_blob)
        if ascii_paths:
            meta["lnk_local_or_unc_paths"] = [p.decode("ascii", errors="ignore") for p in ascii_paths[:5]]
        offset += link_info_size

    str_fields: dict[str, str] = {}
    for flag, key in (
        (has_name, "description"),
        (has_rel_path, "relative_path"),
        (has_working_dir, "working_dir"),
        (has_arguments, "arguments"),
        (has_icon, "icon_location"),
    ):
        if flag and offset < len(data):
            val, offset = _read_lnk_string_data(data, offset, is_unicode)
            if val:
                str_fields[key] = val

    meta["lnk_fields"] = str_fields
    meta["lnk_show_minimized"] = show_command == 7

    # Combine parsed fields + fallback UTF-16/ASCII strings from the entire LNK
    combined = " ".join(
        list(str_fields.values()) + meta.get("lnk_local_or_unc_paths", [])
    )
    if not combined.strip():
        utf16_runs = re.findall(rb"(?:[\x20-\x7e]\x00){5,260}", data)
        combined = " ".join(r[::2].decode("ascii", errors="ignore") for r in utf16_runs[:20])

    target_match = LNK_SUSPICIOUS_TARGET_RE.search(combined)
    arg_match = LNK_MALICIOUS_ARG_RE.search(combined)
    args_text = str_fields.get("arguments", "")

    if target_match and arg_match:
        findings.append(
            Finding(
                rule_id="LNK_WEAPONIZED_LOLBIN_SHORTCUT",
                engine="document",
                category="shortcut_lnk",
                title=f"Weaponized Windows Shortcut (.lnk) invoking {target_match.group(0)} with suspicious payload",
                description=(
                    "Shortcut launches a script/LOLBin interpreter with obfuscated, hidden, or remote-download arguments — "
                    "a top-tier initial-access malware delivery mechanism."
                ),
                severity=RiskLevel.CRITICAL,
                score_delta=82,
                mitre_attack=["T1204.002", "T1547.009", "T1059"],
                evidence={
                    "interpreter": target_match.group(0),
                    "matched_argument": arg_match.group(0),
                    "arguments_preview": defang_url(args_text[:240]) if args_text else combined[:240],
                    "icon_location": str_fields.get("icon_location", ""),
                },
            )
        )
    elif target_match:
        findings.append(
            Finding(
                rule_id="LNK_SCRIPT_INTERPRETER_TARGET",
                engine="document",
                category="shortcut_lnk",
                title=f"Windows Shortcut (.lnk) invokes {target_match.group(0)}",
                description="Shortcut directly invokes a Windows command/script interpreter rather than a normal application.",
                severity=RiskLevel.MEDIUM,
                score_delta=38,
                mitre_attack=["T1204.002", "T1059"],
                evidence={
                    "interpreter": target_match.group(0),
                    "arguments_preview": args_text[:200],
                },
            )
        )

    # Suspicious padding trick: long runs of spaces/tabs in LNK arguments to hide payload off-screen in Properties dialog
    if len(args_text) >= 80 and (" " * 40 in args_text or "\t" * 10 in args_text):
        findings.append(
            Finding(
                rule_id="LNK_ARGUMENT_WHITESPACE_PADDING",
                engine="document",
                category="shortcut_lnk",
                title="Windows Shortcut (.lnk) uses whitespace padding to conceal arguments",
                description="Shortcut pads command-line arguments with excessive whitespace to hide malicious commands from the Windows Properties dialog.",
                severity=RiskLevel.HIGH,
                score_delta=55,
                mitre_attack=["T1027"],
                evidence={"arguments_length": len(args_text)},
            )
        )

    return findings, meta


# ── Windows Installer (.msi) OLE2 CustomAction Static Inspector ────────────

MSI_SUSPICIOUS_CMD_RE = re.compile(
    r"(?:powershell(?:\.exe)?[^\r\n]{0,160}(?:-enc|-w(?:indowstyle)?\s+hidden|-ep\s+bypass|iex|DownloadString|http))"
    r"|(?:mshta(?:\.exe)?\s+[^\r\n]{0,120}(?:https?://|javascript:|vbscript:))"
    r"|(?:certutil(?:\.exe)?\s+[^\r\n]{0,100}(?:-urlcache|-decode))"
    r"|(?:CreateObject\s*\(\s*[\"']WScript\.Shell[\"']\s*\))"
    r"|(?:cmd(?:\.exe)?\s+/[ck]\s+[^\r\n]{0,140}(?:curl|bitsadmin|powershell|mshta|https?://))",
    re.IGNORECASE,
)


def analyze_msi(file_path: Path, raw_bytes: bytes | None = None) -> tuple[list[Finding], dict[str, Any]]:
    """Passively inspect Windows Installer (.msi) OLE2 streams for malicious CustomActions & embedded scripts."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {"is_msi": True, "streams_count": 0}

    data = raw_bytes if raw_bytes is not None else file_path.read_bytes()[: 8 * 1024 * 1024]
    data = data[: 8 * 1024 * 1024]
    if not data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return findings, meta

    stream_names: list[str] = []
    has_custom_action = False
    try:
        import olefile

        if olefile.isOleFile(data):
            with olefile.OleFileIO(data) as ole:
                entries = ole.listdir(streams=True, storages=False)
                stream_names = ["/".join(e) for e in entries[:120]]
                meta["streams_count"] = len(entries)
                meta["streams_sample"] = stream_names[:25]
                if any("customaction" in s.lower() for s in stream_names):
                    has_custom_action = True
    except Exception as exc:
        meta["ole_note"] = str(exc)[:100]

    # Also check raw ASCII / UTF-16LE strings for CustomAction markers & weaponized commands
    ascii_text = data.decode("latin-1", errors="ignore")
    utf16_runs = re.findall(rb"(?:[\x20-\x7e]\x00){6,300}", data)
    utf16_text = "\n".join(r[::2].decode("ascii", errors="ignore") for r in utf16_runs[:250])
    combined = ascii_text + "\n" + utf16_text

    if not has_custom_action and "CustomAction" in combined:
        has_custom_action = True
    meta["has_custom_action"] = has_custom_action

    cmd_matches = [m.group(0).strip().replace("\r", " ").replace("\n", " ")[:180] for m in MSI_SUSPICIOUS_CMD_RE.finditer(combined)]
    unique_cmds = list(dict.fromkeys(cmd_matches))[:6]

    if unique_cmds and has_custom_action:
        findings.append(
            Finding(
                rule_id="MSI_MALICIOUS_CUSTOM_ACTION",
                engine="document",
                category="document_macro",
                title=f"Windows Installer (.msi) embeds suspicious CustomAction command(s) ({len(unique_cmds)})",
                description=(
                    "MSI package defines CustomAction table entries alongside weaponized PowerShell, "
                    "WScript.Shell, mshta, or LOLBin execution commands — common in trojanized MSI installers."
                ),
                severity=RiskLevel.CRITICAL,
                score_delta=82,
                mitre_attack=["T1218.007", "T1059"],
                evidence={"has_custom_action": True, "matched_commands": unique_cmds},
            )
        )
    elif unique_cmds:
        findings.append(
            Finding(
                rule_id="MSI_SUSPICIOUS_EMBEDDED_COMMAND",
                engine="document",
                category="document_macro",
                title="Windows Installer (.msi) embeds suspicious shell/LOLBin command strings",
                description="MSI binary contains obfuscated PowerShell, WScript.Shell, or remote LOLBin execution patterns.",
                severity=RiskLevel.HIGH,
                score_delta=62,
                mitre_attack=["T1218.007"],
                evidence={"matched_commands": unique_cmds},
            )
        )

    return findings, meta
