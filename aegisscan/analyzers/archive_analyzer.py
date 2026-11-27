"""Safe in-memory archive inspector with strict zip-bomb, path-traversal, and nesting defenses.

Never extracts untrusted archives to disk. Inspects member tables, flags zip bombs,
ZipSlip traversal attempts, password-protected executable archives, masquerading inner
files, and runs bounded in-memory YARA-X + static checks on high-risk inner members.
"""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Optional

from ..config import SafetyLimits
from ..magic_id import (
    DANGEROUS_DOUBLE_EXT_TAILS,
    BENIGN_DECOTY_EXTENSIONS,
    EXECUTABLE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    classify_magic,
)
from ..models import FileCategory, Finding, RiskLevel
from ..safety import detect_bidi_spoofing, has_path_traversal, sanitize_display_name
from .script_analyzer import analyze_script
from .yara_engine import scan_bytes_yara


def _inspect_member_name(member_name: str, findings: list[Finding]) -> tuple[bool, bool]:
    """Check an untrusted archive member name for traversal, RLO spoofing, double ext, or high-risk ext."""
    safe_name = sanitize_display_name(member_name)
    is_high_risk = False
    is_traversal = False

    if has_path_traversal(member_name):
        is_traversal = True
        findings.append(
            Finding(
                rule_id="ARCHIVE_PATH_TRAVERSAL",
                engine="archive",
                category="archive_threat",
                title="Archive member contains path traversal (ZipSlip) payload",
                description=f"Archive entry '{safe_name}' attempts directory traversal outside extraction root.",
                severity=RiskLevel.CRITICAL,
                score_delta=78,
                mitre_attack=["T1027"],
                evidence={"member_name": safe_name},
            )
        )

    base = member_name.replace("\\", "/").rsplit("/", 1)[-1]
    bidi = detect_bidi_spoofing(base)
    if bidi:
        is_high_risk = True
        findings.append(
            Finding(
                rule_id="ARCHIVE_MEMBER_RLO_SPOOF",
                engine="archive",
                category="masquerading",
                title="Archive contains Unicode RLO-spoofed filename",
                description=f"Archive entry '{safe_name}' uses hidden BiDi override characters to disguise its extension.",
                severity=RiskLevel.CRITICAL,
                score_delta=75,
                mitre_attack=["T1036.002"],
                evidence={"member_name": safe_name, "bidi": bidi},
            )
        )

    p = Path(base)
    suffixes = [s.lower() for s in p.suffixes]
    ext = suffixes[-1] if suffixes else ""
    if len(suffixes) >= 2 and suffixes[-1] in DANGEROUS_DOUBLE_EXT_TAILS and suffixes[-2] in BENIGN_DECOTY_EXTENSIONS:
        is_high_risk = True
        findings.append(
            Finding(
                rule_id="ARCHIVE_MEMBER_DOUBLE_EXT",
                engine="archive",
                category="masquerading",
                title=f"Archive contains double-extension file ({suffixes[-2]}{suffixes[-1]})",
                description=f"Archive entry '{safe_name}' uses a social-engineering double extension.",
                severity=RiskLevel.HIGH,
                score_delta=52,
                mitre_attack=["T1036.007"],
                evidence={"member_name": safe_name},
            )
        )

    if ext in EXECUTABLE_EXTENSIONS or ext in SCRIPT_EXTENSIONS or ext in {".lnk", ".hta", ".iso", ".img", ".vbs", ".ps1"}:
        is_high_risk = True

    return is_high_risk, is_traversal


def _inspect_zip_stream(
    zf: zipfile.ZipFile,
    yara_rules: Any,
    depth: int,
    findings: list[Finding],
    meta: dict[str, Any],
    total_budget: list[int],
) -> None:
    infos = zf.infolist()
    meta["archive_entry_count"] = meta.get("archive_entry_count", 0) + len(infos)

    if len(infos) > SafetyLimits.ARCHIVE_MAX_ENTRIES:
        meta["truncated_entries"] = True

    encrypted_high_risk: list[str] = []
    encrypted_any = False
    suspicious_members: list[str] = []

    for info in infos[: SafetyLimits.ARCHIVE_MAX_ENTRIES]:
        if info.is_dir():
            continue

        safe_name = sanitize_display_name(info.filename)
        comp_size = max(1, info.compress_size)
        uncomp_size = info.file_size
        ratio = uncomp_size / comp_size

        # Zip-bomb detection BEFORE decompressing a single byte
        if (
            uncomp_size >= SafetyLimits.ARCHIVE_RATIO_MIN_UNCOMPRESSED
            and ratio > SafetyLimits.ARCHIVE_MAX_COMPRESSION_RATIO
        ) or uncomp_size > 2 * 1024 * 1024 * 1024:
            findings.append(
                Finding(
                    rule_id="ARCHIVE_ZIP_BOMB",
                    engine="archive",
                    category="archive_threat",
                    title=f"Potential decompression / zip bomb detected ({ratio:.0f}:1 ratio)",
                    description=(
                        f"Archive member '{safe_name}' expands from {comp_size:,} bytes to {uncomp_size:,} bytes "
                        f"({ratio:.1f}x ratio). AegiScan safely refused decompression."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=70,
                    mitre_attack=["T1499.004"],
                    evidence={
                        "member_name": safe_name,
                        "compressed_bytes": comp_size,
                        "uncompressed_bytes": uncomp_size,
                        "ratio": round(ratio, 1),
                    },
                )
            )
            return

        is_high_risk, _ = _inspect_member_name(info.filename, findings)
        is_encrypted = bool(info.flag_bits & 0x1)
        if is_encrypted:
            encrypted_any = True
            if is_high_risk:
                encrypted_high_risk.append(safe_name)
            continue

        if is_high_risk:
            suspicious_members.append(safe_name)

        # Bounded in-memory deep inspection for small high-risk or nested archive entries
        ext = Path(info.filename).suffix.lower()
        should_extract_ram = (
            is_high_risk
            or ext in {".pdf", ".lnk", ".zip"}
            or uncomp_size <= 256 * 1024
        )
        if not should_extract_ram:
            continue
        if uncomp_size > SafetyLimits.ARCHIVE_MAX_ENTRY_UNCOMPRESSED or total_budget[0] <= 0:
            continue

        read_cap = min(uncomp_size, 4 * 1024 * 1024, total_budget[0])
        try:
            with zf.open(info, "r") as member_fh:
                data = member_fh.read(read_cap + 1)
            if len(data) > read_cap:
                # Actual decompressed stream exceeded declared size (forged header zip bomb!)
                findings.append(
                    Finding(
                        rule_id="ARCHIVE_FORGED_SIZE_BOMB",
                        engine="archive",
                        category="archive_threat",
                        title="Archive entry exceeded declared uncompressed size (evasion/bomb)",
                        description=f"Member '{safe_name}' yielded more bytes than declared in its ZIP header.",
                        severity=RiskLevel.HIGH,
                        score_delta=68,
                        mitre_attack=["T1027"],
                        evidence={"member_name": safe_name},
                    )
                )
                return
            total_budget[0] -= len(data)
        except Exception:
            continue

        if not data:
            continue

        # Check inner magic-byte masquerading
        inner_magic = classify_magic(data[:4096], ext)
        if inner_magic.category == FileCategory.EXECUTABLE and ext in BENIGN_DECOTY_EXTENSIONS:
            findings.append(
                Finding(
                    rule_id="ARCHIVE_INNER_EXECUTABLE_MASQUERADE",
                    engine="archive",
                    category="masquerading",
                    title=f"Archive contains executable disguised as '{ext}' ({safe_name})",
                    description=f"Inner file '{safe_name}' has {inner_magic.description} magic bytes despite extension '{ext}'.",
                    severity=RiskLevel.CRITICAL,
                    score_delta=75,
                    mitre_attack=["T1036.008"],
                    evidence={"member_name": safe_name, "magic_type": inner_magic.magic_type},
                )
            )

        # Run YARA-X on inner member bytes
        if yara_rules is not None:
            for yf in scan_bytes_yara(yara_rules, data, context_label=f"archive:{safe_name}"):
                findings.append(yf)

        # Run script analyzer on inner scripts
        if inner_magic.category == FileCategory.SCRIPT or ext in SCRIPT_EXTENSIONS:
            s_findings, _ = analyze_script(data, ext)
            for sf in s_findings:
                sf.title = f"{sf.title} [in {safe_name}]"
                sf.evidence["archive_member"] = safe_name
                findings.append(sf)

        # Nested ZIP inspection (bounded by ARCHIVE_MAX_DEPTH)
        if inner_magic.magic_type == "application/zip" and depth < SafetyLimits.ARCHIVE_MAX_DEPTH and len(data) <= 8 * 1024 * 1024:
            try:
                with zipfile.ZipFile(io.BytesIO(data), "r") as nested_zf:
                    _inspect_zip_stream(nested_zf, yara_rules, depth + 1, findings, meta, total_budget)
            except Exception:
                pass

    if encrypted_high_risk:
        findings.append(
            Finding(
                rule_id="ARCHIVE_ENCRYPTED_EXECUTABLE",
                engine="archive",
                category="archive_threat",
                title=f"Password-protected archive contains executable/script payload(s)",
                description=(
                    f"Encrypted archive conceals {len(encrypted_high_risk)} high-risk file(s) "
                    "(classic technique to bypass email gateways and static scanners)."
                ),
                severity=RiskLevel.HIGH,
                score_delta=55,
                mitre_attack=["T1027.009"],
                evidence={"encrypted_high_risk_members": encrypted_high_risk[:10]},
            )
        )
    elif encrypted_any:
        meta["encrypted_archive"] = True
        findings.append(
            Finding(
                rule_id="ARCHIVE_ENCRYPTED",
                engine="archive",
                category="archive_threat",
                title="Password-protected / encrypted archive (contents unverifiable statically)",
                description="Archive entries are encrypted and could not be statically inspected without the password.",
                severity=RiskLevel.INFO,
                score_delta=10,
                mitre_attack=["T1027"],
                evidence={"encrypted": True},
            )
        )

    if suspicious_members:
        meta["high_risk_members_sample"] = suspicious_members[:15]


def analyze_archive(
    file_path: Path,
    magic_type: str,
    yara_rules: Optional[Any] = None,
    max_archive_bytes: int = 150 * 1024 * 1024,
) -> tuple[list[Finding], dict[str, Any]]:
    """Safely inspect ZIP, JAR, APK, and TAR archives in memory."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}

    try:
        size = file_path.stat().st_size
    except OSError:
        return findings, meta

    if size > max_archive_bytes:
        meta["archive_skipped_size"] = True
        return findings, meta

    total_budget = [SafetyLimits.ARCHIVE_MAX_TOTAL_UNCOMPRESSED]

    if magic_type in ("application/zip", "application/java-archive"):
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                _inspect_zip_stream(zf, yara_rules, depth=1, findings=findings, meta=meta, total_budget=total_budget)
        except zipfile.BadZipFile as exc:
            meta["archive_error"] = f"BadZipFile: {exc}"
        except Exception as exc:
            meta["archive_error"] = str(exc)[:160]
    elif magic_type in ("application/x-tar", "application/gzip", "application/x-bzip2", "application/x-xz"):
        try:
            with tarfile.open(file_path, "r:*") as tf:
                members = tf.getmembers()[: SafetyLimits.ARCHIVE_MAX_ENTRIES]
                meta["archive_entry_count"] = len(members)
                for m in members:
                    if not m.isfile():
                        continue
                    is_hr, _ = _inspect_member_name(m.name, findings)
                    if is_hr and m.size <= 4 * 1024 * 1024 and total_budget[0] > 0:
                        f_obj = tf.extractfile(m)
                        if f_obj:
                            data = f_obj.read(min(m.size, 4 * 1024 * 1024, total_budget[0]))
                            total_budget[0] -= len(data)
                            safe_name = sanitize_display_name(m.name)
                            if yara_rules is not None:
                                findings.extend(scan_bytes_yara(yara_rules, data, context_label=f"tar:{safe_name}"))
                            ext = Path(m.name).suffix.lower()
                            if ext in SCRIPT_EXTENSIONS:
                                s_findings, _ = analyze_script(data, ext)
                                for sf in s_findings:
                                    sf.title = f"{sf.title} [in {safe_name}]"
                                    findings.append(sf)
        except Exception as exc:
            meta["archive_note"] = str(exc)[:120]

    return findings, meta
