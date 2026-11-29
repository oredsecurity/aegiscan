"""High-throughput, multi-core, resumable scan engine engineered for large-scale directories."""

from __future__ import annotations

import fnmatch
import os
import threading
import time
import uuid
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from . import __version__
from .analyzers.archive_analyzer import analyze_archive
from .analyzers.ast_code_analyzer import (
    analyze_js_structural,
    analyze_python_ast,
    analyze_supply_chain_manifest,
)
from .analyzers.authenticode import verify_authenticode
from .analyzers.defender_bridge import scan_with_defender
from .analyzers.document_analyzer import analyze_lnk, analyze_msi, analyze_office_document, analyze_pdf
from .analyzers.dotnet_analyzer import analyze_dotnet
from .analyzers.elf_macho_analyzer import analyze_elf_or_macho
from .analyzers.emulator_unpacker import run_emulation_and_unpacking
from .analyzers.evasion_decoder import (
    analyze_go_rust_binary,
    decode_obfuscated_strings,
    scan_api_hashes_and_syscalls,
)
from .analyzers.ml_classifier import classify_pe_ml
from .analyzers.pe_analyzer import analyze_pe
from .analyzers.repo_supply_chain import (
    SOURCE_AND_TEXT_EXTENSIONS,
    analyze_forensic_capabilities,
    analyze_repo_build_and_ci,
    analyze_source_hygiene,
    audit_git_metadata_file,
    classify_ioc_bucket,
    is_git_metadata_path,
)
from .analyzers.script_analyzer import analyze_script
from .analyzers.strings_ioc import extract_iocs_from_bytes
from .analyzers.threat_intel import check_local_blocklist, lookup_malwarebazaar_hash, lookup_virustotal_hash
from .analyzers.yara_engine import (
    RulesetBundle,
    compile_ruleset,
    deserialize_rules,
    scan_bytes_yara,
    scan_file_yara,
    serialize_rules,
)
from .config import PROFILES, SafetyLimits
from .db import ScanDatabase
from .magic_id import check_masquerading, classify_magic
from .models import (
    FileCategory,
    FileScanResult,
    Finding,
    RiskLevel,
    ScanConfig,
    ScanProfile,
    ScanRecord,
    ScanStatus,
    SignatureInfo,
)
from .safety import (
    compute_hashes,
    is_regular_safe_file,
    is_reparse_or_symlink,
    read_bounded,
    read_header_and_tail,
    shannon_entropy,
)
from .scoring import calculate_risk_score

# Per-process worker globals (initialized once per worker process for speed)
_WORKER_YARA_RULES: Any = None
_WORKER_BLOCKLIST: dict[str, tuple[str, str]] = {}
_WORKER_ALLOW_HASHES: set[str] = set()
_WORKER_ALLOW_PREFIXES: list[str] = []
_WORKER_CONFIG: Optional[ScanConfig] = None


def _init_worker(
    serialized_yara: Optional[bytes],
    blocklist_map: dict[str, tuple[str, str]],
    allow_hashes: set[str],
    allow_prefixes: list[str],
    config_dict: dict[str, Any],
) -> None:
    global _WORKER_YARA_RULES, _WORKER_BLOCKLIST, _WORKER_ALLOW_HASHES, _WORKER_ALLOW_PREFIXES, _WORKER_CONFIG
    _WORKER_YARA_RULES = deserialize_rules(serialized_yara)
    _WORKER_BLOCKLIST = blocklist_map
    _WORKER_ALLOW_HASHES = allow_hashes
    _WORKER_ALLOW_PREFIXES = allow_prefixes
    _WORKER_CONFIG = ScanConfig.model_validate(config_dict)


def analyze_single_file(
    file_path_str: str,
    config: ScanConfig,
    yara_rules: Any = None,
    blocklist_map: Optional[dict[str, tuple[str, str]]] = None,
    allow_hashes: Optional[set[str]] = None,
    allow_prefixes: Optional[list[str]] = None,
) -> FileScanResult:
    """Run the complete multi-stage read-only static analysis pipeline on a single file."""
    t0 = time.perf_counter()
    path = Path(file_path_str)
    ext = path.suffix.lower()
    limits = PROFILES[config.profile]

    if config.max_file_size_mb and config.max_file_size_mb > 0:
        max_yara_bytes = min(limits.max_yara_scan_bytes, config.max_file_size_mb * 1024 * 1024)
    else:
        max_yara_bytes = limits.max_yara_scan_bytes

    try:
        st = os.lstat(path)
        file_size = st.st_size
        mtime_ns = st.st_mtime_ns
    except OSError as exc:
        return FileScanResult(
            file_path=file_path_str,
            file_name=path.name,
            extension=ext,
            error=f"stat_error: {exc}",
            scan_duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    if not is_regular_safe_file(path):
        return FileScanResult(
            file_path=file_path_str,
            file_name=path.name,
            extension=ext,
            file_size=file_size,
            mtime_ns=mtime_ns,
            skipped_reason="symlink_or_non_regular",
            scan_duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    # Check path-prefix allowlist
    path_lower = file_path_str.lower()
    is_allowlisted = bool(allow_prefixes and any(path_lower.startswith(pref) for pref in allow_prefixes))

    # Stage 1: Bounded header + tail read & magic classification
    try:
        header, tail, actual_size = read_header_and_tail(
            path, SafetyLimits.HEADER_READ_BYTES, SafetyLimits.TAIL_READ_BYTES
        )
        file_size = actual_size
    except PermissionError as exc:
        return FileScanResult(
            file_path=file_path_str,
            file_name=path.name,
            extension=ext,
            file_size=file_size,
            mtime_ns=mtime_ns,
            error=f"permission_denied: {exc}",
            scan_duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
    except OSError as exc:
        return FileScanResult(
            file_path=file_path_str,
            file_name=path.name,
            extension=ext,
            file_size=file_size,
            mtime_ns=mtime_ns,
            error=f"read_error: {exc}",
            scan_duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    magic = classify_magic(header, ext)
    findings: list[Finding] = []
    metadata: dict[str, Any] = {"magic_description": magic.description}
    signature = SignatureInfo()
    iocs = []

    # Check filename/extension masquerading right away (catches disguised files before any fast-skip!)
    masq_findings = check_masquerading(path, magic)
    findings.extend(masq_findings)

    # Stage 2: Fast-Triage Path for verified huge low-risk media/disk blobs
    if (
        limits.media_fast_skip_bytes > 0
        and file_size > limits.media_fast_skip_bytes
        and magic.category in (FileCategory.MEDIA, FileCategory.DISK_IMAGE)
        and not masq_findings
    ):
        # Fast polyglot / trailing-executable sanity check on tail bytes
        has_suspicious_tail = b"MZ\x90\x00" in tail and b"PE\x00\x00" in tail
        if not has_suspicious_tail:
            # Compute fast partial header hash so it still has a trace record without reading 10 GB of video
            sha256_fast, md5_fast = compute_hashes(path, max_bytes=1024 * 1024)
            metadata["fast_triage_partial_hash"] = True
            return FileScanResult(
                file_path=file_path_str,
                file_name=path.name,
                extension=ext,
                file_size=file_size,
                mtime_ns=mtime_ns,
                sha256=sha256_fast,
                md5=md5_fast,
                magic_type=magic.magic_type,
                file_category=magic.category,
                entropy=shannon_entropy(header),
                risk_score=0,
                risk_level=RiskLevel.CLEAN,
                verdict="Clean (Fast Triage Verified Media)",
                metadata=metadata,
                skipped_reason="fast_triage_large_media",
                scan_duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                allowlisted=is_allowlisted,
            )

    # Stage 3: Full Streaming SHA-256 & MD5 + Local Allowlist/Blocklist
    try:
        sha256, md5 = compute_hashes(path, max_bytes=0)
    except OSError as exc:
        return FileScanResult(
            file_path=file_path_str,
            file_name=path.name,
            extension=ext,
            file_size=file_size,
            mtime_ns=mtime_ns,
            magic_type=magic.magic_type,
            file_category=magic.category,
            error=f"hash_error: {exc}",
            scan_duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    if allow_hashes and sha256.lower() in allow_hashes:
        is_allowlisted = True

    if blocklist_map:
        bl_hit = check_local_blocklist(sha256, blocklist_map)
        if bl_hit:
            findings.append(bl_hit)

    # Compute bounded Shannon entropy sample
    try:
        sample_bytes = (
            header
            if file_size <= len(header)
            else read_bounded(path, min(file_size, SafetyLimits.ENTROPY_SAMPLE_BYTES))
        )
        file_entropy = shannon_entropy(sample_bytes)
    except OSError:
        sample_bytes = header
        file_entropy = shannon_entropy(header)

    # Stage 4: YARA-X Pattern Matching
    should_yara = (
        yara_rules is not None
        and (limits.deep_scan_media or magic.category != FileCategory.MEDIA or bool(masq_findings))
    )
    if should_yara:
        findings.extend(scan_file_yara(yara_rules, path, max_bytes=max_yara_bytes))

    # Stage 5: Deep Type-Aware Static Analyzers (Zero Execution)
    extra_ioc_bytes = b""
    if magic.magic_type == "application/x-dosexec" and file_size <= 120 * 1024 * 1024:
        try:
            pe_bytes = path.read_bytes()
            pe_findings, pe_meta, pkcs7_blob = analyze_pe(path, raw_bytes=pe_bytes)
            findings.extend(pe_findings)
            metadata["pe"] = pe_meta
            # .NET CLR metadata & #US user-strings analysis (fast no-op on native C/C++ PEs)
            dn_findings, dn_meta, dn_us_bytes = analyze_dotnet(path, raw_bytes=pe_bytes)
            if dn_meta:
                metadata["dotnet"] = dn_meta
                findings.extend(dn_findings)
                extra_ioc_bytes = dn_us_bytes
            if config.verify_signatures:
                signature, auth_findings = verify_authenticode(path, pkcs7_der=pkcs7_blob)
                findings.extend(auth_findings)
            # Transparent EMBER-feature static ML PE classifier (<1ms per binary)
            ml_findings, ml_report = classify_pe_ml(
                pe_meta=pe_meta,
                dotnet_meta=dn_meta,
                signature=signature,
                existing_findings=findings,
                file_size=file_size,
                overall_entropy=file_entropy,
            )
            if ml_report:
                metadata["ml"] = ml_report
                findings.extend(ml_findings)

            # Tier-1 Advanced Static Evasion, De-obfuscation & Go/Rust Inspection
            # Skip OS-trusted signed binaries in QUICK/BALANCED to keep bulk scans at ~466 MB/s
            run_evasion_pass = file_size <= 32 * 1024 * 1024 and (
                not signature.is_valid or config.profile == ScanProfile.FORENSIC
            )
            if run_evasion_pass and not pe_meta.get("pe_parse_error"):
                import pefile as _pefile

                _pe_obj = None
                try:
                    _pe_obj = _pefile.PE(data=pe_bytes, fast_load=True)
                except Exception:
                    _pe_obj = None
                try:
                    ev_findings, ev_meta = scan_api_hashes_and_syscalls(
                        path, pe_bytes, pe=_pe_obj, is_signed_valid=signature.is_valid
                    )
                    findings.extend(ev_findings)
                    gr_findings, gr_meta = analyze_go_rust_binary(pe_bytes, pe=_pe_obj)
                    findings.extend(gr_findings)

                    evasion_meta: dict[str, Any] = {}
                    if ev_meta:
                        evasion_meta.update(ev_meta)
                    if gr_meta:
                        evasion_meta["binary_toolchain"] = gr_meta

                    # Smart Auto-Escalation: FLOSS-style stack-string & XOR decoding on unsigned suspicious/sparse/forensic PEs
                    imp_count = int(pe_meta.get("imported_function_count", 0))
                    has_rwx = any(bool(s.get("rwx")) for s in (pe_meta.get("sections") or []))
                    max_sec_ent = max(
                        (float(s.get("entropy", 0.0)) for s in (pe_meta.get("sections") or [])),
                        default=file_entropy,
                    )
                    should_decode = not signature.is_valid and file_size <= 16 * 1024 * 1024 and (
                        config.profile == ScanProfile.FORENSIC
                        or len(findings) > 0
                        or (imp_count <= 24 and not dn_meta.get("is_dotnet"))
                        or max_sec_ent >= 6.8
                        or has_rwx
                        or bool(pe_meta.get("overlay_bytes"))
                    )
                    if should_decode:
                        dec_findings, dec_meta, decoded_blob = decode_obfuscated_strings(pe_bytes, pe=_pe_obj)
                        findings.extend(dec_findings)
                        if dec_meta:
                            evasion_meta.update(dec_meta)
                        if decoded_blob:
                            extra_ioc_bytes = (extra_ioc_bytes + b"\n" + decoded_blob) if extra_ioc_bytes else decoded_blob
                            if yara_rules is not None:
                                seen_yara = {f.rule_id for f in findings}
                                for yf in scan_bytes_yara(yara_rules, decoded_blob, context_label="decoded obfuscated strings"):
                                    if yf.rule_id not in seen_yara:
                                        seen_yara.add(yf.rule_id)
                                        findings.append(yf)

                    if evasion_meta:
                        metadata["evasion"] = evasion_meta
                finally:
                    if _pe_obj is not None:
                        _pe_obj.close()

                # Smart Auto-Escalation to Isolated Unicorn CPU Emulation & Static Unpacker on high-suspicion unsigned PEs
                if not signature.is_valid and not is_allowlisted and file_size <= 15 * 1024 * 1024:
                    pre_emu_score, _, _, _ = calculate_risk_score(findings, signature, allowlisted=False)
                    should_auto_emu = (
                        pre_emu_score >= 25
                        or has_rwx
                        or (imp_count <= 20 and max_sec_ent >= 7.0 and not dn_meta.get("is_dotnet"))
                    )
                    if should_auto_emu:
                        try:
                            emu = run_emulation_and_unpacking(path, yara_rules=yara_rules)
                            metadata["emulation_unpacker"] = {k: v for k, v in emu.items() if k != "findings"}
                            metadata["auto_escalated_emulation"] = True
                            seen_ids = {f.rule_id for f in findings}
                            for ef in emu.get("findings", []):
                                if ef.rule_id not in seen_ids:
                                    seen_ids.add(ef.rule_id)
                                    findings.append(ef)
                        except Exception:
                            pass
        except OSError:
            pass
    elif magic.magic_type in ("application/x-elf", "application/x-mach-binary"):
        elf_findings, elf_meta = analyze_elf_or_macho(sample_bytes, magic.magic_type)
        findings.extend(elf_findings)
        metadata["elf_macho"] = elf_meta
        gr_findings, gr_meta = analyze_go_rust_binary(sample_bytes)
        findings.extend(gr_findings)
        if gr_meta:
            metadata["evasion"] = {"binary_toolchain": gr_meta}
    elif magic.category == FileCategory.SCRIPT or path.name.lower() == "package.json":
        try:
            script_bytes = read_bounded(path, SafetyLimits.MAX_SCRIPT_BYTES)
            if path.name.lower() == "package.json" or ext in (".csproj", ".vcxproj"):
                sc_findings, sc_meta = analyze_supply_chain_manifest(path, script_bytes)
                findings.extend(sc_findings)
                if sc_meta:
                    metadata["supply_chain"] = sc_meta
            if magic.category == FileCategory.SCRIPT:
                s_findings, s_meta = analyze_script(script_bytes, ext)
                findings.extend(s_findings)
                deobf_text = s_meta.pop("deobfuscated_text", "")
                metadata["script"] = s_meta
                if deobf_text:
                    deobf_bytes = deobf_text.encode("utf-8", errors="ignore")
                    extra_ioc_bytes = (extra_ioc_bytes + b"\n" + deobf_bytes) if extra_ioc_bytes else deobf_bytes
                    if yara_rules is not None:
                        seen_y = {f.rule_id for f in findings}
                        for yf in scan_bytes_yara(yara_rules, deobf_bytes, context_label="deobfuscated script"):
                            if yf.rule_id not in seen_y:
                                seen_y.add(yf.rule_id)
                                findings.append(yf)
                if ext in (".py", ".pyw") or magic.magic_type == "script/python":
                    ast_findings, ast_meta = analyze_python_ast(script_bytes, file_name=path.name)
                    findings.extend(ast_findings)
                    metadata["ast"] = ast_meta
                elif ext in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"):
                    js_findings, js_meta = analyze_js_structural(script_bytes)
                    findings.extend(js_findings)
                    if js_meta:
                        metadata["ast"] = js_meta
        except OSError:
            pass
    elif magic.magic_type == "application/pdf":
        try:
            pdf_bytes = read_bounded(path, SafetyLimits.MAX_PDF_BYTES)
            p_findings, p_meta = analyze_pdf(path, raw_bytes=pdf_bytes)
            findings.extend(p_findings)
            metadata["pdf"] = p_meta
        except OSError:
            pass
    elif magic.magic_type in ("application/ooxml", "application/x-ole-storage"):
        doc_findings, doc_meta = analyze_office_document(path, magic.magic_type)
        findings.extend(doc_findings)
        metadata["office"] = doc_meta
    elif magic.magic_type == "application/x-msi":
        try:
            msi_bytes = read_bounded(path, 8 * 1024 * 1024)
            msi_findings, msi_meta = analyze_msi(path, raw_bytes=msi_bytes)
            findings.extend(msi_findings)
            metadata["msi"] = msi_meta
            if config.verify_signatures:
                signature, auth_findings = verify_authenticode(path)
                findings.extend(auth_findings)
        except OSError:
            pass
    elif magic.magic_type == "application/x-ms-shortcut":
        try:
            lnk_bytes = read_bounded(path, SafetyLimits.MAX_LNK_BYTES)
            l_findings, l_meta = analyze_lnk(path, raw_bytes=lnk_bytes)
            findings.extend(l_findings)
            metadata["lnk"] = l_meta
        except OSError:
            pass
    elif magic.category == FileCategory.ARCHIVE and config.scan_archives:
        arch_findings, arch_meta = analyze_archive(
            path,
            magic.magic_type,
            yara_rules=yara_rules,
            max_archive_bytes=limits.max_archive_file_bytes,
        )
        findings.extend(arch_findings)
        metadata["archive"] = arch_meta

    # Stage 5B: Source-repo hygiene (Trojan Source / NUL bytes), build/CI supply chain, targeted .git audit & forensic capabilities
    is_git_art, git_kind = is_git_metadata_path(path)
    is_build_named = path.name.lower() in ("makefile", "gnumakefile", "cmakelists.txt", "config", "config.toml", "build.rs")
    needs_text_audit = is_git_art or ext in SOURCE_AND_TEXT_EXTENSIONS or is_build_named
    if needs_text_audit or config.profile == ScanProfile.FORENSIC:
        try:
            text_bytes = (
                sample_bytes
                if len(sample_bytes) >= min(file_size, 2 * 1024 * 1024)
                else read_bounded(path, 2 * 1024 * 1024)
            )
            if is_git_art:
                g_findings, g_meta = audit_git_metadata_file(path, text_bytes, git_kind, config.profile)
                findings.extend(g_findings)
                if g_meta:
                    metadata["git_audit"] = g_meta
            if ext in SOURCE_AND_TEXT_EXTENSIONS:
                h_findings, h_meta = analyze_source_hygiene(path, text_bytes, config.profile)
                findings.extend(h_findings)
                if h_meta:
                    metadata["source_hygiene"] = h_meta
            if is_build_named or (".github" in [p.lower() for p in path.parts] and ext in (".yml", ".yaml")):
                b_findings, b_meta = analyze_repo_build_and_ci(path, text_bytes, config.profile)
                findings.extend(b_findings)
                if b_meta:
                    metadata["build_ci"] = b_meta
            if config.profile == ScanProfile.FORENSIC:
                fc_findings, fc_meta = analyze_forensic_capabilities(
                    path, text_bytes, magic.category, file_size, config.profile, magic_type=magic.magic_type
                )
                findings.extend(fc_findings)
                if fc_meta:
                    metadata["forensic_audit"] = fc_meta
        except OSError:
            pass

    # Stage 6: IOC Extraction (Defanged) for high-signal file categories, flagged files, or forensic/balanced source files
    should_extract_iocs = config.extract_iocs and (
        magic.category in (FileCategory.EXECUTABLE, FileCategory.SCRIPT, FileCategory.SHORTCUT, FileCategory.DOCUMENT)
        or len(findings) > 0
        or (config.profile in (ScanProfile.FORENSIC, ScanProfile.BALANCED) and ext in SOURCE_AND_TEXT_EXTENSIONS)
    )
    if should_extract_iocs:
        try:
            ioc_bytes = (
                sample_bytes
                if len(sample_bytes) >= min(file_size, SafetyLimits.MAX_STRINGS_SCAN_BYTES)
                else read_bounded(path, SafetyLimits.MAX_STRINGS_SCAN_BYTES)
            )
            if extra_ioc_bytes:
                ioc_bytes = ioc_bytes + b"\n" + extra_ioc_bytes
            ioc_bucket = classify_ioc_bucket(path, magic.category)
            iocs = extract_iocs_from_bytes(ioc_bytes, url_context=ioc_bucket)
        except OSError:
            iocs = []

    # Preliminary score before optional Defender / TI escalation
    prelim_score, _, _, _ = calculate_risk_score(findings, signature, allowlisted=is_allowlisted)

    # Stage 7: Optional Read-Only Windows Defender Cross-Check (only when explicitly enabled)
    if config.enable_defender and not is_allowlisted and (
        prelim_score >= 25 or magic.category in (FileCategory.EXECUTABLE, FileCategory.SHORTCUT)
    ):
        def_res = scan_with_defender(path)
        metadata["defender"] = {k: v for k, v in def_res.items() if k != "finding"}
        if def_res.get("finding") is not None:
            findings.append(def_res["finding"])

    # Stage 8: Strictly Opt-In Hash-Only Threat Intel (only on flagged/suspicious candidates to preserve privacy & API quotas)
    if not is_allowlisted and prelim_score >= 25:
        if config.enable_malwarebazaar:
            mb_res = lookup_malwarebazaar_hash(sha256)
            metadata["malwarebazaar"] = {k: v for k, v in mb_res.items() if k != "finding"}
            if mb_res.get("finding") is not None:
                findings.append(mb_res["finding"])
        if config.enable_virustotal:
            vt_res = lookup_virustotal_hash(sha256, api_key=config.virustotal_api_key)
            metadata["virustotal"] = {k: v for k, v in vt_res.items() if k != "finding"}
            if vt_res.get("finding") is not None:
                findings.append(vt_res["finding"])

    # Final transparent risk score
    risk_score, risk_level, verdict, rationale = calculate_risk_score(
        findings, signature, allowlisted=is_allowlisted
    )
    metadata["scoring"] = rationale

    return FileScanResult(
        file_path=file_path_str,
        file_name=path.name,
        extension=ext,
        file_size=file_size,
        mtime_ns=mtime_ns,
        sha256=sha256,
        md5=md5,
        magic_type=magic.magic_type,
        file_category=magic.category,
        entropy=file_entropy,
        risk_score=risk_score,
        risk_level=risk_level,
        verdict=verdict,
        signature=signature,
        findings=findings,
        iocs=iocs,
        metadata=metadata,
        scan_duration_ms=round((time.perf_counter() - t0) * 1000, 2),
        allowlisted=is_allowlisted,
    )


def _worker_analyze_batch(paths: list[str]) -> list[dict[str, Any]]:
    """Worker entrypoint that analyzes a chunk of paths in one IPC round-trip."""
    assert _WORKER_CONFIG is not None
    out: list[dict[str, Any]] = []
    for p in paths:
        res = analyze_single_file(
            p,
            config=_WORKER_CONFIG,
            yara_rules=_WORKER_YARA_RULES,
            blocklist_map=_WORKER_BLOCKLIST,
            allow_hashes=_WORKER_ALLOW_HASHES,
            allow_prefixes=_WORKER_ALLOW_PREFIXES,
        )
        out.append(res.model_dump(mode="json"))
    return out


def _iter_targeted_git_metadata(git_dir: Path) -> Any:
    """Safely yield ONLY .git/config and active non-.sample files in .git/hooks/ (skips .git/objects)."""
    cfg_file = git_dir / "config"
    try:
        if cfg_file.is_file() and is_regular_safe_file(cfg_file):
            st = os.lstat(cfg_file)
            yield str(cfg_file), st.st_size, st.st_mtime_ns
    except OSError:
        pass

    hooks_dir = git_dir / "hooks"
    try:
        if hooks_dir.is_dir() and not is_reparse_or_symlink(hooks_dir):
            with os.scandir(hooks_dir) as hit:
                for he in hit:
                    if he.name.lower().endswith(".sample"):
                        continue
                    hp = Path(he.path)
                    try:
                        if he.is_symlink() or is_reparse_or_symlink(hp):
                            continue
                        if he.is_file(follow_symlinks=False):
                            st = he.stat(follow_symlinks=False)
                            yield he.path, st.st_size, st.st_mtime_ns
                    except OSError:
                        continue
    except OSError:
        pass


def iter_safe_files(root: Path, exclude_patterns: list[str], audit_git_metadata: bool = False) -> Any:
    """Iterative, symlink-safe directory walker yielding (file_path_str, file_size, mtime_ns)."""
    if root.is_file():
        if is_regular_safe_file(root):
            st = os.lstat(root)
            yield str(root), st.st_size, st.st_mtime_ns
        return

    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    entry_path = Path(entry.path)
                    # Exclusion glob check
                    is_excluded = bool(
                        exclude_patterns
                        and any(
                            fnmatch.fnmatch(entry.name, pat) or fnmatch.fnmatch(entry.path, pat)
                            for pat in exclude_patterns
                        )
                    )
                    if is_excluded:
                        # Optional clickable switch: even when .git is excluded, audit ONLY .git/config & active .git/hooks/*
                        if audit_git_metadata and entry.name.lower() == ".git":
                            try:
                                if not entry.is_symlink() and not is_reparse_or_symlink(entry_path) and entry.is_dir(follow_symlinks=False):
                                    yield from _iter_targeted_git_metadata(entry_path)
                            except OSError:
                                pass
                        continue
                    try:
                        # Never follow symlinks or Windows NTFS junctions/reparse points
                        if entry.is_symlink() or is_reparse_or_symlink(entry_path):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry_path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            yield entry.path, st.st_size, st.st_mtime_ns
                    except OSError:
                        continue
        except OSError:
            continue


class ActiveScanState:
    """Live telemetry and control handle for an active scan job."""

    def __init__(self, scan_id: str, config: ScanConfig) -> None:
        self.scan_id = scan_id
        self.config = config
        self.phase = "initializing"
        self.pause_event = threading.Event()
        self.pause_event.set()  # set = running, cleared = paused
        self.cancel_event = threading.Event()
        self.started_monotonic = time.monotonic()
        self.current_file = ""
        self.recent_flagged: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.stats: dict[str, Any] = {
            "total_files_discovered": 0,
            "total_bytes_discovered": 0,
            "files_scanned": 0,
            "files_skipped": 0,
            "files_cached": 0,
            "bytes_scanned": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "info_count": 0,
            "clean_count": 0,
            "error_count": 0,
        }

    def snapshot(self, status: ScanStatus) -> dict[str, Any]:
        with self._lock:
            elapsed = max(0.001, time.monotonic() - self.started_monotonic)
            scanned = self.stats["files_scanned"]
            total = self.stats["total_files_discovered"]
            bytes_done = self.stats["bytes_scanned"]
            total_bytes = self.stats["total_bytes_discovered"]
            fps = scanned / elapsed
            mbps = (bytes_done / (1024 * 1024)) / elapsed
            pct = (
                round((bytes_done / total_bytes) * 100.0, 1)
                if total_bytes > 0
                else (round((scanned / total) * 100.0, 1) if total > 0 else 0.0)
            )
            remaining_files = max(0, total - scanned)
            eta_sec = round(remaining_files / fps, 1) if fps > 0.1 and total > 0 else None
            return {
                "scan_id": self.scan_id,
                "status": status.value,
                "phase": self.phase,
                "elapsed_seconds": round(elapsed, 1),
                "files_per_sec": round(fps, 1),
                "mb_per_sec": round(mbps, 2),
                "progress_percent": min(100.0, pct),
                "eta_seconds": eta_sec,
                "current_file": self.current_file,
                "recent_flagged": list(self.recent_flagged[-10:]),
                **self.stats,
            }


class ScanOrchestrator:
    """Coordinates discovery, incremental caching, multi-core analysis, pause/resume, and DB commits."""

    def __init__(self, db: ScanDatabase) -> None:
        self.db = db
        self._active: dict[str, ActiveScanState] = {}
        self._lock = threading.Lock()

    def get_active_progress(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            state = self._active.get(scan_id)
        if not state:
            return None
        rec = self.db.get_scan(scan_id)
        status = rec.status if rec else ScanStatus.RUNNING
        return state.snapshot(status)

    def pause_scan(self, scan_id: str) -> bool:
        with self._lock:
            state = self._active.get(scan_id)
        if not state:
            return False
        state.pause_event.clear()
        self.db.update_scan(scan_id, status=ScanStatus.PAUSED)
        return True

    def resume_scan(self, scan_id: str) -> bool:
        with self._lock:
            state = self._active.get(scan_id)
        if not state:
            return False
        state.pause_event.set()
        self.db.update_scan(scan_id, status=ScanStatus.RUNNING)
        return True

    def cancel_scan(self, scan_id: str) -> bool:
        with self._lock:
            state = self._active.get(scan_id)
        if not state:
            return False
        state.cancel_event.set()
        state.pause_event.set()
        return True

    def start_scan_async(
        self,
        config: ScanConfig,
        resume_scan_id: Optional[str] = None,
    ) -> ScanRecord:
        record, bundle = self._prepare_scan(config, resume_scan_id=resume_scan_id)
        state = ActiveScanState(record.scan_id, config)
        with self._lock:
            self._active[record.scan_id] = state

        t = threading.Thread(
            target=self._run_scan_body,
            args=(record, config, bundle, state, None),
            daemon=True,
            name=f"aegis-scan-{record.scan_id[:8]}",
        )
        t.start()
        return record

    def run_scan_sync(
        self,
        config: ScanConfig,
        progress_callback: Optional[Callable[[dict[str, Any]], None]] = None,
        resume_scan_id: Optional[str] = None,
    ) -> ScanRecord:
        record, bundle = self._prepare_scan(config, resume_scan_id=resume_scan_id)
        state = ActiveScanState(record.scan_id, config)
        with self._lock:
            self._active[record.scan_id] = state
        return self._run_scan_body(record, config, bundle, state, progress_callback)

    def _prepare_scan(
        self, config: ScanConfig, resume_scan_id: Optional[str] = None
    ) -> tuple[ScanRecord, RulesetBundle]:
        target = Path(config.target_path).expanduser().resolve()
        if not target.exists():
            raise FileNotFoundError(f"Target path does not exist: {target}")
        config.target_path = str(target)

        bundle = compile_ruleset(custom_rules_dir=config.custom_rules_dir)

        if resume_scan_id:
            existing = self.db.get_scan(resume_scan_id)
            if existing:
                self.db.update_scan(resume_scan_id, status=ScanStatus.RUNNING)
                existing.status = ScanStatus.RUNNING
                return existing, bundle

        scan_id = uuid.uuid4().hex[:16]
        record = ScanRecord(
            scan_id=scan_id,
            target_path=str(target),
            profile=config.profile,
            status=ScanStatus.RUNNING,
            ruleset_sha256=bundle.ruleset_sha256,
            rule_count=bundle.total_rules,
            aegis_version=__version__,
            config=config.model_dump(exclude={"virustotal_api_key"}),
        )
        self.db.create_scan(record)
        return record, bundle

    def _record_result_stats(self, state: ActiveScanState, res: FileScanResult) -> None:
        with state._lock:
            state.stats["files_scanned"] += 1
            state.stats["bytes_scanned"] += res.file_size
            state.current_file = res.file_path
            if res.skipped_reason:
                state.stats["files_skipped"] += 1
            if res.cached:
                state.stats["files_cached"] += 1
            if res.error:
                state.stats["error_count"] += 1

            lvl_map = {
                RiskLevel.CRITICAL: "critical_count",
                RiskLevel.HIGH: "high_count",
                RiskLevel.MEDIUM: "medium_count",
                RiskLevel.LOW: "low_count",
                RiskLevel.INFO: "info_count",
                RiskLevel.CLEAN: "clean_count",
            }
            state.stats[lvl_map[res.risk_level]] += 1
            if res.risk_score >= 35:
                state.recent_flagged.append(
                    {
                        "file_name": res.file_name,
                        "file_path": res.file_path,
                        "risk_score": res.risk_score,
                        "risk_level": res.risk_level.value,
                        "verdict": res.verdict,
                    }
                )
                if len(state.recent_flagged) > 25:
                    state.recent_flagged = state.recent_flagged[-25:]

    def _run_scan_body(
        self,
        record: ScanRecord,
        config: ScanConfig,
        bundle: RulesetBundle,
        state: ActiveScanState,
        progress_callback: Optional[Callable[[dict[str, Any]], None]],
    ) -> ScanRecord:
        scan_id = record.scan_id
        try:
            state.phase = "discovering"
            already_done = self.db.get_scanned_paths_for_scan(scan_id)
            allow_hashes, allow_prefixes = self.db.get_allowlist_sets()
            blocklist_map = self.db.get_blocklist_map()

            pending_paths: list[str] = []
            cached_batch: list[FileScanResult] = []
            target = Path(config.target_path)

            for f_path, f_size, f_mtime in iter_safe_files(
                target, config.exclude_patterns, audit_git_metadata=config.audit_git_metadata
            ):
                if state.cancel_event.is_set():
                    break
                state.stats["total_files_discovered"] += 1
                state.stats["total_bytes_discovered"] += f_size

                if f_path in already_done:
                    continue

                # Check incremental scan cache
                if config.incremental:
                    cached_res = self.db.lookup_cache(
                        f_path, config.profile.value, bundle.ruleset_sha256, f_size, f_mtime
                    )
                    if cached_res is not None:
                        # Respect any newly added allowlist entries
                        if (cached_res.sha256 and cached_res.sha256.lower() in allow_hashes) or any(
                            f_path.lower().startswith(p) for p in allow_prefixes
                        ):
                            cached_res.allowlisted = True
                            cached_res.risk_score = 0
                            cached_res.risk_level = RiskLevel.CLEAN
                            cached_res.verdict = "Allowlisted (Suppressed)"
                        cached_batch.append(cached_res)
                        self._record_result_stats(state, cached_res)
                        if len(cached_batch) >= 200:
                            self.db.insert_file_results_batch(scan_id, cached_batch)
                            cached_batch.clear()
                        continue

                pending_paths.append(f_path)

            if cached_batch:
                self.db.insert_file_results_batch(scan_id, cached_batch)
                cached_batch.clear()

            self.db.update_scan(
                scan_id,
                total_files_discovered=state.stats["total_files_discovered"],
                total_bytes_discovered=state.stats["total_bytes_discovered"],
                files_scanned=state.stats["files_scanned"],
                files_cached=state.stats["files_cached"],
                bytes_scanned=state.stats["bytes_scanned"],
            )

            if state.cancel_event.is_set():
                return self._finalize(scan_id, ScanStatus.CANCELLED, state)

            state.phase = "scanning"
            workers = SafetyLimits.resolve_workers(config.workers)
            # Use inline execution for very small jobs or explicit workers == 1 (avoids process spawn overhead)
            use_pool = workers > 1 and len(pending_paths) >= 24

            pending_db_batch: list[FileScanResult] = []
            last_db_flush = time.monotonic()

            def _handle_result(res: FileScanResult) -> None:
                nonlocal last_db_flush
                self._record_result_stats(state, res)
                pending_db_batch.append(res)
                now = time.monotonic()
                if len(pending_db_batch) >= 100 or (now - last_db_flush) >= 1.5:
                    self._flush_batch(scan_id, config, bundle.ruleset_sha256, pending_db_batch, state)
                    last_db_flush = now
                    if progress_callback:
                        progress_callback(state.snapshot(ScanStatus.RUNNING))

            if not use_pool:
                for p in pending_paths:
                    state.pause_event.wait()
                    if state.cancel_event.is_set():
                        break
                    res = analyze_single_file(
                        p,
                        config=config,
                        yara_rules=bundle.rules,
                        blocklist_map=blocklist_map,
                        allow_hashes=allow_hashes,
                        allow_prefixes=allow_prefixes,
                    )
                    _handle_result(res)
            else:
                serialized_yara = serialize_rules(bundle.rules)
                batch_size = max(8, min(64, len(pending_paths) // (workers * 4) + 1))
                chunks = [
                    pending_paths[i : i + batch_size]
                    for i in range(0, len(pending_paths), batch_size)
                ]

                with ProcessPoolExecutor(
                    max_workers=workers,
                    initializer=_init_worker,
                    initargs=(
                        serialized_yara,
                        blocklist_map,
                        allow_hashes,
                        allow_prefixes,
                        config.model_dump(),
                    ),
                ) as pool:
                    chunk_iter = iter(chunks)
                    in_flight = {}
                    # Bounded queue (2x workers) so pause/cancel responds immediately!
                    max_in_flight = workers * 2

                    def _submit_next() -> bool:
                        try:
                            ch = next(chunk_iter)
                        except StopIteration:
                            return False
                        fut = pool.submit(_worker_analyze_batch, ch)
                        in_flight[fut] = ch
                        return True

                    for _ in range(max_in_flight):
                        if not _submit_next():
                            break

                    while in_flight:
                        state.pause_event.wait()
                        if state.cancel_event.is_set():
                            for fut in in_flight:
                                fut.cancel()
                            break

                        done_futs = []
                        for fut in as_completed(list(in_flight.keys())):
                            done_futs.append(fut)
                            break

                        for fut in done_futs:
                            in_flight.pop(fut, None)
                            try:
                                raw_results = fut.result()
                                for item in raw_results:
                                    _handle_result(FileScanResult.model_validate(item))
                            except Exception:
                                with state._lock:
                                    state.stats["error_count"] += 1
                            if not state.cancel_event.is_set():
                                _submit_next()

            if pending_db_batch:
                self._flush_batch(scan_id, config, bundle.ruleset_sha256, pending_db_batch, state)

            final_status = ScanStatus.CANCELLED if state.cancel_event.is_set() else ScanStatus.COMPLETED
            return self._finalize(scan_id, final_status, state, progress_callback=progress_callback)

        except Exception as exc:
            self.db.update_scan(
                scan_id,
                status=ScanStatus.FAILED,
                error_message=str(exc),
                finished_at=datetime.now(timezone.utc).isoformat(),
            )
            with self._lock:
                self._active.pop(scan_id, None)
            rec = self.db.get_scan(scan_id)
            assert rec is not None
            return rec

    def _flush_batch(
        self,
        scan_id: str,
        config: ScanConfig,
        ruleset_sha256: str,
        batch: list[FileScanResult],
        state: ActiveScanState,
    ) -> None:
        if not batch:
            return
        self.db.insert_file_results_batch(scan_id, batch)
        if config.incremental:
            self.db.store_cache_batch(config.profile.value, ruleset_sha256, batch)
        batch.clear()
        self.db.update_scan(scan_id, **state.stats)

    def _finalize(
        self,
        scan_id: str,
        status: ScanStatus,
        state: ActiveScanState,
        progress_callback: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> ScanRecord:
        state.phase = "completed" if status == ScanStatus.COMPLETED else status.value
        self.db.update_scan(
            scan_id,
            status=status,
            finished_at=datetime.now(timezone.utc).isoformat(),
            **state.stats,
        )
        if progress_callback:
            progress_callback(state.snapshot(status))
        with self._lock:
            self._active.pop(scan_id, None)
        rec = self.db.get_scan(scan_id)
        assert rec is not None
        return rec
