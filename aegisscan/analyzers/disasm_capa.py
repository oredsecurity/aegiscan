"""On-demand Deep Code Disassembly (Capstone) & Mandiant FLARE capa Capability Engine.

Runs strictly passively on selected/suspicious binaries (never executes code):
1. Capstone disassembles the Entry Point and executable/RWX sections to surface
   readable x86/x64/ARM64 assembly and opcode-level malware indicators (direct syscalls,
   PEB walking via gs:[0x60]/fs:[0x30], anti-VM timing/cpuid clusters, RWX stubs).
2. Mandiant FLARE capa performs function-level & control-flow capability matching
   against built-in + optional synced official capa-rules, mapping to MITRE ATT&CK & MBC.
"""

from __future__ import annotations

import gc
import logging
import struct
import time
from pathlib import Path
from typing import Any, Optional

import pefile

from ..config import DEFAULT_DATA_DIR, DEFAULT_RULES_DIR
from ..models import Finding, RiskLevel

CAPA_BUILTIN_DIR = DEFAULT_RULES_DIR / "capa"
CAPA_SYNCED_DIR = DEFAULT_DATA_DIR / "capa-rules"
CAPA_CACHE_DIR = DEFAULT_DATA_DIR / "capa-cache"

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def _capstone_disassemble_pe(file_path: Path, max_entry_insns: int = 64) -> tuple[list[Finding], dict[str, Any]]:
    """Disassemble PE entry point and scan executable sections for opcode-level threat indicators."""
    findings: list[Finding] = []
    out: dict[str, Any] = {"available": False, "entry_disassembly": [], "opcode_signals": {}}

    try:
        from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_32, CS_MODE_64, CS_MODE_ARM, Cs
    except ImportError:
        out["error"] = "capstone not installed"
        return findings, out

    out["available"] = True
    try:
        raw = file_path.read_bytes()
        pe = pefile.PE(data=raw, fast_load=True)
    except Exception as exc:
        out["error"] = f"PE parse error: {exc}"
        return findings, out

    try:
        machine = pe.FILE_HEADER.Machine
        if machine == 0x8664:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            arch_label = "x86-64"
            peb_pattern = "gs:[0x60]"
        elif machine == 0x14C:
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            arch_label = "x86-32"
            peb_pattern = "fs:[0x30]"
        elif machine == 0xAA64:
            md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
            arch_label = "ARM64"
            peb_pattern = ""
        else:
            out["architecture"] = hex(machine)
            return findings, out

        md.skipdata = True
        image_base = pe.OPTIONAL_HEADER.ImageBase
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        out["architecture"] = arch_label
        out["entry_point_va"] = hex(image_base + ep_rva)

        # 1. Entry-point disassembly preview (readable assembly for analyst inspection)
        entry_lines: list[dict[str, str]] = []
        if ep_rva > 0:
            try:
                ep_offset = pe.get_offset_from_rva(ep_rva)
                ep_code = raw[ep_offset : ep_offset + 1024]
                consecutive_int3 = 0
                thunk_target_va: Optional[int] = None
                for insn in md.disasm(ep_code, image_base + ep_rva):
                    if insn.mnemonic == "int3":
                        consecutive_int3 += 1
                        if consecutive_int3 > 3:
                            break
                        continue
                    consecutive_int3 = 0
                    entry_lines.append(
                        {
                            "address": hex(insn.address),
                            "bytes": insn.bytes.hex(" "),
                            "mnemonic": insn.mnemonic,
                            "op_str": insn.op_str,
                        }
                    )
                    if insn.mnemonic == "jmp" and len(entry_lines) <= 8 and insn.op_str.startswith("0x"):
                        try:
                            thunk_target_va = int(insn.op_str, 16)
                        except ValueError:
                            thunk_target_va = None
                        break
                    if len(entry_lines) >= max_entry_insns:
                        break

                # Follow standard MSVC CRT entry thunk (e.g. sub rsp; call __security_init_cookie; add rsp; jmp __scrt_common_main)
                if thunk_target_va and thunk_target_va > image_base and len(entry_lines) < max_entry_insns:
                    try:
                        t_rva = thunk_target_va - image_base
                        t_off = pe.get_offset_from_rva(t_rva)
                        t_code = raw[t_off : t_off + 1024]
                        t_int3 = 0
                        for insn in md.disasm(t_code, thunk_target_va):
                            if insn.mnemonic == "int3":
                                t_int3 += 1
                                if t_int3 > 3:
                                    break
                                continue
                            t_int3 = 0
                            entry_lines.append(
                                {
                                    "address": hex(insn.address),
                                    "bytes": insn.bytes.hex(" "),
                                    "mnemonic": insn.mnemonic,
                                    "op_str": insn.op_str,
                                }
                            )
                            if len(entry_lines) >= max_entry_insns:
                                break
                    except Exception:
                        pass
            except Exception:
                pass
        out["entry_disassembly"] = entry_lines

        # 2. Bounded opcode sweep across executable & RWX sections (up to 256 KB total)
        direct_syscalls = 0
        peb_walks = 0
        rdtsc_count = 0
        cpuid_count = 0
        rwx_exec_insns = 0
        rwx_section_names: list[str] = []
        scan_budget = 256 * 1024

        for sec in pe.sections:
            chars = sec.Characteristics
            is_exec = bool(chars & IMAGE_SCN_MEM_EXECUTE)
            is_write = bool(chars & IMAGE_SCN_MEM_WRITE)
            if not is_exec or scan_budget <= 0:
                continue
            sec_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
            sec_data = sec.get_data()[: min(sec.SizeOfRawData, scan_budget, 128 * 1024)]
            scan_budget -= len(sec_data)
            sec_va = image_base + sec.VirtualAddress

            valid_insns = 0
            for insn in md.disasm(sec_data, sec_va):
                mnem = insn.mnemonic.lower()
                ops = insn.op_str.lower()
                if mnem != ".byte":
                    valid_insns += 1
                if mnem in ("syscall", "sysenter") or (mnem == "int" and ops.strip() in ("0x2e", "0x80")):
                    direct_syscalls += 1
                if peb_pattern and peb_pattern in ops:
                    peb_walks += 1
                if mnem in ("rdtsc", "rdtscp"):
                    rdtsc_count += 1
                if mnem == "cpuid":
                    cpuid_count += 1

            if is_exec and is_write and valid_insns >= 10:
                rwx_exec_insns += valid_insns
                rwx_section_names.append(sec_name or "<unnamed>")

        out["opcode_signals"] = {
            "direct_syscalls": direct_syscalls,
            "peb_walks": peb_walks,
            "rdtsc_instructions": rdtsc_count,
            "cpuid_instructions": cpuid_count,
            "rwx_decoded_instructions": rwx_exec_insns,
        }

        if direct_syscalls >= 2:
            findings.append(
                Finding(
                    rule_id="DISASM_DIRECT_SYSCALLS",
                    engine="capstone",
                    category="pe_capabilities",
                    title=f"Disassembly detected {direct_syscalls} direct kernel syscall instruction(s)",
                    description=(
                        "Executable section contains direct `syscall`/`sysenter`/`int 0x2e` instructions, "
                        "frequently used by EDR-unhooking malware to bypass user-mode API monitoring."
                    ),
                    severity=RiskLevel.HIGH if direct_syscalls >= 4 else RiskLevel.MEDIUM,
                    score_delta=45 if direct_syscalls >= 4 else 28,
                    mitre_attack=["T1106", "T1562.001"],
                    evidence={"direct_syscall_count": direct_syscalls, "architecture": arch_label},
                )
            )

        if peb_walks >= 1:
            findings.append(
                Finding(
                    rule_id="DISASM_PEB_WALK",
                    engine="capstone",
                    category="pe_capabilities",
                    title=f"Disassembly detected direct PEB access ({peb_pattern}, {peb_walks} site(s))",
                    description=(
                        f"Machine code reads the Process Environment Block via `{peb_pattern}` — commonly used by "
                        "shellcode, custom loaders, and anti-debug routines to walk loaded DLLs or check BeingDebugged."
                    ),
                    severity=RiskLevel.MEDIUM if peb_walks >= 2 else RiskLevel.LOW,
                    score_delta=28 if peb_walks >= 2 else 15,
                    mitre_attack=["T1027.007", "T1622"],
                    evidence={"peb_access_count": peb_walks, "register_expr": peb_pattern},
                )
            )

        if rdtsc_count >= 3 and cpuid_count >= 2:
            findings.append(
                Finding(
                    rule_id="DISASM_ANTI_VM_TIMING",
                    engine="capstone",
                    category="pe_anomaly",
                    title=f"Anti-VM / timing evasion instruction cluster ({rdtsc_count} RDTSC, {cpuid_count} CPUID)",
                    description="Executable code combines repeated RDTSC timestamp counters with CPUID hypervisor queries.",
                    severity=RiskLevel.LOW,
                    score_delta=18,
                    mitre_attack=["T1497.001"],
                    evidence={"rdtsc": rdtsc_count, "cpuid": cpuid_count},
                )
            )

        if rwx_section_names:
            findings.append(
                Finding(
                    rule_id="DISASM_RWX_EXECUTABLE_CODE",
                    engine="capstone",
                    category="pe_anomaly",
                    title=f"Verified executable instructions inside RWX section(s): {', '.join(rwx_section_names)}",
                    description=f"Disassembler decoded {rwx_exec_insns:,} machine instructions inside writable+executable memory.",
                    severity=RiskLevel.MEDIUM,
                    score_delta=25,
                    mitre_attack=["T1027.002"],
                    evidence={"sections": rwx_section_names, "decoded_instructions": rwx_exec_insns},
                )
            )

    finally:
        pe.close()

    return findings, out


def _capstone_disassemble_elf(file_path: Path, max_entry_insns: int = 48) -> tuple[list[Finding], dict[str, Any]]:
    """Disassemble ELF64/ELF32 entry bytes with Capstone."""
    findings: list[Finding] = []
    out: dict[str, Any] = {"available": False, "entry_disassembly": [], "opcode_signals": {}}
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    except ImportError:
        return findings, out

    out["available"] = True
    try:
        raw = file_path.read_bytes()[: 2 * 1024 * 1024]
        if len(raw) < 64 or not raw.startswith(b"\x7fELF"):
            return findings, out
        ei_class = raw[4]
        e_machine = struct.unpack_from("<H", raw, 18)[0]
        if e_machine == 0x3E and ei_class == 2:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            out["architecture"] = "ELF x86-64"
        elif e_machine == 0x03 and ei_class == 1:
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            out["architecture"] = "ELF x86-32"
        else:
            out["architecture"] = f"ELF machine {hex(e_machine)}"
            return findings, out
        md.skipdata = True
        lines = []
        for insn in md.disasm(raw[64:1024], 0x400040):
            lines.append(
                {
                    "address": hex(insn.address),
                    "bytes": insn.bytes.hex(" "),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                }
            )
            if len(lines) >= max_entry_insns:
                break
        out["entry_disassembly"] = lines
    except Exception as exc:
        out["error"] = str(exc)
    return findings, out


def _run_mandiant_capa(file_path: Path) -> tuple[list[Finding], dict[str, Any]]:
    """Run Mandiant FLARE capa static capability extraction (PE, ELF, and .NET)."""
    findings: list[Finding] = []
    out: dict[str, Any] = {"available": False, "capabilities": [], "rules_loaded": 0}

    try:
        import capa.capabilities.common
        import capa.loader
        import capa.main
        import capa.rules
        import capa.version
    except ImportError:
        out["error"] = "flare-capa not installed"
        return findings, out

    out["available"] = True
    out["capa_version"] = getattr(capa.version, "__version__", "unknown")

    rule_dirs: list[Path] = []
    if CAPA_SYNCED_DIR.exists() and any(CAPA_SYNCED_DIR.rglob("*.yml")):
        rule_dirs.append(CAPA_SYNCED_DIR)
        out["ruleset_source"] = "official_mandiant_capa_rules"
    elif CAPA_BUILTIN_DIR.exists() and any(CAPA_BUILTIN_DIR.rglob("*.yml")):
        rule_dirs.append(CAPA_BUILTIN_DIR)
        out["ruleset_source"] = "aegisscan_builtin_starter"
    else:
        out["error"] = "No capa rules directory found."
        return findings, out

    CAPA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    # Redirect vivisect/envi symcache inside AegiScan's writable data dir so restricted homes never fail
    import os

    viv_cache = DEFAULT_DATA_DIR / "viv-cache"
    viv_cache.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("ENVI_SYMCACHE", str(viv_cache))
    # Silence noisy vivisect/capa internal loggers during analysis
    for noisy in ("vivisect", "envi", "vtrace", "capa"):
        logging.getLogger(noisy).setLevel(logging.ERROR)

    extractor: Any = None
    try:
        ruleset = capa.rules.get_rules(rule_dirs, cache_dir=CAPA_CACHE_DIR, enable_cache=True)
        out["rules_loaded"] = len(ruleset.rules)

        # flare-capa 9/10 requires resolving the concrete format & backend explicitly
        auto_fmt = capa.main.get_auto_format(file_path)
        if auto_fmt == capa.loader.FORMAT_DOTNET:
            backend = capa.loader.BACKEND_DOTNET
        else:
            backend = capa.loader.BACKEND_VIV

        used_pefile_fallback = False
        try:
            extractor = capa.loader.get_extractor(
                file_path,
                auto_fmt,
                capa.loader.OS_AUTO,
                backend,
                [],
                should_save_workspace=False,
                disable_progress=True,
            )
        except Exception:
            # Fallback to fast pefile extractor if vivisect rejects an unusual/malformed PE
            if auto_fmt == capa.loader.FORMAT_PE and hasattr(capa.loader, "BACKEND_PEFILE"):
                extractor = capa.loader.get_extractor(
                    file_path,
                    auto_fmt,
                    capa.loader.OS_AUTO,
                    capa.loader.BACKEND_PEFILE,
                    [],
                    should_save_workspace=False,
                    disable_progress=True,
                )
                used_pefile_fallback = True
            else:
                raise

        if used_pefile_fallback and hasattr(capa.capabilities.common, "find_file_capabilities"):
            # flare-capa 10.x restricts PefileFeatureExtractor to file-scope rules only
            file_caps = capa.capabilities.common.find_file_capabilities(ruleset, extractor, {})
            matched_rules = file_caps[0] if isinstance(file_caps, tuple) else getattr(file_caps, "matches", {})
        else:
            caps = capa.capabilities.common.find_capabilities(ruleset, extractor, disable_progress=True)
            matched_rules = caps.matches

        cap_list: list[dict[str, Any]] = []
        high_signal_namespaces = (
            "host-interaction/process/inject",
            "collection/keylog",
            "defense-evasion",
            "anti-analysis",
            "impact",
            "persistence",
            "credential-access",
            "c2",
            "communication/http",
            "linking/runtime-linking",
        )

        for rule_name, matches in matched_rules.items():
            rule_obj = ruleset.rules.get(rule_name)
            if rule_obj is None:
                continue
            meta_r = rule_obj.meta
            if meta_r.get("lib") or meta_r.get("capa/subscope-rule"):
                continue

            ns = str(meta_r.get("namespace", ""))
            attacks_raw = meta_r.get("att&ck", []) or []
            mbc_raw = meta_r.get("mbc", []) or []
            mitre_ids: list[str] = []
            for a in attacks_raw:
                s = str(a)
                if "[" in s and "]" in s:
                    mitre_ids.append(s[s.rfind("[") + 1 : s.rfind("]")])

            cap_entry = {
                "name": rule_name,
                "namespace": ns,
                "mitre_attack": mitre_ids,
                "att&ck_full": [str(a) for a in attacks_raw],
                "mbc": [str(m) for m in mbc_raw],
                "match_count": len(matches),
            }
            cap_list.append(cap_entry)

            # Promote security-relevant capa capabilities into AegiScan Findings with calibrated severity
            is_notable = bool(mitre_ids) or any(ns.startswith(p) for p in high_signal_namespaces)
            if is_notable and len(findings) < 15:
                ns_low = ns.lower()
                name_low = rule_name.lower()
                is_high = any(
                    k in ns_low or k in name_low
                    for k in (
                        "inject",
                        "hollow",
                        "keylog",
                        "ransom",
                        "credential",
                        "lsass",
                        "bypass",
                        "rwx",
                        "shellcode",
                        "c2/",
                    )
                )
                is_medium = not is_high and (
                    ns_low.startswith(
                        (
                            "persistence",
                            "defense-evasion",
                            "impact",
                            "collection/screenshot",
                            "collection/clipboard",
                            "communication/http",
                            "communication/c2",
                        )
                    )
                    or ("anti-analysis" in ns_low and "gettickcount" not in name_low)
                )
                if is_high:
                    sev, delta = RiskLevel.HIGH, 35
                elif is_medium:
                    sev, delta = RiskLevel.MEDIUM, 18
                else:
                    # Routine OS/runtime capabilities (e.g. check OS version, query registry/env,
                    # link function at runtime) are logged transparently as INFO so legitimate
                    # signed binaries aren't over-penalized while analysts still see full context.
                    sev, delta = RiskLevel.INFO, 2

                findings.append(
                    Finding(
                        rule_id=f"CAPA_{rule_name.upper().replace(' ', '_').replace('-', '_')[:48]}",
                        engine="capa",
                        category="pe_capabilities",
                        title=f"Mandiant capa: {rule_name}",
                        description=(
                            f"Function/control-flow static capability detected in namespace '{ns or 'general'}' "
                            f"({len(matches)} code location(s))."
                        ),
                        severity=sev,
                        score_delta=delta,
                        mitre_attack=mitre_ids,
                        evidence={
                            "namespace": ns,
                            "match_count": len(matches),
                            "mbc": cap_entry["mbc"][:5],
                        },
                    )
                )

        cap_list.sort(key=lambda x: (len(x["mitre_attack"]) > 0, x["namespace"], x["name"]), reverse=True)
        out["capabilities"] = cap_list[:100]
        out["capability_count"] = len(cap_list)
    except Exception as exc:
        out["error"] = str(exc)[:300]
    finally:
        # Release any Windows mmap/file handles opened by pefile/dnfile/vivisect inside capa.
        # Vivisect's PE.PE parser holds an unclosed file handle inside a reference cycle until GC.
        if extractor is not None:
            for attr in ("pe", "dn", "binary"):
                obj = getattr(extractor, attr, None)
                close_fn = getattr(obj, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass
            close_ext = getattr(extractor, "close", None)
            if callable(close_ext):
                try:
                    close_ext()
                except Exception:
                    pass
            extractor = None
        gc.collect()

    return findings, out


def run_deep_binary_analysis(file_path: Path) -> dict[str, Any]:
    """Run full on-demand Capstone disassembly + Mandiant capa analysis on a single binary."""
    t0 = time.perf_counter()
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    header = file_path.read_bytes()[:16]
    all_findings: list[Finding] = []
    disasm_meta: dict[str, Any] = {}
    capa_meta: dict[str, Any] = {}

    if header.startswith(b"MZ"):
        d_findings, disasm_meta = _capstone_disassemble_pe(file_path)
        all_findings.extend(d_findings)
        c_findings, capa_meta = _run_mandiant_capa(file_path)
        all_findings.extend(c_findings)
    elif header.startswith(b"\x7fELF"):
        d_findings, disasm_meta = _capstone_disassemble_elf(file_path)
        all_findings.extend(d_findings)
        c_findings, capa_meta = _run_mandiant_capa(file_path)
        all_findings.extend(c_findings)
    else:
        disasm_meta = {"available": True, "skipped": "Not a PE or ELF binary"}
        capa_meta = {"available": True, "skipped": "Not a PE or ELF binary"}

    return {
        "file_path": str(file_path),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "disassembly": disasm_meta,
        "capa": capa_meta,
        "findings": all_findings,
    }
