"""Isolated CPU Emulation (Unicorn Engine) & Generic Static Unpacker for AegiScan by ORED Security.

100% isolated synthetic CPU emulation & passive binary carving — NEVER executes scanned
binaries on the host OS or issues real system calls.

Capabilities:
1. Unicorn Engine x86 / x86-64 isolated RAM emulation with synthetic stack, TEB/PEB,
   and stubbed Win32 IAT hooks (records emulated API traces, detects self-modifying
   code & OEP jumps into newly decrypted RAM, and scans unpacked memory with YARA-X & IOCs).
2. PyInstaller CArchive (MEI) static TOC inspector (spots bundled Python stealers/crypters).
3. Embedded secondary PE (MZ/PE) overlay & payload carver.
4. Single-byte XOR static deobfuscation sweep on high-entropy overlays & small blobs.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import struct
import subprocess
import time
import zlib
from pathlib import Path
from typing import Any, Optional

import pefile

from ..config import DEFAULT_DATA_DIR, PROJECT_ROOT
from ..models import Finding, RiskLevel
from .strings_ioc import extract_iocs_from_bytes
from .yara_engine import scan_bytes_yara

UNICORN_PLUGIN_VERSION = "1.0.0"
UNICORN_PLUGIN_ASSET_NAME = "aegiscan-unicorn-win64.zip"
UNICORN_PLUGIN_PINNED_SHA256 = "6e9f49044a910dea1bcd0a7a809f4c9363dfaef522750dea976a61e1ca9793a3"
UNICORN_PLUGIN_DEFAULT_URL = (
    "https://github.com/oredsecurity/aegiscan/releases/download/v2.2.0/aegiscan-unicorn-win64.zip"
)


def locate_unicorn_plugin() -> Optional[Path]:
    """Locate optional external GPLv2 Unicorn subprocess helper binary (strict process boundary)."""
    env_override = os.environ.get("AEGISCAN_UNICORN_PLUGIN", "").strip()
    if env_override:
        ep = Path(env_override)
        if ep.is_file():
            return ep

    exe_names = ("aegiscan-unicorn.exe", "aegiscan-unicorn")
    search_dirs = [
        PROJECT_ROOT / "plugins" / "unicorn",
        PROJECT_ROOT / "plugins",
        DEFAULT_DATA_DIR / "plugins" / "unicorn",
        DEFAULT_DATA_DIR / "plugins",
    ]
    for d in search_dirs:
        for nm in exe_names:
            cand = d / nm
            if cand.is_file():
                return cand

    for nm in exe_names:
        found = shutil.which(nm)
        if found:
            return Path(found)
    return None


def get_unicorn_plugin_status() -> dict[str, Any]:
    """Return current availability and mode of optional Unicorn CPU emulation."""
    plugin_path = locate_unicorn_plugin()
    py_native = False
    try:
        import unicorn  # noqa: F401

        py_native = True
    except ImportError:
        py_native = False

    if plugin_path is not None:
        mode = "subprocess_plugin"
    elif py_native:
        mode = "python_native"
    else:
        mode = "not_installed"

    return {
        "available": plugin_path is not None or py_native,
        "mode": mode,
        "plugin_installed": plugin_path is not None,
        "plugin_path": str(plugin_path) if plugin_path else None,
        "python_native_available": py_native,
        "plugin_version": UNICORN_PLUGIN_VERSION,
        "asset_name": UNICORN_PLUGIN_ASSET_NAME,
        "pinned_sha256": UNICORN_PLUGIN_PINNED_SHA256,
        "download_url": UNICORN_PLUGIN_DEFAULT_URL,
        "license": "GPL-2.0-only (optional separate subprocess plugin)",
        "install_dir": str(DEFAULT_DATA_DIR / "plugins" / "unicorn"),
    }


def _finalize_emulation_findings(
    report: dict[str, Any],
    unpacked_bytes: bytes,
    yara_rules: Any,
) -> list[Finding]:
    """Build standardized AegiScan findings and YARA/IOC scans from emulated RAM output."""
    findings: list[Finding] = []
    if unpacked_bytes:
        if b"MZ" in unpacked_bytes and b"PE\x00\x00" in unpacked_bytes:
            report["unpacked_pe_found"] = True
            findings.append(
                Finding(
                    rule_id="EMU_UNPACKED_PE_IN_MEMORY",
                    engine="emulator",
                    category="pe_capabilities",
                    title="CPU Emulator unpacked a hidden PE executable in isolated RAM",
                    description=(
                        "Isolated Unicorn CPU emulation observed this binary writing/decrypting a new "
                        "Windows PE executable (MZ/PE) directly in memory — a definitive packer/crypter behavior."
                    ),
                    severity=RiskLevel.CRITICAL,
                    score_delta=78,
                    mitre_attack=["T1027.002", "T1620"],
                    evidence={
                        "instructions_executed": report.get("instructions_executed", 0),
                        "written_bytes": report.get("written_bytes_total", 0),
                        "mode": report.get("mode", "unknown"),
                    },
                )
            )

        if yara_rules is not None:
            ram_yara = scan_bytes_yara(yara_rules, unpacked_bytes, context_label="emulated_ram_dump")
            if ram_yara:
                report["unpacked_yara_hits"] = [f.rule_id for f in ram_yara]
                findings.extend(ram_yara)

        ram_iocs = extract_iocs_from_bytes(unpacked_bytes, max_iocs=20)
        if ram_iocs:
            report["unpacked_iocs"] = [i.model_dump() for i in ram_iocs]

    if report.get("oep_jump_detected"):
        findings.append(
            Finding(
                rule_id="EMU_SELF_MODIFYING_OEP_JUMP",
                engine="emulator",
                category="pe_capabilities",
                title="CPU Emulator detected self-modifying code execution (OEP / unpacked stub jump)",
                description=(
                    "Emulated CPU wrote instructions to memory and then transferred execution into that "
                    "dynamically generated memory — classic runtime unpacker or self-decrypting shellcode behavior."
                ),
                severity=RiskLevel.HIGH,
                score_delta=58,
                mitre_attack=["T1027.002"],
                evidence={
                    "instructions_executed": report.get("instructions_executed", 0),
                    "written_bytes": report.get("written_bytes_total", 0),
                    "api_trace_sample": (report.get("api_trace") or [])[:15],
                    "mode": report.get("mode", "unknown"),
                },
            )
        )

    return findings


def _emulate_via_subprocess_plugin(
    plugin_exe: Path,
    file_path: Path,
    yara_rules: Any = None,
    max_instructions: int = 25000,
    timeout_us: int = 2_000_000,
) -> tuple[list[Finding], dict[str, Any]]:
    """Invoke the optional GPLv2 aegiscan-unicorn helper binary over JSON stdout (arm's-length process boundary)."""
    report: dict[str, Any] = {
        "available": True,
        "mode": "subprocess_plugin",
        "plugin_path": str(plugin_exe),
        "emulated": False,
        "instructions_executed": 0,
        "api_trace": [],
        "self_modifying_detected": False,
        "oep_jump_detected": False,
        "written_bytes_total": 0,
        "unpacked_pe_found": False,
        "unpacked_yara_hits": [],
        "unpacked_iocs": [],
    }
    try:
        proc = subprocess.run(
            [
                str(plugin_exe),
                "--file",
                str(file_path),
                "--max-insns",
                str(max_instructions),
                "--timeout-us",
                str(timeout_us),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=0x08000000 if os.name == "nt" else 0,  # CREATE_NO_WINDOW
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            report["error"] = f"Unicorn plugin exited with code {proc.returncode}"
            return [], report
        payload = json.loads(proc.stdout.strip())
    except subprocess.TimeoutExpired:
        report["error"] = "Unicorn subprocess plugin timed out (15s cap)"
        return [], report
    except Exception as exc:
        report["error"] = f"Unicorn subprocess plugin error: {exc}"
        return [], report

    dump_b64 = payload.pop("unpacked_dump_b64", "") or ""
    report.update(payload)
    report["mode"] = "subprocess_plugin"
    report["plugin_path"] = str(plugin_exe)

    unpacked_bytes = b""
    if dump_b64:
        try:
            unpacked_bytes = base64.b64decode(dump_b64)
        except Exception:
            unpacked_bytes = b""

    findings = _finalize_emulation_findings(report, unpacked_bytes, yara_rules)
    return findings, report

PYINSTALLER_COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
XOR_TARGET_TOKENS = [
    b"This program cannot be run in DOS mode",
    b"Invoke-Expression",
    b"powershell.exe",
    b"https://",
    b"http://",
    b"VirtualAllocEx",
    b"discord.com/api/webhooks/",
]


def _inspect_pyinstaller_archive(raw: bytes) -> Optional[dict[str, Any]]:
    """Passively detect and parse a PyInstaller CArchive TOC without executing anything."""
    tail_window = raw[max(0, len(raw) - 65536) :]
    idx = tail_window.rfind(PYINSTALLER_COOKIE)
    if idx < 0:
        return None
    cookie_pos = max(0, len(raw) - 65536) + idx
    info: dict[str, Any] = {"detected": True, "cookie_offset": cookie_pos, "entries_sample": [], "suspicious_entries": []}

    # PyInstaller v2.1+ cookie struct: 8s (magic) + i (pkg_len) + i (toc_off) + i (toc_len) + i (pyver) + 64s (pylibname) = 88 bytes
    # Older v2.0 cookie: 24 bytes
    try:
        if cookie_pos + 24 <= len(raw):
            _magic, pkg_len, toc_off, toc_len, pyver = struct.unpack_from(">8siiii", raw, cookie_pos)
            info["python_version"] = f"{pyver // 100}.{pyver % 100}" if pyver > 10 else str(pyver)
            pkg_start = cookie_pos + (88 if cookie_pos + 88 <= len(raw) else 24) - pkg_len
            if 0 <= pkg_start < len(raw) and 0 < toc_len <= 4 * 1024 * 1024:
                toc_abs = pkg_start + toc_off
                toc_end = min(len(raw), toc_abs + toc_len)
                pos = toc_abs
                entries: list[str] = []
                suspicious: list[str] = []
                while pos + 18 <= toc_end and len(entries) < 250:
                    entry_len, _dpos, _dlen, _ulen, _cflag, typecode = struct.unpack_from(">iIIIbb", raw, pos)
                    if entry_len < 18 or pos + entry_len > toc_end:
                        break
                    name_raw = raw[pos + 18 : pos + entry_len].split(b"\x00", 1)[0]
                    name = name_raw.decode("utf-8", errors="ignore")
                    if name:
                        entries.append(f"{name} ({chr(typecode) if 32 <= typecode < 127 else typecode})")
                        low = name.lower()
                        if any(k in low for k in ("steal", "grab", "inject", "pyarmor", "rat", "keylog", "crypt", "webhook", "bypass")):
                            suspicious.append(name)
                    pos += entry_len
                info["entry_count"] = len(entries)
                info["entries_sample"] = entries[:30]
                info["suspicious_entries"] = suspicious[:15]
    except Exception:
        pass
    return info


def _carve_embedded_pes(raw: bytes, yara_rules: Any = None) -> tuple[list[Finding], dict[str, Any]]:
    """Carve secondary unencrypted PE binaries embedded inside overlays or resources."""
    findings: list[Finding] = []
    carved: list[dict[str, Any]] = []

    if len(raw) < 4096:
        return findings, {"carved_pe_count": 0, "carved_pes": []}

    # Scan bounded up to 16 MB for secondary MZ headers past offset 1024
    view = raw[: 16 * 1024 * 1024]
    pos = 1024
    while len(carved) < 5:
        hit = view.find(b"MZ", pos)
        if hit < 0 or hit + 0x40 >= len(view):
            break
        pos = hit + 2
        e_lfanew = struct.unpack_from("<I", view, hit + 0x3C)[0]
        if 0x40 <= e_lfanew <= 0x400 and hit + e_lfanew + 24 < len(view):
            if view[hit + e_lfanew : hit + e_lfanew + 4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", view, hit + e_lfanew + 4)[0]
                if machine in (0x014C, 0x8664, 0xAA64):
                    slice_bytes = view[hit : min(len(view), hit + 2 * 1024 * 1024)]
                    y_hits = scan_bytes_yara(yara_rules, slice_bytes, context_label=f"carved_pe@{hex(hit)}") if yara_rules else []
                    findings.extend(y_hits)
                    carved.append(
                        {
                            "offset": hex(hit),
                            "machine": hex(machine),
                            "yara_hits": [h.rule_id for h in y_hits],
                        }
                    )
                    pos = hit + 4096

    if carved:
        findings.append(
            Finding(
                rule_id="UNPACK_EMBEDDED_PE_CARVED",
                engine="unpacker",
                category="pe_anomaly",
                title=f"Embedded secondary PE binary carved inside file ({len(carved)} payload(s))",
                description=(
                    "Static carver discovered an embedded Windows executable (MZ/PE) inside this file's "
                    "resources or overlay — common in droppers and trojanized wrappers."
                ),
                severity=RiskLevel.MEDIUM,
                score_delta=28,
                mitre_attack=["T1027.009"],
                evidence={"carved_pes": carved},
            )
        )

    return findings, {"carved_pe_count": len(carved), "carved_pes": carved}


def _xor_deobfuscation_sweep(sample: bytes) -> list[dict[str, Any]]:
    """Test single-byte XOR keys (1..255) on bounded high-entropy blobs to uncover obfuscated payloads."""
    if not sample or len(sample) < 32:
        return []
    buf = sample[:65536]
    hits: list[dict[str, Any]] = []
    # Fast targeted check: XOR each known plaintext token against keys 1..255 and search in buf
    for key in range(1, 256):
        for tok in XOR_TARGET_TOKENS:
            encoded = bytes(b ^ key for b in tok)
            pos = buf.find(encoded)
            if pos >= 0:
                # Decode a preview window around the match
                win_start = max(0, pos - 16)
                win_end = min(len(buf), pos + len(tok) + 64)
                decoded_win = bytes(b ^ key for b in buf[win_start:win_end])
                preview = decoded_win.decode("ascii", errors="ignore").strip()
                hits.append(
                    {
                        "xor_key": hex(key),
                        "offset": hex(pos),
                        "matched_token": tok.decode("ascii", errors="ignore"),
                        "decoded_preview": preview[:120],
                    }
                )
                if len(hits) >= 8:
                    return hits
                break
    return hits


def emulate_pe_in_unicorn(
    file_path: Path,
    raw_bytes: Optional[bytes] = None,
    yara_rules: Any = None,
    max_instructions: int = 25000,
    timeout_us: int = 2_000_000,
) -> tuple[list[Finding], dict[str, Any]]:
    """Safely emulate x86 / x86-64 PE entry-point execution inside an isolated Unicorn CPU VM.

    Prefers the external GPLv2 subprocess helper plugin (`aegiscan-unicorn.exe`) when present
    for license separation and crash isolation; falls back to in-process Python `unicorn` if installed.
    """
    plugin_exe = locate_unicorn_plugin()
    if plugin_exe is not None and file_path.is_file():
        return _emulate_via_subprocess_plugin(
            plugin_exe,
            file_path,
            yara_rules=yara_rules,
            max_instructions=max_instructions,
            timeout_us=timeout_us,
        )

    findings: list[Finding] = []
    report: dict[str, Any] = {
        "available": False,
        "mode": "not_installed",
        "emulated": False,
        "instructions_executed": 0,
        "api_trace": [],
        "self_modifying_detected": False,
        "oep_jump_detected": False,
        "written_bytes_total": 0,
        "unpacked_pe_found": False,
        "unpacked_yara_hits": [],
        "unpacked_iocs": [],
    }

    try:
        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_CODE,
            UC_HOOK_MEM_READ_UNMAPPED,
            UC_HOOK_MEM_WRITE,
            UC_HOOK_MEM_WRITE_UNMAPPED,
            UC_MODE_32,
            UC_MODE_64,
            UC_PROT_ALL,
            Uc,
        )
        from unicorn.x86_const import (
            UC_X86_REG_EAX,
            UC_X86_REG_EBP,
            UC_X86_REG_ESP,
            UC_X86_REG_RAX,
            UC_X86_REG_RBP,
            UC_X86_REG_RCX,
            UC_X86_REG_RDX,
            UC_X86_REG_RSP,
        )
    except ImportError:
        report["error"] = (
            "Optional Unicorn CPU Emulation plugin (GPLv2) is not installed. "
            "Install in one click under AI & Plugins, or run: aegiscan plugin-install unicorn"
        )
        report["plugin_installable"] = True
        return findings, report

    report["available"] = True
    report["mode"] = "python_native"
    data = raw_bytes if raw_bytes is not None else file_path.read_bytes()
    if len(data) > 64 * 1024 * 1024:
        report["skipped"] = "Binary exceeds 64 MB emulation mapping cap"
        return findings, report

    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception as exc:
        report["error"] = f"PE parse error: {exc}"
        return findings, report

    try:
        machine = pe.FILE_HEADER.Machine
        if machine == 0x8664:
            is_64 = True
            mode = UC_MODE_64
            report["architecture"] = "x86-64"
        elif machine == 0x14C:
            is_64 = False
            mode = UC_MODE_32
            report["architecture"] = "x86-32"
        else:
            report["skipped"] = f"Unsupported CPU architecture for emulation: {hex(machine)}"
            return findings, report

        # Map PE image into clean synthetic low-4GB address space (avoids Windows QEMU/Unicorn high-VA SEH faults)
        base = 0x10000000
        img_size = max(0x10000, ((pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) // 0x1000) * 0x1000)
        if img_size > 48 * 1024 * 1024:
            report["skipped"] = f"Image SizeOfImage ({img_size // (1024*1024)} MB) exceeds emulation cap"
            return findings, report

        mu = Uc(UC_ARCH_X86, mode)
        mu.mem_map(base, img_size, UC_PROT_ALL)

        # Write headers and sections
        hdr_size = min(pe.OPTIONAL_HEADER.SizeOfHeaders, len(data), img_size)
        mu.mem_write(base, data[:hdr_size])
        for sec in pe.sections:
            sec_va = base + sec.VirtualAddress
            sec_data = sec.get_data()
            if sec_data and (sec.VirtualAddress + len(sec_data)) <= img_size:
                mu.mem_write(sec_va, sec_data)

        # Map synthetic stack (1 MB)
        stack_base = 0x00400000
        stack_size = 0x100000
        mu.mem_map(stack_base, stack_size, UC_PROT_ALL)
        sp = stack_base + stack_size - 0x2000
        if is_64:
            mu.reg_write(UC_X86_REG_RSP, sp)
            mu.reg_write(UC_X86_REG_RBP, sp)
        else:
            mu.reg_write(UC_X86_REG_ESP, sp)
            mu.reg_write(UC_X86_REG_EBP, sp)

        # Map synthetic IAT API stubs page (64 KB) so calls to imported Win32 APIs are traced safely!
        stub_base = 0x70000000
        stub_size = 0x10000
        mu.mem_map(stub_base, stub_size, UC_PROT_ALL)
        mu.mem_write(stub_base, b"\xc3" * stub_size)  # Fill with `ret` instructions

        stub_map: dict[int, str] = {}
        stub_cursor = stub_base
        ptr_fmt = "<Q" if is_64 else "<I"
        ptr_size = 8 if is_64 else 4

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("ascii", errors="ignore") if entry.dll else "unknown.dll"
                for imp in entry.imports:
                    if stub_cursor + 16 >= stub_base + stub_size:
                        break
                    fn_name = imp.name.decode("ascii", errors="ignore") if imp.name else f"ord_{imp.ordinal}"
                    stub_addr = stub_cursor
                    stub_cursor += 16
                    stub_map[stub_addr] = f"{dll_name}!{fn_name}"
                    # Patch IAT slot in emulated image to point to our synthetic stub
                    try:
                        iat_rva = imp.address - pe.OPTIONAL_HEADER.ImageBase
                        if 0 <= iat_rva <= img_size - ptr_size:
                            mu.mem_write(base + iat_rva, struct.pack(ptr_fmt, stub_addr))
                    except Exception:
                        pass

        # Map synthetic heap pool returned by emulated VirtualAlloc / HeapAlloc
        heap_base = 0x30000000
        heap_size = 0x200000
        mu.mem_map(heap_base, heap_size, UC_PROT_ALL)
        heap_cursor = [heap_base]

        # Tracking state during emulation
        written_ranges: list[tuple[int, int]] = []
        written_pages: set[int] = set()
        api_trace: list[str] = []
        insn_count = [0]
        oep_jump = [False]
        stop_reason = ["completed"]

        def _hook_mem_write(_uc: Any, _access: Any, address: int, size: int, _value: int, _user: Any) -> None:
            # Ignore ordinary stack writes; track heap & PE-image self-modifying writes!
            if not (stack_base <= address < stack_base + stack_size):
                written_pages.add(address & ~0xFFF)
                if len(written_ranges) < 20000:
                    written_ranges.append((address, size))

        def _hook_code(uc: Any, address: int, _size: int, _user: Any) -> None:
            insn_count[0] += 1
            if insn_count[0] >= max_instructions:
                stop_reason[0] = "instruction_budget_reached"
                uc.emu_stop()
                return

            # Intercept calls into synthetic IAT Win32 API stubs
            if address in stub_map:
                api_name = stub_map[address]
                if len(api_trace) < 120:
                    api_trace.append(api_name)
                # Return synthetic non-null heap buffer for allocators, 1 for generic success
                low_fn = api_name.lower()
                ret_val = 1
                if any(k in low_fn for k in ("virtualalloc", "heapalloc", "malloc", "globalalloc", "localalloc")):
                    ret_val = heap_cursor[0]
                    heap_cursor[0] = min(heap_base + heap_size - 0x1000, heap_cursor[0] + 0x10000)
                if is_64:
                    uc.reg_write(UC_X86_REG_RAX, ret_val)
                else:
                    uc.reg_write(UC_X86_REG_EAX, ret_val)
                return

            # Self-modifying code / OEP detection: CPU jumped into a page written during emulation!
            if (address & ~0xFFF) in written_pages and not (stack_base <= address < stack_base + stack_size):
                oep_jump[0] = True

        def _hook_unmapped(uc: Any, _access: Any, address: int, _size: int, _value: int, _user: Any) -> bool:
            stop_reason[0] = f"unmapped_mem_{hex(address)}"
            uc.emu_stop()
            return False

        mu.hook_add(UC_HOOK_MEM_WRITE, _hook_mem_write)
        mu.hook_add(UC_HOOK_CODE, _hook_code)
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, _hook_unmapped)

        entry_va = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
        report["entry_va"] = hex(entry_va)

        try:
            mu.emu_start(entry_va, base + img_size, timeout=timeout_us, count=max_instructions)
        except Exception as exc:
            stop_reason[0] = f"emu_halt: {str(exc)[:100]}"

        report["emulated"] = True
        report["instructions_executed"] = insn_count[0]
        report["stop_reason"] = stop_reason[0]
        report["api_trace"] = api_trace
        report["written_bytes_total"] = sum(sz for _, sz in written_ranges)
        report["written_page_count"] = len(written_pages)
        report["oep_jump_detected"] = oep_jump[0]
        report["self_modifying_detected"] = bool(
            oep_jump[0]
            or any(base <= pg < base + img_size for pg in written_pages) and report["written_bytes_total"] >= 256
        )

        # Dump modified RAM pages (bounded to 1 MB) and scan unpacked bytes for hidden PEs, YARA hits, and IOCs!
        unpacked_blob = bytearray()
        for pg in sorted(written_pages)[:256]:
            try:
                unpacked_blob.extend(mu.mem_read(pg, 0x1000))
            except Exception:
                continue

        if unpacked_blob:
            unpacked_bytes = bytes(unpacked_blob)
            # Check if emulation decrypted a secondary MZ/PE image in RAM
            if b"MZ" in unpacked_bytes and b"PE\x00\x00" in unpacked_bytes:
                report["unpacked_pe_found"] = True
                findings.append(
                    Finding(
                        rule_id="EMU_UNPACKED_PE_IN_MEMORY",
                        engine="emulator",
                        category="pe_capabilities",
                        title="CPU Emulator unpacked a hidden PE executable in isolated RAM",
                        description=(
                            "Isolated Unicorn CPU emulation observed this binary writing/decrypting a new "
                            "Windows PE executable (MZ/PE) directly in memory — a definitive packer/crypter behavior."
                        ),
                        severity=RiskLevel.CRITICAL,
                        score_delta=78,
                        mitre_attack=["T1027.002", "T1620"],
                        evidence={
                            "instructions_executed": insn_count[0],
                            "written_bytes": report["written_bytes_total"],
                        },
                    )
                )

            if yara_rules is not None:
                ram_yara = scan_bytes_yara(yara_rules, unpacked_bytes, context_label="emulated_ram_dump")
                if ram_yara:
                    report["unpacked_yara_hits"] = [f.rule_id for f in ram_yara]
                    findings.extend(ram_yara)

            ram_iocs = extract_iocs_from_bytes(unpacked_bytes, max_iocs=20)
            if ram_iocs:
                report["unpacked_iocs"] = [i.model_dump() for i in ram_iocs]

        if oep_jump[0]:
            findings.append(
                Finding(
                    rule_id="EMU_SELF_MODIFYING_OEP_JUMP",
                    engine="emulator",
                    category="pe_capabilities",
                    title="CPU Emulator detected self-modifying code execution (OEP / unpacked stub jump)",
                    description=(
                        "Emulated CPU wrote instructions to memory and then transferred execution into that "
                        "dynamically generated memory — classic runtime unpacker or self-decrypting shellcode behavior."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=58,
                    mitre_attack=["T1027.002"],
                    evidence={
                        "instructions_executed": insn_count[0],
                        "written_bytes": report["written_bytes_total"],
                        "api_trace_sample": api_trace[:15],
                    },
                )
            )

    finally:
        pe.close()

    return findings, report


def run_emulation_and_unpacking(file_path: Path, yara_rules: Any = None) -> dict[str, Any]:
    """Run full isolated Unicorn CPU emulation + static PyInstaller/PE/XOR unpackers."""
    t0 = time.perf_counter()
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    raw = file_path.read_bytes()
    findings: list[Finding] = []

    # 1. PyInstaller CArchive static inspection
    pyinst = _inspect_pyinstaller_archive(raw)
    if pyinst and pyinst.get("suspicious_entries"):
        findings.append(
            Finding(
                rule_id="UNPACK_PYINSTALLER_SUSPICIOUS_MODULES",
                engine="unpacker",
                category="pe_capabilities",
                title=f"PyInstaller bundle contains suspicious module(s): {', '.join(pyinst['suspicious_entries'][:5])}",
                description="Static CArchive TOC unpacking detected suspicious Python module names bundled inside a PyInstaller executable.",
                severity=RiskLevel.HIGH,
                score_delta=50,
                mitre_attack=["T1027.002"],
                evidence={"suspicious_entries": pyinst["suspicious_entries"]},
            )
        )

    # 2. Embedded PE carving
    carve_findings, carve_meta = _carve_embedded_pes(raw, yara_rules=yara_rules)
    findings.extend(carve_findings)

    # 3. Single-byte XOR sweep on overlay/tail or small binary
    xor_sample = raw[-65536:] if len(raw) > 65536 else raw
    xor_hits = _xor_deobfuscation_sweep(xor_sample)
    if xor_hits:
        findings.append(
            Finding(
                rule_id="UNPACK_XOR_OBFUSCATED_PAYLOAD",
                engine="unpacker",
                category="pe_capabilities",
                title=f"Single-byte XOR obfuscated payload uncovered (key {xor_hits[0]['xor_key']})",
                description=(
                    f"Static XOR deobfuscator uncovered hidden plaintext '{xor_hits[0]['matched_token']}' "
                    f"encoded with XOR key {xor_hits[0]['xor_key']}."
                ),
                severity=RiskLevel.HIGH,
                score_delta=60,
                mitre_attack=["T1027"],
                evidence={"xor_hits": xor_hits[:5]},
            )
        )

    # 4. Isolated Unicorn CPU Emulation (for PE binaries)
    emu_meta: dict[str, Any] = {"available": True, "emulated": False, "skipped": "Not a PE binary"}
    if raw.startswith(b"MZ"):
        emu_findings, emu_meta = emulate_pe_in_unicorn(file_path, raw_bytes=raw, yara_rules=yara_rules)
        findings.extend(emu_findings)

    return {
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "emulation": emu_meta,
        "pyinstaller": pyinst,
        "carving": carve_meta,
        "xor_hits": xor_hits,
        "findings": findings,
    }
