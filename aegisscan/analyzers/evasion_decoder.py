"""Advanced Static Evasion & Binary Intelligence Analyzer.

Strictly read-only, zero host execution, 100% offline.
Catches modern custom-compiled C/C++/Go/Rust implants that evade traditional hash/YARA AVs:
1. Precomputed API-Hashing Scanner (HashDB-style: ROR13, Fewer ROR13, DJB2, FNV-1a, CRC32)
2. Direct & Indirect x64 Syscall Stub Detector (Hell's Gate / Halo's Gate / SysWhispers) + PEB walks
3. FLARE FLOSS-style Stack-String Reconstruction & 255-Key Fast Single-Byte XOR String Decoder
   (feeds decoded strings directly back into YARA-X and IOC extraction)
4. Go (.gopclntab) & Rust (.cargo crate fingerprint) Binary Inspector
"""

from __future__ import annotations

import base64
import gzip
import re
import struct
import zlib
from pathlib import Path
from typing import Any, Optional

import pefile

from ..models import Finding, RiskLevel

IMAGE_SCN_MEM_EXECUTE = 0x20000000

# Legitimate Windows system DLLs that legitimately contain syscall stubs
SYSTEM_SYSCALL_DLLS = {"ntdll.dll", "win32u.dll", "ntoskrnl.exe", "hal.dll", "win32k.sys", "win32kfull.sys"}

# ~105 highest-signal Win32 / NT APIs commonly resolved by hash in custom C/C++/asm loaders
SENSITIVE_WIN_APIS: tuple[tuple[str, str], ...] = (
    ("kernel32.dll", "VirtualAlloc"),
    ("kernel32.dll", "VirtualAllocEx"),
    ("kernel32.dll", "VirtualProtect"),
    ("kernel32.dll", "VirtualProtectEx"),
    ("kernel32.dll", "WriteProcessMemory"),
    ("kernel32.dll", "ReadProcessMemory"),
    ("kernel32.dll", "CreateRemoteThread"),
    ("kernel32.dll", "CreateRemoteThreadEx"),
    ("kernel32.dll", "OpenProcess"),
    ("kernel32.dll", "QueueUserAPC"),
    ("kernel32.dll", "SetThreadContext"),
    ("kernel32.dll", "GetThreadContext"),
    ("kernel32.dll", "ResumeThread"),
    ("kernel32.dll", "SuspendThread"),
    ("kernel32.dll", "LoadLibraryA"),
    ("kernel32.dll", "LoadLibraryW"),
    ("kernel32.dll", "LoadLibraryExA"),
    ("kernel32.dll", "LoadLibraryExW"),
    ("kernel32.dll", "GetProcAddress"),
    ("kernel32.dll", "CreateProcessA"),
    ("kernel32.dll", "CreateProcessW"),
    ("kernel32.dll", "WinExec"),
    ("kernel32.dll", "CreatePipe"),
    ("kernel32.dll", "PeekNamedPipe"),
    ("kernel32.dll", "CreateToolhelp32Snapshot"),
    ("kernel32.dll", "Process32First"),
    ("kernel32.dll", "Process32Next"),
    ("kernel32.dll", "IsDebuggerPresent"),
    ("kernel32.dll", "CheckRemoteDebuggerPresent"),
    ("kernel32.dll", "CreateThread"),
    ("kernel32.dll", "WaitForSingleObject"),
    ("kernel32.dll", "GetModuleHandleA"),
    ("kernel32.dll", "GetModuleHandleW"),
    ("kernel32.dll", "HeapAlloc"),
    ("kernel32.dll", "RtlMoveMemory"),
    ("kernel32.dll", "SetFileAttributesW"),
    ("kernel32.dll", "DeleteFileW"),
    ("ntdll.dll", "NtAllocateVirtualMemory"),
    ("ntdll.dll", "ZwAllocateVirtualMemory"),
    ("ntdll.dll", "NtWriteVirtualMemory"),
    ("ntdll.dll", "ZwWriteVirtualMemory"),
    ("ntdll.dll", "NtProtectVirtualMemory"),
    ("ntdll.dll", "ZwProtectVirtualMemory"),
    ("ntdll.dll", "NtCreateThreadEx"),
    ("ntdll.dll", "ZwCreateThreadEx"),
    ("ntdll.dll", "NtUnmapViewOfSection"),
    ("ntdll.dll", "ZwUnmapViewOfSection"),
    ("ntdll.dll", "NtMapViewOfSection"),
    ("ntdll.dll", "NtCreateSection"),
    ("ntdll.dll", "NtOpenProcess"),
    ("ntdll.dll", "NtQueueApcThread"),
    ("ntdll.dll", "NtSetContextThread"),
    ("ntdll.dll", "NtResumeThread"),
    ("ntdll.dll", "NtQueryInformationProcess"),
    ("ntdll.dll", "NtSetInformationThread"),
    ("ntdll.dll", "NtQuerySystemInformation"),
    ("ntdll.dll", "RtlCreateUserThread"),
    ("ntdll.dll", "LdrLoadDll"),
    ("ntdll.dll", "LdrGetProcedureAddress"),
    ("ntdll.dll", "EtwEventWrite"),
    ("ntdll.dll", "EtwEventWriteFull"),
    ("amsi.dll", "AmsiScanBuffer"),
    ("amsi.dll", "AmsiOpenSession"),
    ("winhttp.dll", "WinHttpOpen"),
    ("winhttp.dll", "WinHttpConnect"),
    ("winhttp.dll", "WinHttpOpenRequest"),
    ("winhttp.dll", "WinHttpSendRequest"),
    ("winhttp.dll", "WinHttpReceiveResponse"),
    ("winhttp.dll", "WinHttpReadData"),
    ("wininet.dll", "InternetOpenA"),
    ("wininet.dll", "InternetOpenW"),
    ("wininet.dll", "InternetConnectA"),
    ("wininet.dll", "InternetConnectW"),
    ("wininet.dll", "InternetOpenUrlA"),
    ("wininet.dll", "InternetOpenUrlW"),
    ("wininet.dll", "HttpOpenRequestA"),
    ("wininet.dll", "HttpOpenRequestW"),
    ("wininet.dll", "HttpSendRequestA"),
    ("wininet.dll", "HttpSendRequestW"),
    ("wininet.dll", "InternetReadFile"),
    ("urlmon.dll", "URLDownloadToFileA"),
    ("urlmon.dll", "URLDownloadToFileW"),
    ("ws2_32.dll", "WSAStartup"),
    ("ws2_32.dll", "WSASocketA"),
    ("ws2_32.dll", "WSASocketW"),
    ("ws2_32.dll", "WSAConnect"),
    ("ws2_32.dll", "connect"),
    ("ws2_32.dll", "closesocket"),
    ("advapi32.dll", "OpenProcessToken"),
    ("advapi32.dll", "AdjustTokenPrivileges"),
    ("advapi32.dll", "LookupPrivilegeValueA"),
    ("advapi32.dll", "LookupPrivilegeValueW"),
    ("advapi32.dll", "RegSetValueExA"),
    ("advapi32.dll", "RegSetValueExW"),
    ("advapi32.dll", "CreateServiceA"),
    ("advapi32.dll", "CreateServiceW"),
    ("advapi32.dll", "StartServiceA"),
    ("advapi32.dll", "CryptEncrypt"),
    ("advapi32.dll", "CryptDecrypt"),
    ("advapi32.dll", "CredEnumerateA"),
    ("advapi32.dll", "CredEnumerateW"),
    ("crypt32.dll", "CryptUnprotectData"),
    ("dbghelp.dll", "MiniDumpWriteDump"),
    ("user32.dll", "SetWindowsHookExA"),
    ("user32.dll", "SetWindowsHookExW"),
    ("user32.dll", "GetAsyncKeyState"),
    ("user32.dll", "GetClipboardData"),
    ("shell32.dll", "ShellExecuteA"),
    ("shell32.dll", "ShellExecuteW"),
)


def ror13_hash(name: str) -> int:
    """Standard 32-bit ROR13 hash over ASCII function name."""
    h = 0
    for b in name.encode("ascii"):
        h = (((h >> 13) | (h << 19)) + b) & 0xFFFFFFFF
    return h


def ror13_fewer_hash(dll: str, func: str) -> int:
    """Stephen Fewer (Metasploit / Cobalt Strike) ROR13(upper UTF-16LE DLL+NUL) + ROR13(func+NUL)."""
    mh = 0
    for b in (dll.upper() + "\x00").encode("utf-16le"):
        mh = (((mh >> 13) | (mh << 19)) + b) & 0xFFFFFFFF
    fh = 0
    for b in (func + "\x00").encode("ascii"):
        fh = (((fh >> 13) | (fh << 19)) + b) & 0xFFFFFFFF
    return (mh + fh) & 0xFFFFFFFF


def djb2_hash(name: str) -> int:
    """Classic Bernstein DJB2 32-bit string hash."""
    h = 5381
    for b in name.encode("ascii"):
        h = (((h << 5) + h) + b) & 0xFFFFFFFF
    return h


def fnv1a_hash(name: str) -> int:
    """32-bit FNV-1a hash."""
    h = 0x811C9DC5
    for b in name.encode("ascii"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def crc32_hash(name: str) -> int:
    """Standard IEEE 802.3 CRC32 of API name."""
    return zlib.crc32(name.encode("ascii")) & 0xFFFFFFFF


def _build_hash_tables() -> dict[str, dict[int, str]]:
    tables: dict[str, dict[int, str]] = {
        "ror13": {},
        "ror13_fewer": {},
        "djb2": {},
        "fnv1a": {},
        "crc32": {},
    }
    for dll, func in SENSITIVE_WIN_APIS:
        for algo, val in (
            ("ror13", ror13_hash(func)),
            ("ror13_fewer", ror13_fewer_hash(dll, func)),
            ("djb2", djb2_hash(func)),
            ("fnv1a", fnv1a_hash(func)),
            ("crc32", crc32_hash(func)),
        ):
            if val > 0x00010000 and val != 0xFFFFFFFF:
                tables[algo][val] = f"{dll}!{func}"
    return tables


API_HASH_TABLES: dict[str, dict[int, str]] = _build_hash_tables()

# High-value markers for XOR de-obfuscation & stack-string severity escalation
SUSPICIOUS_DECODED_MARKERS: tuple[bytes, ...] = (
    b"http://",
    b"https://",
    b"powershell",
    b"cmd.exe",
    b"VirtualAllocEx",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"NtAllocateVirtualMemory",
    b"AmsiScanBuffer",
    b"EtwEventWrite",
    b"LoadLibraryA",
    b"LoadLibraryW",
    b"GetProcAddress",
    b"WinHttpOpen",
    b"InternetOpen",
    b"URLDownloadToFile",
    b"ws2_32.dll",
    b"winhttp.dll",
    b"amsi.dll",
    b"CurrentVersion\\Run",
    b"Login Data",
    b"vssadmin",
    b"MiniDumpWriteDump",
)

SUSPICIOUS_STACK_RE = re.compile(
    r"(?:https?://|powershell|cmd\.exe|amsi\.dll|winhttp|ws2_32|ntdll\.dll|kernel32|"
    r"VirtualAlloc|WriteProcessMemory|CreateRemoteThread|NtAllocate|LoadLibrary|GetProcAddress|"
    r"CurrentVersion\\Run|Login Data|vssadmin|\b(?:\d{1,3}\.){3}\d{1,3}\b)",
    re.IGNORECASE,
)

# Precomputed 255 single-byte XOR translation tables (C-speed in bytes.translate)
_XOR_TABLES: list[tuple[int, bytes]] = [
    (key, bytes(b ^ key for b in range(256))) for key in range(1, 256)
]

_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{6,220}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def scan_api_hashes_and_syscalls(
    file_path: Path,
    raw_bytes: bytes,
    pe: Optional[pefile.PE] = None,
    is_signed_valid: bool = False,
) -> tuple[list[Finding], dict[str, Any]]:
    """Scan PE sections for precomputed Win32/NT API hashes and direct/indirect syscall stubs."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    own_pe = False

    if pe is None:
        try:
            pe = pefile.PE(data=raw_bytes, fast_load=True)
            own_pe = True
        except Exception:
            return findings, meta

    try:
        # 1. Precomputed API-Hash Scan across .text / .rdata / .data (up to 512 KB total)
        all_u32: set[int] = set()
        scan_budget = 512 * 1024
        for sec in pe.sections:
            if scan_budget <= 0:
                break
            sec_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace").strip().lower()
            is_exec = bool(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)
            if not is_exec and sec_name not in (".rdata", ".data", ".rodata", "rdata", "data"):
                continue
            chunk = sec.get_data()[: min(sec.SizeOfRawData, scan_budget, 256 * 1024)]
            scan_budget -= len(chunk)
            if len(chunk) < 4:
                continue
            # Aligned 32-bit constants (covers .rdata hash tables & aligned pools)
            n_aligned = len(chunk) // 4
            if n_aligned > 0:
                all_u32.update(struct.unpack_from(f"<{n_aligned}I", chunk, 0))
            # Unaligned x86/x64 immediate 32-bit operands in executable sections (push/mov/cmp imm32)
            if is_exec and len(chunk) <= 196 * 1024:
                for off in (1, 2, 3):
                    n_un = (len(chunk) - off) // 4
                    if n_un > 0:
                        all_u32.update(struct.unpack_from(f"<{n_un}I", chunk, off))

        best_algo = ""
        best_hits: list[dict[str, str]] = []
        algo_summary: dict[str, list[str]] = {}
        for algo, table in API_HASH_TABLES.items():
            matched_vals = all_u32.intersection(table.keys())
            if len(matched_vals) >= 3:
                resolved = sorted((table[v], f"0x{v:08x}") for v in matched_vals)
                algo_summary[algo] = [r[0] for r in resolved]
                if len(resolved) > len(best_hits):
                    best_algo = algo
                    best_hits = [{"api": api, "hash": hx} for api, hx in resolved]

        if best_hits:
            meta["api_hashing"] = {
                "algorithm": best_algo,
                "matched_count": len(best_hits),
                "resolved_apis": best_hits[:24],
                "all_algorithms": algo_summary,
            }
            cnt = len(best_hits)
            findings.append(
                Finding(
                    rule_id="EVASION_API_HASHING",
                    engine="evasion",
                    category="evasion",
                    title=f"Dynamic WinAPI hashing detected ({best_algo.upper()}: {cnt} sensitive APIs resolved)",
                    description=(
                        f"Binary embeds {cnt} precomputed {best_algo.upper()} API hashes corresponding to sensitive "
                        "Win32/NT functions — a primary technique used by custom C/C++ loaders, Cobalt Strike, and "
                        "Sliver implants to hide imports from static AV."
                    ),
                    severity=RiskLevel.CRITICAL if cnt >= 5 else RiskLevel.HIGH,
                    score_delta=78 if cnt >= 5 else 58,
                    mitre_attack=["T1027.007", "T1106"],
                    evidence={
                        "algorithm": best_algo,
                        "count": cnt,
                        "resolved_apis": [h["api"] for h in best_hits[:16]],
                        "sample_hashes": best_hits[:10],
                    },
                )
            )

        # 2. Direct & Indirect x64 Syscall Stub + PEB-Walk Scan (Capstone, bounded 128 KB)
        if file_path.name.lower() not in SYSTEM_SYSCALL_DLLS:
            try:
                from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

                machine = pe.FILE_HEADER.Machine
                if machine in (0x8664, 0x14C):
                    is_x64 = machine == 0x8664
                    md = Cs(CS_ARCH_X86, CS_MODE_64 if is_x64 else CS_MODE_32)
                    md.skipdata = True
                    image_base = pe.OPTIONAL_HEADER.ImageBase
                    peb_expr = "gs:[0x60]" if is_x64 else "fs:[0x30]"

                    direct_stubs: list[dict[str, Any]] = []
                    indirect_stubs: list[dict[str, Any]] = []
                    peb_sites: list[str] = []
                    code_budget = 128 * 1024

                    for sec in pe.sections:
                        if not (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) or code_budget <= 0:
                            continue
                        sec_data = sec.get_data()[: min(sec.SizeOfRawData, code_budget)]
                        code_budget -= len(sec_data)
                        sec_va = image_base + sec.VirtualAddress

                        insns = list(md.disasm(sec_data, sec_va))
                        for idx, insn in enumerate(insns):
                            mnem = insn.mnemonic.lower()
                            ops = insn.op_str.lower()
                            if peb_expr in ops:
                                peb_sites.append(hex(insn.address))

                            # Look for canonical x64 Windows syscall prologue: mov r10, rcx
                            if is_x64 and mnem == "mov" and ops.replace(" ", "") == "r10,rcx":
                                ssn_val: Optional[str] = None
                                window = insns[idx + 1 : idx + 8]
                                for w in window:
                                    wm = w.mnemonic.lower()
                                    wo = w.op_str.lower().replace(" ", "")
                                    if wm == "mov" and (wo.startswith("eax,") or wo.startswith("ax,")):
                                        ssn_val = w.op_str.split(",", 1)[-1].strip()
                                    elif wm in ("syscall", "sysenter") or (wm == "int" and wo == "0x2e"):
                                        direct_stubs.append(
                                            {"address": hex(insn.address), "ssn": ssn_val or "dynamic"}
                                        )
                                        break
                                    elif wm == "jmp" and ssn_val is not None and not wo.startswith("0x"):
                                        indirect_stubs.append(
                                            {"address": hex(insn.address), "ssn": ssn_val, "target": w.op_str}
                                        )
                                        break

                    meta["syscall_evasion"] = {
                        "direct_stubs": direct_stubs[:12],
                        "indirect_stubs": indirect_stubs[:12],
                        "peb_walk_sites": len(peb_sites),
                    }

                    total_stubs = len(direct_stubs) + len(indirect_stubs)
                    if direct_stubs or len(indirect_stubs) >= 2:
                        stub_kind = "direct" if direct_stubs else "indirect"
                        findings.append(
                            Finding(
                                rule_id="EVASION_SYSCALL_STUB",
                                engine="evasion",
                                category="evasion",
                                title=f"Hell's Gate / SysWhispers {stub_kind} syscall stub(s) detected ({total_stubs})",
                                description=(
                                    "Executable section contains manual Windows x64 syscall prologue stubs "
                                    "(`mov r10, rcx; mov eax, <SSN>; syscall/jmp`), used to invoke NT kernel "
                                    "APIs directly and bypass user-mode EDR/AV hooks."
                                ),
                                severity=RiskLevel.CRITICAL if total_stubs >= 2 else RiskLevel.HIGH,
                                score_delta=74 if total_stubs >= 2 else 56,
                                mitre_attack=["T1106", "T1562.001"],
                                evidence={
                                    "direct_stubs": direct_stubs[:8],
                                    "indirect_stubs": indirect_stubs[:8],
                                    "peb_walk_sites": len(peb_sites),
                                },
                            )
                        )
                    elif len(peb_sites) >= 2 and not is_signed_valid:
                        findings.append(
                            Finding(
                                rule_id="EVASION_PEB_WALK",
                                engine="evasion",
                                category="evasion",
                                title=f"Direct PEB memory access ({peb_expr}) detected at {len(peb_sites)} code site(s)",
                                description=(
                                    f"Executable code manually accesses the Process Environment Block via `{peb_expr}`, "
                                    "commonly used to walk loaded DLL exports without IAT imports or evade debuggers."
                                ),
                                severity=RiskLevel.MEDIUM,
                                score_delta=26,
                                mitre_attack=["T1027.007", "T1622"],
                                evidence={"peb_expr": peb_expr, "addresses": peb_sites[:10]},
                            )
                        )
            except ImportError:
                pass
    finally:
        if own_pe and pe is not None:
            pe.close()

    return findings, meta


def decode_obfuscated_strings(
    raw_bytes: bytes,
    pe: Optional[pefile.PE] = None,
) -> tuple[list[Finding], dict[str, Any], bytes]:
    """FLARE FLOSS-style stack-string reconstruction + fast 255-key single-byte XOR decoder.

    Returns (findings, metadata, decoded_bytes_for_yara_and_ioc_rescan).
    """
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    decoded_chunks: list[bytes] = []
    own_pe = False

    if pe is None:
        try:
            pe = pefile.PE(data=raw_bytes, fast_load=True)
            own_pe = True
        except Exception:
            pe = None

    try:
        # 1. Stack-String Reconstruction via Capstone x86/x64 (bounded 128 KB)
        stack_strings: list[str] = []
        if pe is not None:
            try:
                from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

                machine = pe.FILE_HEADER.Machine
                if machine in (0x8664, 0x14C):
                    md = Cs(CS_ARCH_X86, CS_MODE_64 if machine == 0x8664 else CS_MODE_32)
                    md.skipdata = True
                    stack_mov_re = re.compile(
                        r"^(byte|word|dword)\s+ptr\s+\[(rsp|rbp|esp|ebp)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\],\s*(0x[0-9a-f]+|\d+)$",
                        re.IGNORECASE,
                    )
                    reg_imm_re = re.compile(
                        r"^(rax|rbx|rcx|rdx|rsi|rdi|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi),\s*(0x[0-9a-f]+|\d+)$",
                        re.IGNORECASE,
                    )
                    stack_reg_re = re.compile(
                        r"^(byte|word|dword|qword)\s+ptr\s+\[(rsp|rbp|esp|ebp)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\],\s*(rax|rbx|rcx|rdx|rsi|rdi|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi)$",
                        re.IGNORECASE,
                    )

                    def _flush_slot(slot_map: dict[int, int]) -> None:
                        if len(slot_map) < 6:
                            return
                        offs = sorted(slot_map.keys())
                        run = bytearray()
                        prev = None
                        for o in offs:
                            b = slot_map[o]
                            if prev is not None and o != prev + 1:
                                if len(run) >= 6:
                                    s = run.decode("ascii", errors="ignore").strip()
                                    if len(s) >= 6 and s not in stack_strings:
                                        stack_strings.append(s)
                                run = bytearray()
                            if 0x20 <= b <= 0x7E:
                                run.append(b)
                            else:
                                if len(run) >= 6:
                                    s = run.decode("ascii", errors="ignore").strip()
                                    if len(s) >= 6 and s not in stack_strings:
                                        stack_strings.append(s)
                                run = bytearray()
                            prev = o
                        if len(run) >= 6:
                            s = run.decode("ascii", errors="ignore").strip()
                            if len(s) >= 6 and s not in stack_strings:
                                stack_strings.append(s)

                    width_map = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
                    budget = 128 * 1024
                    for sec in pe.sections:
                        if not (sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) or budget <= 0:
                            continue
                        sec_data = sec.get_data()[: min(sec.SizeOfRawData, budget)]
                        budget -= len(sec_data)
                        slot_map: dict[int, int] = {}
                        reg_imms: dict[str, int] = {}
                        active_reg = ""
                        for insn in md.disasm(sec_data, pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress):
                            mnem = insn.mnemonic.lower()
                            op_s = insn.op_str.strip()
                            if mnem in ("mov", "movabs"):
                                m = stack_mov_re.match(op_s)
                                if m:
                                    width_kw, reg, sign, disp_s, imm_s = m.groups()
                                    reg = reg.lower()
                                    if active_reg and active_reg != reg:
                                        _flush_slot(slot_map)
                                        slot_map = {}
                                    active_reg = reg
                                    disp = int(disp_s, 0) if disp_s else 0
                                    if sign == "-":
                                        disp = -disp
                                    imm = int(imm_s, 0)
                                    nbytes = width_map[width_kw.lower()]
                                    for bi in range(nbytes):
                                        slot_map[disp + bi] = (imm >> (8 * bi)) & 0xFF
                                    continue
                                mr = reg_imm_re.match(op_s)
                                if mr:
                                    rname, imm_s = mr.groups()
                                    reg_imms[rname.lower()] = int(imm_s, 0)
                                    continue
                                msr = stack_reg_re.match(op_s)
                                if msr:
                                    width_kw, base_reg, sign, disp_s, src_reg = msr.groups()
                                    src_low = src_reg.lower()
                                    if src_low in reg_imms:
                                        base_reg = base_reg.lower()
                                        if active_reg and active_reg != base_reg:
                                            _flush_slot(slot_map)
                                            slot_map = {}
                                        active_reg = base_reg
                                        disp = int(disp_s, 0) if disp_s else 0
                                        if sign == "-":
                                            disp = -disp
                                        imm = reg_imms[src_low]
                                        nbytes = width_map[width_kw.lower()]
                                        for bi in range(nbytes):
                                            slot_map[disp + bi] = (imm >> (8 * bi)) & 0xFF
                                        continue
                            if mnem in ("call", "jmp", "ret", "retn", "syscall"):
                                _flush_slot(slot_map)
                                slot_map = {}
                                reg_imms = {}
                                active_reg = ""
                        _flush_slot(slot_map)
            except ImportError:
                pass

        suspicious_stack = [s for s in stack_strings if SUSPICIOUS_STACK_RE.search(s)]
        if stack_strings:
            meta["stack_strings"] = stack_strings[:30]
            decoded_chunks.extend(s.encode("ascii", errors="ignore") for s in stack_strings[:60])
        if suspicious_stack:
            findings.append(
                Finding(
                    rule_id="EVASION_STACK_STRINGS",
                    engine="evasion",
                    category="evasion",
                    title=f"Obfuscated stack-built strings reconstructed ({len(suspicious_stack)} high-signal)",
                    description=(
                        "Static disassembly reconstructed strings built byte-by-byte on the CPU stack to evade "
                        "plaintext string/YARA scanning, revealing URLs, system DLLs, or sensitive APIs."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=48,
                    mitre_attack=["T1027.009"],
                    evidence={"decoded_stack_strings": suspicious_stack[:12], "total_stack_strings": len(stack_strings)},
                )
            )
        elif len(stack_strings) >= 4:
            findings.append(
                Finding(
                    rule_id="EVASION_STACK_STRINGS",
                    engine="evasion",
                    category="evasion",
                    title=f"Multiple stack-constructed strings detected ({len(stack_strings)})",
                    description="Executable code constructs multiple strings dynamically on the stack via immediate byte/dword moves.",
                    severity=RiskLevel.MEDIUM,
                    score_delta=26,
                    mitre_attack=["T1027.009"],
                    evidence={"decoded_stack_strings": stack_strings[:10]},
                )
            )

        # 2. Fast 255-Key Single-Byte XOR String Decoder (bounded 256 KB across .rdata/.data/overlay)
        xor_sample = bytearray()
        if pe is not None:
            for sec in pe.sections:
                sn = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace").strip().lower()
                if sn in (".rdata", ".data", ".rodata", ".rsrc", "rdata", "data") or not (
                    sec.Characteristics & IMAGE_SCN_MEM_EXECUTE
                ):
                    xor_sample.extend(sec.get_data()[: 96 * 1024])
                if len(xor_sample) >= 256 * 1024:
                    break
            ov_off = pe.get_overlay_data_start_offset()
            if ov_off is not None and ov_off < len(raw_bytes) and len(xor_sample) < 256 * 1024:
                xor_sample.extend(raw_bytes[ov_off : ov_off + 64 * 1024])
        if not xor_sample:
            xor_sample.extend(raw_bytes[: 192 * 1024])
        sample_bytes = bytes(xor_sample[: 256 * 1024])

        # Only flag XOR hits for markers NOT already present in plaintext
        plain_low = sample_bytes.lower()
        candidate_markers = [m for m in SUSPICIOUS_DECODED_MARKERS if m.lower() not in plain_low]
        xor_hits: list[dict[str, Any]] = []

        if candidate_markers and len(sample_bytes) >= 16:
            # Pre-encode lowercase/exact markers (case-sensitive for CamelCase APIs, exact for urls)
            for key, xtbl in _XOR_TABLES:
                # Fast check: encode only the markers with `key`? Even faster: check 2-byte XOR'd marker presence in sample_bytes!
                matched_here: list[bytes] = []
                for m in candidate_markers:
                    enc_m = m.translate(xtbl)
                    if enc_m in sample_bytes:
                        matched_here.append(m)
                if not matched_here:
                    continue
                # Decode only around hits using C-speed translate
                decoded_buf = sample_bytes.translate(xtbl)
                extracted: list[str] = []
                for m in matched_here[:6]:
                    pos = decoded_buf.find(m)
                    if pos >= 0:
                        win = decoded_buf[max(0, pos - 48) : min(len(decoded_buf), pos + 180)]
                        for run in _PRINTABLE_RUN_RE.findall(win):
                            s = run.decode("ascii", errors="ignore").strip()
                            if len(s) >= 6 and s not in extracted:
                                extracted.append(s)
                                decoded_chunks.append(run)
                if extracted:
                    xor_hits.append(
                        {
                            "xor_key": f"0x{key:02x}",
                            "markers": [m.decode("ascii", errors="ignore") for m in matched_here[:8]],
                            "decoded_strings": extracted[:10],
                        }
                    )
                    if len(xor_hits) >= 4:
                        break

        if xor_hits:
            meta["xor_decoded"] = xor_hits
            best = max(xor_hits, key=lambda h: len(h["markers"]))
            findings.append(
                Finding(
                    rule_id="EVASION_XOR_OBFUSCATED_STRINGS",
                    engine="evasion",
                    category="evasion",
                    title=f"XOR-obfuscated strings/URLs decoded (key {best['xor_key']})",
                    description=(
                        f"Static single-byte XOR sweep (key {best['xor_key']}) uncovered hidden strings "
                        f"({', '.join(best['markers'][:4])}) absent from plaintext — classic C2/loader string obfuscation."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=52,
                    mitre_attack=["T1027", "T1140"],
                    evidence={"xor_hits": xor_hits[:3]},
                )
            )

        # 3. Repeating Multi-Byte XOR Key-Invariant Crib Sweep (2, 3, 4, 6, 8 byte keys — O(N) zero brute-force!)
        mb_cribs = (
            b"VirtualAllocEx",
            b"WriteProcessMemory",
            b"CreateRemoteThread",
            b"NtAllocateVirtualMemory",
            b"powershell.exe",
            b"This program cannot be run",
            b"Invoke-Expression",
            b"AmsiScanBuffer",
            b"MiniDumpWriteDump",
        )
        active_cribs = [c for c in mb_cribs if c.lower() not in plain_low]
        mb_hits: list[dict[str, Any]] = []
        mb_buf = sample_bytes[: 128 * 1024]
        if active_cribs and len(mb_buf) >= 32:
            for klen in (2, 3, 4, 6, 8):
                # Key-independent XOR differential: C[i]^C[i+k] == P[i]^P[i+k]
                n_diff = len(mb_buf) - klen
                if n_diff < 16:
                    continue
                diff_buf = (
                    int.from_bytes(mb_buf[:-klen], "big") ^ int.from_bytes(mb_buf[klen:], "big")
                ).to_bytes(n_diff, "big")
                for crib in active_cribs:
                    if len(crib) - klen < 8:
                        continue
                    crib_diff = bytes(crib[i] ^ crib[i + klen] for i in range(len(crib) - klen))
                    pos = diff_buf.find(crib_diff)
                    if pos < 0:
                        continue
                    # Recover repeating key aligned to pos
                    raw_key = bytes(mb_buf[pos + j] ^ crib[j] for j in range(klen))
                    # Skip trivial zero key or 1-byte repeating key (already handled by single-byte sweep)
                    if all(b == 0 for b in raw_key) or len(set(raw_key)) == 1:
                        continue
                    # Decode surrounding 256-byte window aligned to pos
                    win_start = max(0, pos - (klen * 12))
                    # Keep alignment modulo klen relative to pos
                    rem = (pos - win_start) % klen
                    win_start += rem
                    win_end = min(len(mb_buf), pos + len(crib) + 192)
                    win_slice = mb_buf[win_start:win_end]
                    dec_win = bytes(win_slice[i] ^ raw_key[i % klen] for i in range(len(win_slice)))
                    if crib not in dec_win:
                        continue
                    extracted_mb = [
                        r.decode("ascii", errors="ignore").strip()
                        for r in _PRINTABLE_RUN_RE.findall(dec_win)
                        if len(r) >= 6
                    ]
                    if extracted_mb:
                        decoded_chunks.extend(r.encode("ascii", errors="ignore") for r in extracted_mb[:8])
                        mb_hits.append(
                            {
                                "key_length": klen,
                                "key_hex": raw_key.hex(),
                                "matched_crib": crib.decode("ascii", errors="ignore"),
                                "decoded_strings": extracted_mb[:6],
                            }
                        )
                        if len(mb_hits) >= 3:
                            break
                if len(mb_hits) >= 3:
                    break

        if mb_hits:
            meta["multibyte_xor_decoded"] = mb_hits
            findings.append(
                Finding(
                    rule_id="EVASION_MULTIBYTE_XOR_PAYLOAD",
                    engine="evasion",
                    category="evasion",
                    title=f"Multi-byte XOR obfuscated payload decoded ({mb_hits[0]['key_length']}-byte key 0x{mb_hits[0]['key_hex']})",
                    description=(
                        f"Key-invariant differential crib sweep recovered a {mb_hits[0]['key_length']}-byte repeating XOR key "
                        f"concealing '{mb_hits[0]['matched_crib']}' and surrounding strings absent from plaintext."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=58,
                    mitre_attack=["T1027", "T1140"],
                    evidence={"multibyte_xor_hits": mb_hits[:3]},
                )
            )

        # 4. Embedded Base64 / Base64+Gzip Payload Carver inside PE data/resources/overlay
        b64_runs = re.findall(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{64,8192}={0,2}(?![A-Za-z0-9+/=])", sample_bytes)
        b64_hits: list[dict[str, Any]] = []
        b64_threat_tokens = (
            b"http://", b"https://", b"powershell", b"Invoke-Expression",
            b"VirtualAlloc", b"WriteProcessMemory", b"cmd.exe", b"amsi.dll", b"WScript.Shell",
        )
        for cand in b64_runs[:25]:
            try:
                pad = b"=" * ((4 - len(cand) % 4) % 4)
                dec = base64.b64decode(cand + pad, validate=False)
                if len(dec) < 24:
                    continue
                is_gzip = False
                if dec.startswith(b"\x1f\x8b\x08"):
                    try:
                        dec = gzip.decompress(dec)[: 256 * 1024]
                        is_gzip = True
                    except Exception:
                        continue
                has_pe = b"MZ" in dec[:4] and b"PE\x00\x00" in dec[:1024]
                dec_low = dec.lower()
                matched_toks = [t.decode("ascii") for t in b64_threat_tokens if t.lower() in dec_low]
                if has_pe or matched_toks:
                    decoded_chunks.append(dec[:8192])
                    preview = dec[:180].decode("ascii", errors="ignore").strip()
                    b64_hits.append(
                        {
                            "gzip_compressed": is_gzip,
                            "contains_pe": has_pe,
                            "decoded_bytes": len(dec),
                            "matched_tokens": matched_toks[:6],
                            "preview": preview[:140],
                        }
                    )
                    if len(b64_hits) >= 4:
                        break
            except Exception:
                continue

        if b64_hits:
            meta["base64_decoded_payloads"] = b64_hits
            findings.append(
                Finding(
                    rule_id="EVASION_EMBEDDED_BASE64_PAYLOAD",
                    engine="evasion",
                    category="evasion",
                    title=f"Embedded Base64{'/Gzip' if any(h['gzip_compressed'] for h in b64_hits) else ''} staged payload decoded ({len(b64_hits)})",
                    description=(
                        "Static carver decoded embedded Base64/Gzip data inside PE sections revealing hidden "
                        "executables, C2 URLs, or execution commands."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=54,
                    mitre_attack=["T1027", "T1140"],
                    evidence={"decoded_payloads": b64_hits[:3]},
                )
            )

        # 5. Static Cobalt Strike Beacon v3/v4 TLV Configuration Carver (XOR 0x2e / 0x69 / plaintext)
        cs_cfg = _carve_cobalt_strike_config(raw_bytes[: 4 * 1024 * 1024])
        if cs_cfg:
            meta["cobalt_strike_config"] = cs_cfg
            if cs_cfg.get("c2_server"):
                decoded_chunks.append(f"http://{cs_cfg['c2_server']}".encode("ascii", errors="ignore"))
            findings.append(
                Finding(
                    rule_id="EVASION_COBALT_STRIKE_CONFIG",
                    engine="evasion",
                    category="evasion",
                    title=f"Cobalt Strike Beacon {cs_cfg.get('version', 'v3/v4')} configuration carved (XOR {cs_cfg.get('xor_key')})",
                    description=(
                        "Static TLV configuration carver located and decoded an embedded Cobalt Strike Beacon "
                        "settings block (BeaconType/Port/Sleep/C2 Server/Watermark)."
                    ),
                    severity=RiskLevel.CRITICAL,
                    score_delta=92,
                    mitre_attack=["T1071.001", "T1027"],
                    evidence=cs_cfg,
                )
            )
    finally:
        if own_pe and pe is not None:
            pe.close()

    return findings, meta, b"\n".join(decoded_chunks)


def _carve_cobalt_strike_config(data: bytes) -> Optional[dict[str, Any]]:
    """Statically carve Cobalt Strike Beacon v3 (XOR 0x69), v4 (XOR 0x2e), or plaintext TLV config blocks."""
    if len(data) < 64:
        return None
    for label, xkey in (("v4", 0x2E), ("v3", 0x69), ("unencoded", 0x00)):
        # Beacon TLV header: [00 01 00 01 00 02 <2B beacon_type> 00 02 00 01 00 02 <2B port>]
        p1 = bytes(b ^ xkey for b in b"\x00\x01\x00\x01\x00\x02")
        p2 = bytes(b ^ xkey for b in b"\x00\x02\x00\x01\x00\x02")
        start = 0
        while True:
            idx = data.find(p1, start)
            if idx < 0 or idx + 24 > len(data):
                break
            start = idx + 2
            if data[idx + 8 : idx + 14] != p2:
                continue
            blob = data[idx : min(len(data), idx + 4096)]
            dec = blob if xkey == 0 else bytes(b ^ xkey for b in blob)
            # Parse TLV entries: setting_id (2B BE), data_type (2B BE: 1=short, 2=int, 3=bytes), length (2B BE)
            off = 0
            parsed: dict[str, Any] = {"version": label, "xor_key": f"0x{xkey:02x}", "offset": hex(idx)}
            valid_entries = 0
            while off + 6 <= len(dec) and valid_entries < 40:
                sid, dtype, dlen = struct.unpack_from(">HHH", dec, off)
                if sid == 0 and dtype == 0:
                    break
                if dtype not in (1, 2, 3) or dlen > 1024 or off + 6 + dlen > len(dec):
                    break
                val_raw = dec[off + 6 : off + 6 + dlen]
                off += 6 + dlen
                valid_entries += 1
                if sid == 1 and dlen == 2:
                    parsed["beacon_type"] = struct.unpack(">H", val_raw)[0]
                elif sid == 2 and dlen == 2:
                    parsed["port"] = struct.unpack(">H", val_raw)[0]
                elif sid == 3 and dlen == 4:
                    parsed["sleep_ms"] = struct.unpack(">I", val_raw)[0]
                elif sid == 8:
                    parsed["c2_server"] = val_raw.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
                elif sid == 9:
                    parsed["user_agent"] = val_raw.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
                elif sid == 37 and dlen == 4:
                    parsed["watermark"] = struct.unpack(">I", val_raw)[0]
            if valid_entries >= 3 and ("port" in parsed or "c2_server" in parsed):
                parsed["tlv_entries_parsed"] = valid_entries
                return parsed
    return None


# Go & Rust static forensic metadata extraction
_GO_FUNC_RE = re.compile(rb"\bmain\.[A-Za-z_][A-Za-z0-9_]{2,64}\b")
_RUST_CRATE_RE = re.compile(rb"cargo[/\\]registry[/\\]src[/\\][^/\\\x00]{1,64}[/\\]([a-zA-Z0-9_-]{2,48})-[0-9]+\.[0-9]+")

GO_OFFENSIVE_KEYWORDS = (
    "revshell", "reverseshell", "reverse_shell", "backdoor", "beacon", "c2", "implant",
    "inject", "hollow", "unhook", "amsi", "keylog", "stealer", "dumpcred", "exfil",
    "ransom", "encryptfile", "mimikatz", "sliver", "chisel", "ligolo", "shellcode",
)
RUST_OBFUSCATION_CRATES = {"obfstr", "litcrypt", "cryptify", "goldberg", "strcrypter"}
RUST_LOWLEVEL_CRATES = {"ntapi", "dinvoke", "dinvoke_rs", "winapi", "windows-sys", "windows"}
RUST_NET_CRYPTO_CRATES = {"reqwest", "ureq", "tungstenite", "aes-gcm", "chacha20poly1305", "rsa"}


def analyze_go_rust_binary(
    raw_bytes: bytes,
    pe: Optional[pefile.PE] = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Extract Go (.gopclntab / main.*) and Rust (.cargo crate) static fingerprints & suspicious traits."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    sample = raw_bytes[: 6 * 1024 * 1024]

    # 1. Go Binary Inspection
    has_go_section = False
    if pe is not None:
        for sec in pe.sections:
            if sec.Name.rstrip(b"\x00").decode("ascii", errors="ignore").strip().lower() in (".gopclntab", "gopclntab"):
                has_go_section = True
                break
    is_go = has_go_section or (b"runtime.main" in sample and (b"go.buildid" in sample or b"Go build ID:" in sample or b".gopclntab" in sample))

    if is_go:
        main_funcs = sorted({m.decode("ascii", errors="ignore") for m in _GO_FUNC_RE.findall(sample)})[:80]
        suspicious_funcs = [
            fn for fn in main_funcs if any(kw in fn.lower() for kw in GO_OFFENSIVE_KEYWORDS)
        ]
        meta["language"] = "go"
        meta["go_main_functions"] = main_funcs[:30]
        if suspicious_funcs:
            findings.append(
                Finding(
                    rule_id="BINARY_GO_SUSPICIOUS_SYMBOLS",
                    engine="evasion",
                    category="pe_capabilities",
                    title=f"Go binary exposes suspicious offensive symbol(s): {', '.join(suspicious_funcs[:4])}",
                    description=(
                        "Static Go symbol extraction (.gopclntab/main.*) uncovered function names associated "
                        "with shells, injection, credential theft, C2 beaconing, or evasion."
                    ),
                    severity=RiskLevel.HIGH if len(suspicious_funcs) >= 2 else RiskLevel.MEDIUM,
                    score_delta=48 if len(suspicious_funcs) >= 2 else 30,
                    mitre_attack=["T1059", "T1027"],
                    evidence={"suspicious_go_symbols": suspicious_funcs[:15], "total_main_symbols": len(main_funcs)},
                )
            )

    # 2. Rust Binary Crate Fingerprinting
    rust_crates = sorted({m.decode("ascii", errors="ignore").lower() for m in _RUST_CRATE_RE.findall(sample)})[:80]
    if rust_crates or b"rustc/" in sample:
        if "language" not in meta:
            meta["language"] = "rust"
        meta["rust_crates"] = rust_crates[:40]
        crate_set = set(rust_crates)
        obf_hits = sorted(crate_set.intersection(RUST_OBFUSCATION_CRATES))
        low_hits = sorted(crate_set.intersection(RUST_LOWLEVEL_CRATES))
        net_hits = sorted(crate_set.intersection(RUST_NET_CRYPTO_CRATES))

        if obf_hits and (low_hits or net_hits):
            findings.append(
                Finding(
                    rule_id="BINARY_RUST_OFFENSIVE_CRATES",
                    engine="evasion",
                    category="evasion",
                    title=f"Rust binary combines compile-time string obfuscation ({', '.join(obf_hits)}) with low-level OS/network crates",
                    description=(
                        "Embedded Cargo registry metadata reveals string-encryption crates paired with low-level "
                        "Windows NT/WinAPI or network/crypto crates — common in custom Rust loaders and implants."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=46,
                    mitre_attack=["T1027", "T1106"],
                    evidence={
                        "obfuscation_crates": obf_hits,
                        "lowlevel_crates": low_hits,
                        "network_crypto_crates": net_hits,
                    },
                )
            )

    return findings, meta
