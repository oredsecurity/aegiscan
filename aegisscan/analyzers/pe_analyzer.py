"""Deep static Windows PE (.exe, .dll, .sys, .scr) analyzer built on pefile.

Extracts headers, section entropy, RWX flags, packer indicators, TLS callbacks,
overlay anomalies, Mandiant imphash, MITRE ATT&CK API capability clusters, and
Authenticode PKCS#7 certificate blobs without ever executing or loading the binary.
"""

from __future__ import annotations

import datetime
import struct
from pathlib import Path
from typing import Any, Optional

import pefile

from ..models import Finding, RiskLevel
from ..safety import shannon_entropy

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# Canonical ws2_32.dll / wsock32.dll export ordinals used by implants importing Winsock by ordinal
WS2_32_ORDINALS: dict[int, str] = {
    1: "accept",
    2: "bind",
    3: "closesocket",
    4: "connect",
    9: "htons",
    10: "inet_addr",
    11: "inet_ntoa",
    13: "listen",
    16: "recv",
    17: "recvfrom",
    18: "select",
    19: "send",
    20: "sendto",
    21: "setsockopt",
    22: "shutdown",
    23: "socket",
    52: "gethostbyname",
    115: "WSAStartup",
    116: "WSACleanup",
}

SIDELOAD_TARGET_DLLS = {
    "version", "winmm", "dbghelp", "cryptbase", "userenv", "msimg32",
    "uxtheme", "dwmapi", "profapi", "netapi32", "wtsapi32", "secur32",
    "propsys", "winhttp", "dwrite", "dxgi", "d3d11", "hid", "powrprof",
}

KNOWN_PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", ".upx", "aspack", ".aspack", ".adata",
    ".mpress1", ".mpress2", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".enigma1", ".enigma2", ".nsp0", ".nsp1", ".petite", ".packed",
}

# MITRE ATT&CK aligned Win32 API capability clusters (inspired by Mandiant capa)
CAPABILITY_CLUSTERS: list[dict[str, Any]] = [
    {
        "id": "PE_CAP_PROCESS_INJECTION",
        "title": "Process injection API cluster detected",
        "mitre": ["T1055"],
        "severity": RiskLevel.HIGH,
        "score": 38,
        "required_groups": [
            {"OpenProcess", "NtOpenProcess", "ZwOpenProcess"},
            {"VirtualAllocEx", "NtAllocateVirtualMemory", "ZwAllocateVirtualMemory"},
            {"WriteProcessMemory", "NtWriteVirtualMemory", "ZwWriteVirtualMemory"},
            {
                "CreateRemoteThread",
                "CreateRemoteThreadEx",
                "NtCreateThreadEx",
                "RtlCreateUserThread",
                "QueueUserAPC",
                "NtQueueApcThread",
                "SetThreadContext",
                "NtSetContextThread",
            },
        ],
        "description": "Binary imports the full sequence of Win32/NT APIs used to allocate, write, and execute code inside another process.",
    },
    {
        "id": "PE_CAP_PROCESS_HOLLOWING",
        "title": "Process hollowing API cluster detected",
        "mitre": ["T1055.012"],
        "severity": RiskLevel.HIGH,
        "score": 42,
        "required_groups": [
            {"NtUnmapViewOfSection", "ZwUnmapViewOfSection"},
            {"WriteProcessMemory", "NtWriteVirtualMemory"},
            {"SetThreadContext", "NtSetContextThread", "ResumeThread"},
        ],
        "description": "Binary imports APIs characteristic of process hollowing (unmapping a legitimate executable image and replacing it in memory).",
    },
    {
        "id": "PE_CAP_CREDENTIAL_DUMP",
        "title": "Credential / LSASS memory access APIs detected",
        "mitre": ["T1003.001"],
        "severity": RiskLevel.HIGH,
        "score": 36,
        "required_groups": [
            {"MiniDumpWriteDump", "LsaEnumerateLogonSessions", "SamIConnect", "CredEnumerateA", "CredEnumerateW"},
            {"OpenProcess", "OpenProcessToken", "AdjustTokenPrivileges"},
        ],
        "description": "Binary combines privileged process/token APIs with credential enumeration or memory-dump routines.",
    },
    {
        "id": "PE_CAP_KEYLOGGER_SPYWARE",
        "title": "Input capture / keylogging API cluster detected",
        "mitre": ["T1056.001"],
        "severity": RiskLevel.MEDIUM,
        "score": 26,
        "required_groups": [
            {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"},
            {"GetForegroundWindow", "GetWindowTextA", "GetWindowTextW", "ToUnicode", "GetKeyNameTextA", "GetKeyNameTextW"},
        ],
        "description": "Binary imports keyboard hook/polling APIs alongside active-window title or keystroke translation routines.",
    },
    {
        "id": "PE_CAP_ANTI_DEBUG",
        "title": "Anti-debugging / analysis evasion APIs detected",
        "mitre": ["T1622"],
        "severity": RiskLevel.LOW,
        "score": 16,
        "required_groups": [
            {"CheckRemoteDebuggerPresent", "NtSetInformationThread", "ZwSetInformationThread", "BlockInput"},
            {"IsDebuggerPresent", "NtQueryInformationProcess", "ZwQueryInformationProcess", "NtQuerySystemInformation"},
        ],
        "description": "Binary imports dedicated debugger-evasion routines (beyond standard MSVC crash/logging APIs).",
    },
    {
        "id": "PE_CAP_DOWNLOAD_EXEC",
        "title": "Direct file download and process execution imports",
        "mitre": ["T1105"],
        "severity": RiskLevel.MEDIUM,
        "score": 24,
        "required_groups": [
            {"URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA", "URLDownloadToCacheFileW"},
            {"ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW", "WinExec"},
        ],
        "description": "Binary combines direct URL download APIs with process execution APIs typical of lightweight droppers.",
    },
    {
        "id": "PE_CAP_DYNAMIC_API_RESOLVE",
        "title": "Minimal import table with dynamic API resolution",
        "mitre": ["T1027.007"],
        "severity": RiskLevel.MEDIUM,
        "score": 22,
        "required_groups": [
            {"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"},
            {"GetProcAddress"},
            {"VirtualAlloc", "VirtualProtect"},
        ],
        "max_total_imports": 25,
        "description": "Executable imports very few symbols while relying on LoadLibrary/GetProcAddress and executable memory allocation — a hallmark of packed loaders or shellcode runners.",
    },
    {
        "id": "PE_CAP_REVERSE_SHELL_C2",
        "title": "Reverse shell / interactive C2 command-channel API cluster",
        "mitre": ["T1059", "T1071"],
        "severity": RiskLevel.HIGH,
        "score": 44,
        "required_groups": [
            {
                "WSAStartup", "WSASocketA", "WSASocketW", "connect", "WSAConnect",
                "WinHttpOpen", "WinHttpConnect", "InternetOpenA", "InternetOpenW",
                "InternetConnectA", "InternetConnectW", "InternetOpenUrlA", "InternetOpenUrlW",
            },
            {"CreateProcessA", "CreateProcessW", "CreateProcessAsUserA", "CreateProcessAsUserW", "WinExec"},
            {"CreatePipe", "PeekNamedPipe", "SetStdHandle", "DuplicateHandle", "CreateNamedPipeA", "CreateNamedPipeW"},
        ],
        "description": "Binary combines network client/socket APIs with process spawning and anonymous/named pipe stdio redirection — the classic static footprint of custom C/C++ reverse shells and C2 agents.",
    },
    {
        "id": "PE_CAP_INFOSTEALER_DPAPI",
        "title": "Credential / browser / wallet infostealer cluster (DPAPI + sensitive targets)",
        "mitre": ["T1555.003", "T1539"],
        "severity": RiskLevel.HIGH,
        "score": 48,
        "required_groups": [
            {"CryptUnprotectData", "BCryptDecrypt", "NCryptDecrypt", "CredEnumerateA", "CredEnumerateW"},
        ],
        "required_strings": [
            b"Login Data", b"Local State", b"Web Data", b"key4.db", b"logins.json",
            b"wallet.dat", b"MetaMask", b"Electrum", b"Local Storage\\leveldb", b"\\tdata\\",
        ],
        "min_string_hits": 1,
        "description": "Binary imports Windows DPAPI or credential decryption APIs alongside hardcoded browser credential store, cookie database, or cryptocurrency wallet paths.",
    },
    {
        "id": "PE_CAP_RANSOMWARE_CRYPTO",
        "title": "Ransomware encryption & recovery-inhibition cluster",
        "mitre": ["T1486", "T1490"],
        "severity": RiskLevel.HIGH,
        "score": 46,
        "required_groups": [
            {"FindFirstFileA", "FindFirstFileW", "FindFirstFileExA", "FindFirstFileExW", "FindNextFileA", "FindNextFileW"},
            {"CryptEncrypt", "CryptGenKey", "CryptImportKey", "BCryptEncrypt", "BCryptGenerateSymmetricKey"},
        ],
        "required_strings": [
            b"vssadmin", b"wbadmin", b"bcdedit", b"shadowcopy", b"Win32_ShadowCopy",
            b"YOUR FILES", b"DECRYPT_INSTRUCTIONS", b"README_RESTORE", b".locked", b"ransom",
        ],
        "min_string_hits": 1,
        "description": "Binary combines recursive filesystem traversal and symmetric/asymmetric encryption APIs with shadow-copy inhibition or ransom-note indicators.",
    },
    {
        "id": "PE_CAP_PERSISTENCE_INSTALL",
        "title": "Windows persistence installation cluster (Run key / Service / Task)",
        "mitre": ["T1547.001", "T1543.003"],
        "severity": RiskLevel.MEDIUM,
        "score": 30,
        "required_groups": [
            {"RegSetValueExA", "RegSetValueExW", "CreateServiceA", "CreateServiceW", "ChangeServiceConfigA", "ChangeServiceConfigW"},
        ],
        "required_strings": [
            b"CurrentVersion\\Run", b"CurrentVersion\\RunOnce", b"schtasks",
            b"\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        ],
        "min_string_hits": 1,
        "description": "Binary imports registry-write or service-creation APIs alongside autostart persistence paths.",
    },
    {
        "id": "PE_CAP_SCREEN_EXFIL",
        "title": "Screen/clipboard surveillance paired with network exfiltration",
        "mitre": ["T1113", "T1115", "T1041"],
        "severity": RiskLevel.MEDIUM,
        "score": 28,
        "required_groups": [
            {"BitBlt", "CreateCompatibleBitmap", "GetClipboardData"},
            {"HttpSendRequestA", "HttpSendRequestW", "WinHttpSendRequest", "InternetWriteFile", "send", "WSASend"},
        ],
        "description": "Binary combines screen-capture or clipboard-harvesting APIs with outbound network transmission functions.",
    },
]


def _extract_authenticode_blob(pe: pefile.PE, raw_bytes: bytes) -> Optional[bytes]:
    """Extract raw DER PKCS#7 bytes from the PE SECURITY data directory if present."""
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
        if sec_dir.VirtualAddress > 0 and sec_dir.Size > 8:
            offset = sec_dir.VirtualAddress
            size = sec_dir.Size
            if offset + size <= len(raw_bytes):
                # WIN_CERTIFICATE header: dwLength (4), wRevision (2), wCertificateType (2), bCertificate[...]
                cert_len, _rev, cert_type = struct.unpack_from("<IHH", raw_bytes, offset)
                if cert_type == 0x0002 and cert_len > 8 and offset + cert_len <= len(raw_bytes):
                    return raw_bytes[offset + 8 : offset + cert_len]
    except Exception:
        return None
    return None


def analyze_pe(file_path: Path, raw_bytes: Optional[bytes] = None) -> tuple[list[Finding], dict[str, Any], Optional[bytes]]:
    """Run deep static PE analysis. Returns (findings, metadata, pkcs7_der_blob)."""
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    pkcs7_blob: Optional[bytes] = None

    try:
        if raw_bytes is None:
            raw_bytes = file_path.read_bytes()
        pe = pefile.PE(data=raw_bytes, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
            ]
        )
    except pefile.PEFormatError as exc:
        findings.append(
            Finding(
                rule_id="PE_MALFORMED_HEADER",
                engine="pe",
                category="pe_anomaly",
                title="Malformed or corrupted PE header",
                description=f"File starts with an MZ/PE signature but failed strict PE parsing: {exc}",
                severity=RiskLevel.MEDIUM,
                score_delta=25,
                mitre_attack=["T1027"],
                evidence={"parse_error": str(exc)},
            )
        )
        return findings, {"pe_parse_error": str(exc)}, None
    except Exception as exc:
        return findings, {"pe_error": str(exc)}, None

    try:
        # Basic header metadata
        machine = pe.FILE_HEADER.Machine
        arch_map = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C0: "ARM"}
        subsystem_map = {
            1: "Native",
            2: "Windows GUI",
            3: "Windows CUI",
            10: "EFI Application",
            14: "Xbox",
            17: "Xbox Code Catalog",
        }
        subsystem = pe.OPTIONAL_HEADER.Subsystem
        meta["architecture"] = arch_map.get(machine, hex(machine))
        meta["is_dll"] = bool(pe.is_dll())
        meta["is_driver"] = bool(pe.is_driver())
        meta["subsystem"] = subsystem
        meta["subsystem_name"] = subsystem_map.get(subsystem, str(subsystem))

        # Detect MSVC/LLVM deterministic /Brepro builds (IMAGE_DEBUG_TYPE_REPRO = 16)
        is_repro_build = False
        if hasattr(pe, "DIRECTORY_ENTRY_DEBUG") and pe.DIRECTORY_ENTRY_DEBUG:
            for dbg in pe.DIRECTORY_ENTRY_DEBUG:
                if getattr(dbg.struct, "Type", None) == 16:
                    is_repro_build = True
                    break
        meta["is_reproducible_build"] = is_repro_build

        # Imphash & Rich Header Hash (standard DFIR clustering fingerprints)
        try:
            meta["imphash"] = pe.get_imphash()
        except Exception:
            meta["imphash"] = ""
        try:
            meta["rich_header_hash"] = pe.get_rich_header_hash() or ""
        except Exception:
            meta["rich_header_hash"] = ""

        # Compile timestamp check (skip for /Brepro builds where TimeDateStamp is a build hash,
        # and for Xbox Code Catalog containers which zero out the timestamp)
        ts = pe.FILE_HEADER.TimeDateStamp
        try:
            dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
            meta["compile_timestamp"] = "deterministic (/Brepro hash)" if is_repro_build else dt.isoformat()
            now_year = datetime.datetime.now(datetime.timezone.utc).year
            if not is_repro_build and subsystem != 17 and ts > 0 and (dt.year < 1998 or dt.year > now_year + 1):
                findings.append(
                    Finding(
                        rule_id="PE_ANOMALOUS_TIMESTAMP",
                        engine="pe",
                        category="pe_anomaly",
                        title=f"Anomalous PE compile timestamp ({dt.year})",
                        description="PE header carries an implausible or stomped compile timestamp (common in anti-forensics or custom builders).",
                        severity=RiskLevel.LOW,
                        score_delta=12,
                        mitre_attack=["T1070.006"],
                        evidence={"timestamp_raw": ts, "timestamp_iso": dt.isoformat()},
                    )
                )
        except Exception:
            meta["compile_timestamp"] = str(ts)

        # Sections: entropy, RWX, packer names
        sections_info: list[dict[str, Any]] = []
        rwx_sections: list[str] = []
        packed_sections: list[dict[str, Any]] = []
        packer_named_sections: list[str] = []

        for sec in pe.sections:
            sec_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace").strip()
            sec_data = sec.get_data()
            sec_entropy = shannon_entropy(sec_data) if sec_data else 0.0
            is_exec = bool(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)
            is_write = bool(sec.Characteristics & IMAGE_SCN_MEM_WRITE)
            is_rwx = is_exec and is_write

            sections_info.append(
                {
                    "name": sec_name,
                    "virtual_size": sec.Misc_VirtualSize,
                    "raw_size": sec.SizeOfRawData,
                    "entropy": sec_entropy,
                    "rwx": is_rwx,
                    "executable": is_exec,
                }
            )

            if is_rwx:
                rwx_sections.append(sec_name or "<unnamed>")
            if sec_name.lower() in KNOWN_PACKER_SECTIONS:
                packer_named_sections.append(sec_name)
            if sec_entropy >= 7.2 and len(sec_data) >= 4096 and (is_exec or sec_name.lower() not in {".rsrc", ".reloc"}):
                packed_sections.append({"name": sec_name, "entropy": sec_entropy, "size": len(sec_data)})

        meta["sections"] = sections_info[:24]

        if rwx_sections:
            findings.append(
                Finding(
                    rule_id="PE_RWX_SECTION",
                    engine="pe",
                    category="pe_anomaly",
                    title=f"Writable & Executable (RWX) PE section(s): {', '.join(rwx_sections)}",
                    description=(
                        "Section is simultaneously writable and executable in memory — strongly associated with "
                        "self-modifying code, runtime unpackers, or injected shellcode loaders."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=30,
                    mitre_attack=["T1027.002"],
                    evidence={"rwx_sections": rwx_sections},
                )
            )

        if packed_sections and subsystem != 17:
            max_ent = max(p["entropy"] for p in packed_sections)
            findings.append(
                Finding(
                    rule_id="PE_HIGH_ENTROPY_SECTION",
                    engine="pe",
                    category="entropy",
                    title=f"High-entropy PE section(s) detected (max {max_ent:.2f}/8.0)",
                    description=(
                        "Executable or data sections exhibit Shannon entropy >= 7.2, indicating compressed, "
                        "packed, or encrypted code/payloads."
                    ),
                    severity=RiskLevel.MEDIUM if max_ent >= 7.6 else RiskLevel.LOW,
                    score_delta=20 if max_ent >= 7.6 else 12,
                    mitre_attack=["T1027.002"],
                    evidence={"packed_sections": packed_sections},
                )
            )

        if packer_named_sections:
            findings.append(
                Finding(
                    rule_id="PE_KNOWN_PACKER_SECTION",
                    engine="pe",
                    category="pe_anomaly",
                    title=f"Known packer section name(s): {', '.join(packer_named_sections)}",
                    description="Binary contains section names belonging to a known executable packer or protector.",
                    severity=RiskLevel.LOW,
                    score_delta=15,
                    mitre_attack=["T1027.002"],
                    evidence={"sections": packer_named_sections},
                )
            )

        # Entry-Point section anomaly (EP inside RWX section or appended last non-.text section)
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep_rva > 0 and pe.sections:
            for s_idx, sec in enumerate(pe.sections):
                sec_start = sec.VirtualAddress
                sec_span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
                if sec_start <= ep_rva < sec_start + sec_span:
                    ep_name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace").strip()
                    ep_low = ep_name.lower()
                    ep_is_write = bool(sec.Characteristics & IMAGE_SCN_MEM_WRITE)
                    ep_is_exec = bool(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)
                    meta["entry_point_section"] = ep_name or "<unnamed>"
                    std_ep_names = {".text", "text", "code", "init", "page", ".code", ".init"}
                    if ep_low not in std_ep_names and (
                        (ep_is_write and ep_is_exec)
                        or (s_idx == len(pe.sections) - 1 and len(pe.sections) >= 3)
                    ):
                        findings.append(
                            Finding(
                                rule_id="PE_SUSPICIOUS_ENTRYPOINT",
                                engine="pe",
                                category="pe_anomaly",
                                title=f"Entry point executes from non-standard section '{ep_name or '<unnamed>'}'",
                                description=(
                                    "PE AddressOfEntryPoint lands outside standard code sections (inside an RWX "
                                    "or appended trailing section) — a classic crypter, packer, or trojanized stub pattern."
                                ),
                                severity=RiskLevel.MEDIUM,
                                score_delta=26,
                                mitre_attack=["T1027.002"],
                                evidence={
                                    "entry_point_rva": hex(ep_rva),
                                    "section": ep_name or "<unnamed>",
                                    "section_index": s_idx,
                                    "total_sections": len(pe.sections),
                                    "rwx": ep_is_write and ep_is_exec,
                                },
                            )
                        )
                    break

        # Embedded secondary PE binary hidden inside .rsrc resource section
        for sec in pe.sections:
            if sec.Name.rstrip(b"\x00").decode("ascii", errors="replace").strip().lower() == ".rsrc":
                rsrc_data = sec.get_data()[: 2 * 1024 * 1024]
                pos = 0
                found_rsrc_pes: list[str] = []
                while len(found_rsrc_pes) < 3:
                    hit = rsrc_data.find(b"MZ", pos)
                    if hit < 0 or hit + 0x40 >= len(rsrc_data):
                        break
                    pos = hit + 2
                    e_lfanew = struct.unpack_from("<I", rsrc_data, hit + 0x3C)[0]
                    if 0x40 <= e_lfanew <= 0x400 and hit + e_lfanew + 6 < len(rsrc_data):
                        if rsrc_data[hit + e_lfanew : hit + e_lfanew + 4] == b"PE\x00\x00":
                            mach = struct.unpack_from("<H", rsrc_data, hit + e_lfanew + 4)[0]
                            if mach in (0x14C, 0x8664, 0xAA64):
                                found_rsrc_pes.append(hex(hit))
                                pos = hit + 4096
                if found_rsrc_pes:
                    meta["rsrc_embedded_pes"] = found_rsrc_pes
                    findings.append(
                        Finding(
                            rule_id="PE_RSRC_EMBEDDED_PE",
                            engine="pe",
                            category="pe_anomaly",
                            title=f"Embedded PE executable hidden inside .rsrc section ({len(found_rsrc_pes)})",
                            description=(
                                "Resource section (.rsrc) contains a complete Windows MZ/PE binary — commonly used "
                                "by droppers and staged loaders to unpack a second-stage payload."
                            ),
                            severity=RiskLevel.MEDIUM,
                            score_delta=32,
                            mitre_attack=["T1027.009"],
                            evidence={"rsrc_offsets": found_rsrc_pes},
                        )
                    )
                break

        # TLS Callbacks (execute before main entry point)
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
                cb_va = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
                if cb_va:
                    meta["has_tls_callbacks"] = True
                    findings.append(
                        Finding(
                            rule_id="PE_TLS_CALLBACK",
                            engine="pe",
                            category="pe_anomaly",
                            title="PE Thread Local Storage (TLS) callback present",
                            description=(
                                "TLS callbacks execute code prior to the standard PE entry point; "
                                "used by some legitimate runtimes as well as malware anti-debugging hooks."
                            ),
                            severity=RiskLevel.INFO,
                            score_delta=8,
                            mitre_attack=["T1055.005"],
                            evidence={"address_of_callbacks": hex(cb_va)},
                        )
                    )
        except Exception:
            pass

        # Overlay analysis (appended bytes beyond end of PE sections, excluding Authenticode cert)
        try:
            overlay_offset = pe.get_overlay_data_start_offset()
            if overlay_offset is not None and overlay_offset < len(raw_bytes):
                sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
                cert_size = sec_dir.Size if sec_dir.VirtualAddress >= overlay_offset else 0
                raw_overlay_len = len(raw_bytes) - overlay_offset - cert_size
                if raw_overlay_len > 65536:
                    overlay_sample = raw_bytes[overlay_offset : overlay_offset + min(raw_overlay_len, 262144)]
                    ov_entropy = shannon_entropy(overlay_sample)
                    meta["overlay_bytes"] = raw_overlay_len
                    meta["overlay_entropy"] = ov_entropy
                    if ov_entropy >= 7.5:
                        findings.append(
                            Finding(
                                rule_id="PE_HIGH_ENTROPY_OVERLAY",
                                engine="pe",
                                category="pe_anomaly",
                                title=f"Large high-entropy PE overlay ({raw_overlay_len // 1024} KB, entropy {ov_entropy:.2f})",
                                description="Significant high-entropy data is appended past the end of the PE sections (common in installers as well as droppers hiding encrypted payloads).",
                                severity=RiskLevel.LOW,
                                score_delta=12,
                                mitre_attack=["T1027"],
                                evidence={"overlay_bytes": raw_overlay_len, "overlay_entropy": ov_entropy},
                            )
                        )
        except Exception:
            pass

        # Imports & MITRE Capability Clustering (with ws2_32/wsock32 ordinal resolution!)
        imported_dlls: list[str] = []
        imported_funcs: set[str] = set()
        resolved_ws2_ordinals: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("ascii", errors="replace") if entry.dll else ""
                dll_low = dll_name.lower()
                imported_dlls.append(dll_name)
                for imp in entry.imports:
                    is_by_ord = bool(getattr(imp, "import_by_ordinal", False))
                    if is_by_ord and imp.ordinal is not None and dll_low in ("ws2_32.dll", "wsock32.dll"):
                        resolved_fn = WS2_32_ORDINALS.get(int(imp.ordinal)) or (
                            imp.name.decode("ascii", errors="replace") if imp.name else None
                        )
                        if resolved_fn:
                            imported_funcs.add(resolved_fn)
                            resolved_ws2_ordinals.append(f"{dll_name}!#{imp.ordinal}->{resolved_fn}")
                    elif imp.name:
                        imported_funcs.add(imp.name.decode("ascii", errors="replace"))

        meta["imported_dll_count"] = len(imported_dlls)
        meta["imported_function_count"] = len(imported_funcs)
        meta["imported_dlls_sample"] = imported_dlls[:20]
        if resolved_ws2_ordinals:
            meta["resolved_ws2_ordinals"] = resolved_ws2_ordinals[:20]
            if len(resolved_ws2_ordinals) >= 3 and len(imported_funcs) <= 30:
                findings.append(
                    Finding(
                        rule_id="PE_ORDINAL_NETWORK_STEALTH",
                        engine="pe",
                        category="pe_capabilities",
                        title=f"Minimal-IAT binary imports Winsock APIs stealthily by ordinal ({len(resolved_ws2_ordinals)})",
                        description=(
                            "Sparse-import binary resolves network socket functions strictly via numeric ws2_32 ordinals "
                            "instead of function names — a classic static-analysis evasion trick in custom backdoors."
                        ),
                        severity=RiskLevel.MEDIUM,
                        score_delta=32,
                        mitre_attack=["T1027.007", "T1071"],
                        evidence={"resolved_ordinals": resolved_ws2_ordinals[:12]},
                    )
                )

        # Extract Authenticode PKCS#7 blob early so structural checks know whether embedded cert exists
        pkcs7_blob = _extract_authenticode_blob(pe, raw_bytes)
        meta["has_embedded_signature"] = pkcs7_blob is not None

        # DLL Sideloading / Proxy Forwarded Export Detection
        if pe.is_dll() and hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            exports = pe.DIRECTORY_ENTRY_EXPORT.symbols or []
            forwarded_targets: list[str] = []
            proxy_sys_hits: list[str] = []
            for exp in exports:
                if exp.forwarder:
                    fwd = exp.forwarder.decode("ascii", errors="replace").strip()
                    forwarded_targets.append(fwd)
                    fwd_dll = fwd.split(".", 1)[0].lower()
                    # Catch classic proxy DLL patterns: version_orig.*, C:\Windows\System32\version.*, or forwarding to system DLLs
                    if (
                        "system32" in fwd.lower()
                        or "syswow64" in fwd.lower()
                        or any(fwd_dll.startswith(sd) and fwd_dll != sd for sd in SIDELOAD_TARGET_DLLS)
                        or (fwd_dll in SIDELOAD_TARGET_DLLS and not fwd_dll.startswith("api-ms-"))
                    ):
                        proxy_sys_hits.append(fwd)
            if forwarded_targets:
                meta["forwarded_export_count"] = len(forwarded_targets)
            exec_markers = {
                "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "CreateThread",
                "CreateRemoteThread", "CreateProcessA", "CreateProcessW", "LoadLibraryA", "LoadLibraryW", "WinExec",
            }
            if len(proxy_sys_hits) >= 3 and not pkcs7_blob and bool(imported_funcs.intersection(exec_markers)):
                findings.append(
                    Finding(
                        rule_id="PE_DLL_SIDELOAD_PROXY",
                        engine="pe",
                        category="pe_capabilities",
                        title=f"Unsigned DLL proxy / sideloading forwarder pattern ({len(proxy_sys_hits)} forwarded exports)",
                        description=(
                            "Unsigned DLL forwards multiple exports to a legitimate Windows system DLL while importing "
                            "payload execution/memory APIs — characteristic of DLL search-order hijacking / sideloading implants."
                        ),
                        severity=RiskLevel.HIGH,
                        score_delta=48,
                        mitre_attack=["T1574.002"],
                        evidence={
                            "forwarded_samples": proxy_sys_hits[:10],
                            "execution_imports": sorted(imported_funcs.intersection(exec_markers))[:8],
                        },
                    )
                )

        raw_lower = raw_bytes[: 4 * 1024 * 1024].lower()
        for cluster in CAPABILITY_CLUSTERS:
            max_imp = cluster.get("max_total_imports")
            if max_imp is not None and len(imported_funcs) > max_imp:
                continue
            matched_apis: list[str] = []
            all_groups_ok = True
            for group in cluster["required_groups"]:
                hits = sorted(imported_funcs.intersection(group))
                if not hits:
                    all_groups_ok = False
                    break
                matched_apis.extend(hits)
            if not all_groups_ok:
                continue

            req_strings: list[bytes] = cluster.get("required_strings") or []
            matched_strings: list[str] = []
            if req_strings:
                for token in req_strings:
                    tok_low = token.lower()
                    # Check both ASCII and UTF-16LE representations inside the PE
                    if tok_low in raw_lower or tok_low.decode("ascii", errors="ignore").encode("utf-16le") in raw_lower:
                        matched_strings.append(token.decode("ascii", errors="replace"))
                if len(matched_strings) < int(cluster.get("min_string_hits", 1)):
                    continue

            ev: dict[str, Any] = {"matched_imports": matched_apis}
            if matched_strings:
                ev["matched_strings"] = matched_strings[:10]
            findings.append(
                Finding(
                    rule_id=cluster["id"],
                    engine="pe",
                    category="pe_capabilities",
                    title=cluster["title"],
                    description=cluster["description"],
                    severity=cluster["severity"],
                    score_delta=cluster["score"],
                    mitre_attack=cluster["mitre"],
                    evidence=ev,
                )
            )

    finally:
        pe.close()

    return findings, meta, pkcs7_blob
