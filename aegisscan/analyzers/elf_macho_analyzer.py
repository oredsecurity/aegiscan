"""Pure-Python static analyzer for ELF (Linux/Unix) and Mach-O (macOS) binaries."""

from __future__ import annotations

import struct
from typing import Any

from ..models import Finding, RiskLevel
from ..safety import shannon_entropy

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SUSPICIOUS_ELF_SYMBOLS = [
    (b"memfd_create", "Fileless in-memory execution via memfd_create", "T1620", 30),
    (b"ptrace", "Process tracing / anti-debug / injection primitive (ptrace)", "T1055.008", 16),
    (b"LD_PRELOAD", "Dynamic linker hijacking reference (LD_PRELOAD)", "T1574.006", 20),
    (b"/dev/tcp/", "Embedded interactive network redirection (/dev/tcp/)", "T1059.004", 40),
    (b"/etc/shadow", "Direct reference to Unix password shadow file", "T1003.008", 35),
]


def analyze_elf_or_macho(raw_bytes: bytes, magic_type: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    meta: dict[str, Any] = {}

    if not raw_bytes:
        return findings, meta

    sample = raw_bytes[: 2 * 1024 * 1024]
    overall_entropy = shannon_entropy(sample)
    meta["sample_entropy"] = overall_entropy

    if magic_type == "application/x-elf" and len(raw_bytes) >= 64 and raw_bytes.startswith(b"\x7fELF"):
        ei_class = raw_bytes[4]  # 1 = 32-bit, 2 = 64-bit
        ei_data = raw_bytes[5]   # 1 = little endian, 2 = big endian
        endian = "<" if ei_data == 1 else ">"
        meta["elf_bits"] = 64 if ei_class == 2 else 32
        meta["elf_endian"] = "little" if ei_data == 1 else "big"

        try:
            rwx_segments = 0
            if ei_class == 2 and len(raw_bytes) >= 64:
                e_phoff = struct.unpack_from(f"{endian}Q", raw_bytes, 32)[0]
                e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", raw_bytes, 54)
                meta["program_headers"] = e_phnum
                for i in range(min(e_phnum, 64)):
                    off = e_phoff + i * e_phentsize
                    if off + 8 <= len(raw_bytes):
                        p_type, p_flags = struct.unpack_from(f"{endian}II", raw_bytes, off)
                        if p_type == 1 and (p_flags & (PF_W | PF_X)) == (PF_W | PF_X):
                            rwx_segments += 1
            elif ei_class == 1 and len(raw_bytes) >= 52:
                e_phoff = struct.unpack_from(f"{endian}I", raw_bytes, 28)[0]
                e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", raw_bytes, 42)
                meta["program_headers"] = e_phnum
                for i in range(min(e_phnum, 64)):
                    off = e_phoff + i * e_phentsize
                    if off + 28 <= len(raw_bytes):
                        p_type = struct.unpack_from(f"{endian}I", raw_bytes, off)[0]
                        p_flags = struct.unpack_from(f"{endian}I", raw_bytes, off + 24)[0]
                        if p_type == 1 and (p_flags & (PF_W | PF_X)) == (PF_W | PF_X):
                            rwx_segments += 1

            if rwx_segments > 0:
                findings.append(
                    Finding(
                        rule_id="ELF_RWX_SEGMENT",
                        engine="elf_macho",
                        category="elf_macho",
                        title=f"ELF binary contains {rwx_segments} Writable+Executable (RWX) PT_LOAD segment(s)",
                        description="Writable and executable memory segments are strong indicators of packed ELF malware or runtime code injection.",
                        severity=RiskLevel.HIGH,
                        score_delta=35,
                        mitre_attack=["T1027.002"],
                        evidence={"rwx_segments": rwx_segments},
                    )
                )
        except Exception:
            pass

        if b"UPX!" in sample:
            findings.append(
                Finding(
                    rule_id="ELF_UPX_PACKED",
                    engine="elf_macho",
                    category="elf_macho",
                    title="UPX-packed ELF executable",
                    description="ELF binary contains UPX packer signatures.",
                    severity=RiskLevel.LOW,
                    score_delta=18,
                    mitre_attack=["T1027.002"],
                    evidence={"packer": "UPX"},
                )
            )

        for sym, desc, mitre, score in SUSPICIOUS_ELF_SYMBOLS:
            if sym in sample:
                findings.append(
                    Finding(
                        rule_id=f"ELF_SYM_{sym.decode('ascii', errors='ignore').strip('/').upper()}",
                        engine="elf_macho",
                        category="elf_macho",
                        title=desc,
                        description=f"ELF binary references suspicious symbol or path '{sym.decode('ascii', errors='ignore')}'.",
                        severity=RiskLevel.HIGH if score >= 35 else RiskLevel.MEDIUM,
                        score_delta=score,
                        mitre_attack=[mitre],
                        evidence={"matched_token": sym.decode("ascii", errors="ignore")},
                    )
                )

    if overall_entropy >= 7.5 and len(raw_bytes) >= 16384:
        findings.append(
            Finding(
                rule_id="BIN_HIGH_ENTROPY_PACKED",
                engine="elf_macho",
                category="entropy",
                title=f"High-entropy binary ({overall_entropy:.2f}/8.0)",
                description="Binary exhibits high Shannon entropy consistent with packing or embedded encrypted payloads.",
                severity=RiskLevel.LOW,
                score_delta=15,
                mitre_attack=["T1027.002"],
                evidence={"entropy": overall_entropy},
            )
        )

    return findings, meta
