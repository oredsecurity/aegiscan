"""Static .NET (CLR / C# / VB.NET) Metadata & #US User-String Analyzer using Mandiant's dnfile.

Many commodity Windows stealers, RATs, and loaders are compiled .NET assemblies whose
standard PE import table only lists mscoree.dll!_CorExeMain. Parsing ECMA-335 CLR
metadata exposes true managed API references, P/Invoke unmanaged imports, obfuscators,
and UTF-16LE user strings passively in milliseconds.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

from ..models import Finding, RiskLevel

KNOWN_DOTNET_OBFUSCATORS: list[tuple[str, str]] = [
    ("ConfuserEx", "ConfuserEx"),
    ("Confuser.Core", "ConfuserEx"),
    ("SmartAssembly", "SmartAssembly"),
    ("PoweredByAttribute", "SmartAssembly"),
    ("DotfuscatorAttribute", "Dotfuscator"),
    ("BabelObfuscator", "Babel .NET"),
    ("CryptoObfuscator", "Crypto Obfuscator"),
    ("NineRays.Obfuscator", "Spices.Net"),
    ("YanoAttribute", "Yano Obfuscator"),
    ("Xenocode", "Xenocode"),
    ("Eazfuscator", "Eazfuscator.NET"),
    ("Obfuscar", "Obfuscar"),
    (".NET Reactor", ".NET Reactor"),
    ("Costura", "Costura.Fody (embedded assembly packer)"),
]

SUSPICIOUS_PINVOKE_APIS = {
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "SetThreadContext",
    "QueueUserAPC",
    "ResumeThread",
    "VirtualProtect",
    "VirtualAlloc",
    "AmsiScanBuffer",
    "EtwEventWrite",
    "MiniDumpWriteDump",
    "SetWindowsHookEx",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "CryptUnprotectData",
}

INJECTION_PINVOKE_SET = {
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "SetThreadContext",
    "QueueUserAPC",
}


def _is_mangled_identifier(name: str) -> bool:
    if not name:
        return False
    # Non-ASCII or control/zero-width unicode symbols commonly emitted by .NET obfuscators
    non_ascii = sum(1 for ch in name if ord(ch) < 32 or ord(ch) > 126)
    return non_ascii >= 2


def analyze_dotnet(
    file_path: Path, raw_bytes: Optional[bytes] = None
) -> tuple[list[Finding], dict[str, Any], bytes]:
    """Analyze a PE file for .NET CLR metadata.

    Returns (findings, metadata, user_strings_utf8_bytes_for_ioc_extraction).
    If the PE is not a .NET assembly, returns ([], {}, b"").
    """
    findings: list[Finding] = []
    meta: dict[str, Any] = {}
    us_bytes_out = b""

    try:
        import dnfile
    except ImportError:
        return findings, meta, us_bytes_out

    try:
        dn = dnfile.dnPE(data=raw_bytes) if raw_bytes is not None else dnfile.dnPE(str(file_path))
    except Exception:
        return findings, meta, us_bytes_out

    try:
        if not getattr(dn, "net", None) or not getattr(dn.net, "mdtables", None):
            return findings, meta, us_bytes_out

        meta["is_dotnet"] = True
        if getattr(dn.net, "metadata", None) and getattr(dn.net.metadata, "struct", None):
            ver = getattr(dn.net.metadata.struct, "Version", b"")
            if isinstance(ver, bytes):
                meta["runtime_version"] = ver.rstrip(b"\x00").decode("ascii", errors="ignore")
            else:
                meta["runtime_version"] = str(ver)

        flags = getattr(dn.net, "flags", None)
        if flags is not None:
            meta["il_only"] = bool(getattr(flags, "CLR_ILONLY", False))
            meta["strong_name_signed"] = bool(getattr(flags, "CLR_STRONGNAMESIGNED", False))
            meta["native_entrypoint"] = bool(getattr(flags, "CLR_NATIVE_ENTRYPOINT", False))

        tables = dn.net.mdtables

        # Assembly & Module names
        if tables.Assembly and tables.Assembly.rows:
            row = tables.Assembly.rows[0]
            meta["assembly_name"] = str(getattr(row, "Name", "") or "")
        if tables.Module and tables.Module.rows:
            row = tables.Module.rows[0]
            meta["module_name"] = str(getattr(row, "Name", "") or "")

        # Collect TypeRefs, MemberRefs, TypeDefs, Resources, and P/Invoke ImplMaps
        type_refs: set[str] = set()
        member_refs: set[str] = set()
        pinvokes: list[str] = []
        obfuscators_found: set[str] = set()
        mangled_types = 0
        total_types = 0

        if tables.TypeRef:
            for row in tables.TypeRef.rows[:2000]:
                ns = str(getattr(row, "TypeNamespace", "") or "")
                nm = str(getattr(row, "TypeName", "") or "")
                full = f"{ns}.{nm}" if ns else nm
                if full:
                    type_refs.add(full)
                    for sig, label in KNOWN_DOTNET_OBFUSCATORS:
                        if sig.lower() in full.lower():
                            obfuscators_found.add(label)

        if tables.MemberRef:
            for row in tables.MemberRef.rows[:3000]:
                nm = str(getattr(row, "Name", "") or "")
                if nm:
                    member_refs.add(nm)

        if tables.TypeDef:
            for row in tables.TypeDef.rows[:2000]:
                total_types += 1
                nm = str(getattr(row, "TypeName", "") or "")
                ns = str(getattr(row, "TypeNamespace", "") or "")
                full = f"{ns}.{nm}" if ns else nm
                if _is_mangled_identifier(nm):
                    mangled_types += 1
                for sig, label in KNOWN_DOTNET_OBFUSCATORS:
                    if sig.lower() in full.lower():
                        obfuscators_found.add(label)

        if tables.ImplMap:
            for row in tables.ImplMap.rows[:500]:
                imp_name = str(getattr(row, "ImportName", "") or "")
                if imp_name:
                    pinvokes.append(imp_name)

        resources: list[str] = []
        if tables.ManifestResource:
            for row in tables.ManifestResource.rows[:200]:
                rname = str(getattr(row, "Name", "") or "")
                if rname:
                    resources.append(rname)
                    if rname.lower().startswith("costura."):
                        obfuscators_found.add("Costura.Fody (embedded assembly packer)")

        # Extract bounded #US (User Strings) heap
        user_strings: list[str] = []
        us_stream = getattr(dn.net, "user_strings", None)
        if us_stream is not None:
            try:
                size = getattr(us_stream, "sizeof", lambda: 0)()
                idx = 1
                while idx < min(size, 512 * 1024) and len(user_strings) < 600:
                    us_item = us_stream.get(idx)
                    if us_item is None:
                        idx += 1
                        continue
                    val = getattr(us_item, "value", None)
                    if isinstance(val, str) and len(val) >= 4:
                        user_strings.append(val[:300])
                    step = getattr(us_item, "raw_size", 0) or (len(getattr(us_item, "raw_data", b"")) + 1)
                    idx += max(1, step)
            except Exception:
                pass

        us_joined = "\n".join(user_strings)
        us_bytes_out = us_joined.encode("utf-8", errors="ignore")

        meta["type_ref_count"] = len(type_refs)
        meta["member_ref_count"] = len(member_refs)
        meta["pinvoke_count"] = len(pinvokes)
        meta["pinvokes_sample"] = sorted(set(pinvokes))[:25]
        meta["resources_sample"] = resources[:20]
        meta["obfuscators"] = sorted(obfuscators_found)
        meta["mangled_type_count"] = mangled_types
        meta["user_strings_count"] = len(user_strings)

        # ── Evaluate .NET Threat Capability Clusters ───────────────────────

        # 1. Reflective / In-Memory Assembly Loading (T1620)
        has_assembly_load = (
            any("System.Reflection.Assembly" in t for t in type_refs)
            and bool({"Load", "LoadFrom", "UnsafeLoadFrom"} & member_refs)
        )
        has_decode_or_crypto = bool(
            {"FromBase64String", "CreateDecryptor", "TransformFinalBlock"} & member_refs
            or any(
                k in t
                for t in type_refs
                for k in ("GZipStream", "DeflateStream", "RijndaelManaged", "AesManaged", "Rfc2898DeriveBytes")
            )
        )
        if has_assembly_load and has_decode_or_crypto:
            findings.append(
                Finding(
                    rule_id="DOTNET_REFLECTIVE_LOADER",
                    engine="dotnet",
                    category="pe_capabilities",
                    title=".NET in-memory reflective assembly loader detected",
                    description=(
                        "Managed assembly combines System.Reflection.Assembly.Load with Base64/compression/encryption "
                        "decoding — the primary pattern used by .NET malware crypters and fileless loaders."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=62,
                    mitre_attack=["T1620", "T1027"],
                    evidence={
                        "assembly_load": True,
                        "obfuscators": sorted(obfuscators_found),
                    },
                )
            )

        # 2. Unmanaged P/Invoke Process Injection / Defense Evasion (T1055 / T1562)
        pinvoke_set = set(pinvokes)
        inj_hits = sorted(pinvoke_set & INJECTION_PINVOKE_SET)
        if len(inj_hits) >= 3:
            findings.append(
                Finding(
                    rule_id="DOTNET_PINVOKE_INJECTION",
                    engine="dotnet",
                    category="pe_capabilities",
                    title=f".NET P/Invoke unmanaged process injection cluster ({len(inj_hits)} APIs)",
                    description=(
                        "Managed binary uses P/Invoke (ImplMap) to call low-level Windows process injection or "
                        "hollowing APIs directly, bypassing standard PE import table visibility."
                    ),
                    severity=RiskLevel.CRITICAL,
                    score_delta=75,
                    mitre_attack=["T1055"],
                    evidence={"pinvoke_apis": inj_hits},
                )
            )
        elif "AmsiScanBuffer" in pinvoke_set or ("AmsiScanBuffer" in us_joined and "VirtualProtect" in pinvoke_set):
            findings.append(
                Finding(
                    rule_id="DOTNET_AMSI_PATCH",
                    engine="dotnet",
                    category="pe_capabilities",
                    title=".NET binary references AMSI patching via P/Invoke",
                    description="Managed binary references AmsiScanBuffer alongside unmanaged memory protection calls.",
                    severity=RiskLevel.CRITICAL,
                    score_delta=80,
                    mitre_attack=["T1562.001"],
                    evidence={"pinvoke_apis": sorted(pinvoke_set & SUSPICIOUS_PINVOKE_APIS)},
                )
            )

        # 3. Credential / Browser DPAPI Stealer (T1555.003)
        has_dpapi = (
            any("ProtectedData" in t for t in type_refs)
            or "CryptUnprotectData" in pinvoke_set
            or "BCryptDecrypt" in pinvoke_set
        )
        has_net_exfil = any(
            k in t for t in type_refs for k in ("WebClient", "HttpClient", "SmtpClient", "TcpClient")
        )
        us_lower = us_joined.lower()
        has_browser_or_wallet_str = any(
            tok in us_lower
            for tok in ("login data", "local state", "wallet.dat", "metamask", "discord.com/api/webhooks", "api.telegram.org/bot")
        )
        if has_dpapi and (has_browser_or_wallet_str or has_net_exfil):
            findings.append(
                Finding(
                    rule_id="DOTNET_CREDENTIAL_STEALER",
                    engine="dotnet",
                    category="pe_capabilities",
                    title=".NET DPAPI / credential decryption paired with network/browser targeting",
                    description="Managed assembly combines Windows DPAPI decryption with outbound network or browser/wallet targets.",
                    severity=RiskLevel.CRITICAL if has_browser_or_wallet_str else RiskLevel.HIGH,
                    score_delta=80 if has_browser_or_wallet_str else 50,
                    mitre_attack=["T1555.003"],
                    evidence={
                        "dpapi": True,
                        "network_client": has_net_exfil,
                        "browser_or_wallet_strings": has_browser_or_wallet_str,
                    },
                )
            )

        # 4. Hidden Process Dropper / Downloader (T1059 / T1105)
        has_proc_start = any("System.Diagnostics.Process" in t for t in type_refs) and bool(
            {"Start", "set_CreateNoWindow", "set_WindowStyle"} & member_refs
        )
        has_download = bool({"DownloadFile", "DownloadData", "DownloadString", "GetByteArrayAsync"} & member_refs)
        if has_proc_start and has_download:
            findings.append(
                Finding(
                    rule_id="DOTNET_DOWNLOAD_AND_EXEC",
                    engine="dotnet",
                    category="pe_capabilities",
                    title=".NET downloader + hidden process execution capability",
                    description="Managed binary combines remote download APIs with System.Diagnostics.Process execution.",
                    severity=RiskLevel.HIGH,
                    score_delta=52,
                    mitre_attack=["T1105", "T1059"],
                    evidence={"matched_members": sorted({"Start", "set_CreateNoWindow", "DownloadFile", "DownloadData", "DownloadString"} & member_refs)},
                )
            )

        # 5. Keylogging / Screen Capture Surveillance (T1056.001 / T1113)
        has_keylog = bool({"SetWindowsHookEx", "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState"} & pinvoke_set)
        has_screen = "CopyFromScreen" in member_refs
        if has_keylog or (has_screen and has_net_exfil):
            findings.append(
                Finding(
                    rule_id="DOTNET_SURVEILLANCE_CAPABILITY",
                    engine="dotnet",
                    category="pe_capabilities",
                    title=".NET keylogging or screen-capture surveillance APIs detected",
                    description="Managed binary invokes keyboard hooks or screen capture routines.",
                    severity=RiskLevel.MEDIUM,
                    score_delta=38,
                    mitre_attack=["T1056.001", "T1113"],
                    evidence={"keylog_pinvoke": has_keylog, "screen_capture": has_screen},
                )
            )

        # 6. .NET Obfuscator / Mangled Symbols (T1027)
        mangled_ratio = (mangled_types / total_types) if total_types >= 5 else 0.0
        if obfuscators_found or mangled_ratio >= 0.35:
            findings.append(
                Finding(
                    rule_id="DOTNET_OBFUSCATED_ASSEMBLY",
                    engine="dotnet",
                    category="pe_anomaly",
                    title=(
                        f".NET obfuscator/packer detected: {', '.join(sorted(obfuscators_found))}"
                        if obfuscators_found
                        else f"Heavily obfuscated .NET symbol names ({mangled_types}/{total_types} types)"
                    ),
                    description="Assembly contains known .NET obfuscator/crypter markers or heavily mangled Unicode type identifiers.",
                    severity=RiskLevel.MEDIUM,
                    score_delta=32,
                    mitre_attack=["T1027"],
                    evidence={
                        "obfuscators": sorted(obfuscators_found),
                        "mangled_types": mangled_types,
                        "total_types": total_types,
                    },
                )
            )

        # 7. Suspicious commands hidden in .NET #US User Strings
        if re.search(r"powershell[^\r\n]{0,120}(?:-enc|-w\s+hidden|downloadstring|iex\b)", us_joined, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="DOTNET_EMBEDDED_PS_COMMAND",
                    engine="dotnet",
                    category="script_threat",
                    title="Embedded obfuscated/hidden PowerShell command in .NET #US string heap",
                    description="Decoded .NET UTF-16LE user strings contain a suspicious PowerShell execution command.",
                    severity=RiskLevel.HIGH,
                    score_delta=60,
                    mitre_attack=["T1059.001"],
                    evidence={"heap": "#US"},
                )
            )

    finally:
        try:
            dn.close()
        except Exception:
            pass

    return findings, meta, us_bytes_out
