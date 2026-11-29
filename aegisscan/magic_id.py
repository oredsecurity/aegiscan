"""Pure-Python deterministic magic-byte file classifier and masquerading detector.

Avoids fragile native libmagic DLL dependencies on Windows while accurately identifying
executables, documents, shortcuts, archives, scripts, media blobs, and disguised files.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .models import FileCategory, Finding, RiskLevel
from .safety import detect_bidi_spoofing

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".com", ".efi",
    ".msi", ".msp", ".elf", ".so", ".dylib", ".macho", ".bin", ".pif",
}

SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".wsf", ".wsh", ".hta", ".py", ".pyw", ".sh", ".bash", ".zsh", ".php",
    ".phtml", ".asp", ".aspx", ".jsp", ".jspx", ".pl", ".rb", ".lua", ".sct",
    ".reg", ".inf", ".csproj", ".vcxproj",
}

DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".docm", ".dot", ".dotm", ".dotx",
    ".xls", ".xlsx", ".xlsm", ".xlsb", ".xltm", ".xlam",
    ".ppt", ".pptx", ".pptm", ".rtf", ".odt", ".ods", ".odp", ".one",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".apk", ".war", ".ear", ".7z", ".rar", ".tar",
    ".gz", ".tgz", ".bz2", ".xz", ".cab", ".nupkg", ".xpi", ".crx",
}

DISK_IMAGE_EXTENSIONS = {
    ".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".dmg", ".qcow2", ".wim",
}

MEDIA_EXTENSIONS = {
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".mpeg", ".mpg", ".ts",
    ".mp3", ".wav", ".flac", ".aac", ".ogg", ".opus", ".m4a", ".wma",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff", ".tif", ".ico", ".heic", ".avif", ".raw", ".cr2", ".nef", ".dng", ".psd",
}

BENIGN_DECOTY_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".mp4", ".mp3", ".wav", ".mkv", ".avi",
}

DANGEROUS_DOUBLE_EXT_TAILS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".wsf", ".lnk", ".msi", ".dll", ".cpl",
}


@dataclass(frozen=True)
class MagicResult:
    magic_type: str
    category: FileCategory
    description: str


def _is_valid_pe(header: bytes) -> bool:
    if len(header) < 64 or not header.startswith(b"MZ"):
        return False
    pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
    if 0 < pe_offset <= len(header) - 4:
        return header[pe_offset : pe_offset + 4] == b"PE\x00\x00"
    # Very large DOS stub beyond header read: check reasonable PE offset range
    return 64 <= pe_offset < 0x10000


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    # Check UTF-16 BOM
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 128)
    return (printable / len(sample)) >= 0.90


def _detect_script_content(header: bytes, ext: str) -> Optional[MagicResult]:
    """Identify script/markup files by shebang, tags, or extension + text verification."""
    if not _looks_like_text(header):
        return None
    try:
        text = header[:2048].decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n")
    except Exception:
        return None
    lower = text.lower()
    if text.startswith("#!"):
        first_line = lower.splitlines()[0] if lower.splitlines() else ""
        if "python" in first_line:
            return MagicResult("script/python", FileCategory.SCRIPT, "Python script (shebang)")
        if any(sh in first_line for sh in ("sh", "bash", "zsh", "dash")):
            return MagicResult("script/shell", FileCategory.SCRIPT, "POSIX shell script (shebang)")
        return MagicResult("script/generic", FileCategory.SCRIPT, "Executable script (shebang)")
    if lower.startswith("<?php") or "<?php" in lower[:512]:
        return MagicResult("script/php", FileCategory.SCRIPT, "PHP script")
    if "<hta:application" in lower[:1024]:
        return MagicResult("script/hta", FileCategory.SCRIPT, "HTML Application (HTA)")
    if ext in SCRIPT_EXTENSIONS:
        return MagicResult(f"script/{ext.lstrip('.')}", FileCategory.SCRIPT, f"Script source ({ext})")
    if lower.startswith(("<!doctype html", "<html", "<svg", "<?xml")) or ext in {".svg", ".htm", ".html"}:
        if ext in {".hta", ".sct", ".wsf"}:
            return MagicResult(f"script/{ext.lstrip('.')}", FileCategory.SCRIPT, f"XML/HTML script ({ext})")
        full_hdr_low = header.decode("utf-8", errors="ignore").lower()
        if ("<script" in full_hdr_low or "onload=" in full_hdr_low or "msSaveOrOpenBlob".lower() in full_hdr_low) and ext in {".svg", ".htm", ".html"}:
            return MagicResult("script/svg" if ext == ".svg" else "script/html", FileCategory.SCRIPT, "HTML/SVG with active script")
    return MagicResult("text/plain", FileCategory.TEXT, "Plain text")


def classify_magic(header: bytes, extension: str) -> MagicResult:
    """Classify a file primarily from its magic bytes, with extension fallback only when safe."""
    ext = extension.lower()

    if not header:
        return MagicResult("empty", FileCategory.UNKNOWN, "Empty file (0 bytes)")

    # 1. Executables (highest priority — catch masquerading immediately!)
    if _is_valid_pe(header):
        return MagicResult("application/x-dosexec", FileCategory.EXECUTABLE, "Windows PE Executable (MZ/PE)")
    if header.startswith(b"\x7fELF"):
        return MagicResult("application/x-elf", FileCategory.EXECUTABLE, "ELF Binary (Linux/Unix)")
    if header[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ):
        if header[:4] == b"\xca\xfe\xba\xbe" and ext == ".class":
            return MagicResult("application/java-vm", FileCategory.EXECUTABLE, "Java Class Bytecode")
        return MagicResult("application/x-mach-binary", FileCategory.EXECUTABLE, "Mach-O Binary (macOS)")
    if header.startswith(b"\x00asm"):
        return MagicResult("application/wasm", FileCategory.EXECUTABLE, "WebAssembly Module")

    # 2. Windows Shortcuts (.lnk) — MS-SHLLINK magic header + CLSID
    if len(header) >= 20 and header[:4] == b"\x4c\x00\x00\x00" and header[4:20] == bytes.fromhex("0114020000000000c000000000000046"):
        return MagicResult("application/x-ms-shortcut", FileCategory.SHORTCUT, "Windows Shell Link (.lnk)")

    # 3. Documents
    if header.startswith(b"%PDF-"):
        return MagicResult("application/pdf", FileCategory.DOCUMENT, "PDF Document")
    if header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        if ext == ".msi" or ext == ".msp":
            return MagicResult("application/x-msi", FileCategory.EXECUTABLE, "Windows Installer (MSI/OLE2)")
        return MagicResult("application/x-ole-storage", FileCategory.DOCUMENT, "Microsoft OLE2 Compound Document")
    if header.startswith(b"{\\rtf"):
        return MagicResult("application/rtf", FileCategory.DOCUMENT, "Rich Text Format (RTF)")

    # 4. Archives & ZIP-based containers (OOXML / JAR / APK / ZIP)
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        if ext in {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotm", ".xlam", ".odt", ".ods", ".odp"}:
            return MagicResult("application/ooxml", FileCategory.DOCUMENT, f"Office Open XML Document ({ext})")
        if ext in {".jar", ".war", ".ear", ".apk"}:
            return MagicResult("application/java-archive", FileCategory.ARCHIVE, f"Java/Android Archive ({ext})")
        return MagicResult("application/zip", FileCategory.ARCHIVE, "ZIP Archive")
    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return MagicResult("application/x-7z-compressed", FileCategory.ARCHIVE, "7-Zip Archive")
    if header.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return MagicResult("application/x-rar-compressed", FileCategory.ARCHIVE, "RAR Archive")
    if header.startswith(b"\x1f\x8b\x08"):
        return MagicResult("application/gzip", FileCategory.ARCHIVE, "GZIP Compressed Data")
    if header.startswith(b"BZh"):
        return MagicResult("application/x-bzip2", FileCategory.ARCHIVE, "BZIP2 Archive")
    if header.startswith(b"\xfd7zXZ\x00"):
        return MagicResult("application/x-xz", FileCategory.ARCHIVE, "XZ Compressed Data")
    if header.startswith(b"MSCF\x00\x00\x00\x00"):
        return MagicResult("application/vnd.ms-cab-compressed", FileCategory.ARCHIVE, "Microsoft Cabinet Archive (CAB)")
    if len(header) > 265 and header[257:262] == b"ustar":
        return MagicResult("application/x-tar", FileCategory.ARCHIVE, "POSIX TAR Archive")

    # 5. Databases
    if header.startswith(b"SQLite format 3\x00"):
        return MagicResult("application/x-sqlite3", FileCategory.DATABASE, "SQLite 3 Database")

    # 6. Disk images (ISO9660 CD001 signature or VHDX/WIM)
    if header.startswith(b"vhdxfile"):
        return MagicResult("application/x-vhdx", FileCategory.DISK_IMAGE, "Hyper-V Virtual Hard Disk (VHDX)")
    if header.startswith(b"MSWIM\x00\x00\x00"):
        return MagicResult("application/x-ms-wim", FileCategory.DISK_IMAGE, "Windows Imaging Format (WIM)")
    if ext in DISK_IMAGE_EXTENSIONS:
        return MagicResult(f"application/x-disk-image", FileCategory.DISK_IMAGE, f"Disk Image ({ext})")

    # 7. Verified Media (enables safe fast-skip on large media blobs)
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return MagicResult("image/png", FileCategory.MEDIA, "PNG Image")
    if header.startswith(b"\xff\xd8\xff"):
        return MagicResult("image/jpeg", FileCategory.MEDIA, "JPEG Image")
    if header.startswith((b"GIF87a", b"GIF89a")):
        return MagicResult("image/gif", FileCategory.MEDIA, "GIF Image")
    if header.startswith(b"RIFF") and len(header) >= 12:
        tag = header[8:12]
        if tag == b"WEBP":
            return MagicResult("image/webp", FileCategory.MEDIA, "WebP Image")
        if tag == b"WAVE":
            return MagicResult("audio/wav", FileCategory.MEDIA, "WAV Audio")
        if tag == b"AVI ":
            return MagicResult("video/x-msvideo", FileCategory.MEDIA, "AVI Video")
    if header.startswith(b"BM") and ext == ".bmp":
        return MagicResult("image/bmp", FileCategory.MEDIA, "BMP Image")
    if len(header) >= 12 and header[4:8] == b"ftyp":
        return MagicResult("video/mp4", FileCategory.MEDIA, "MP4/MOV ISO Media")
    if header.startswith(b"\x1a\x45\xdf\xa3"):
        return MagicResult("video/x-matroska", FileCategory.MEDIA, "Matroska/WebM Video")
    if header.startswith(b"fLaC"):
        return MagicResult("audio/flac", FileCategory.MEDIA, "FLAC Audio")
    if header.startswith(b"OggS"):
        return MagicResult("audio/ogg", FileCategory.MEDIA, "OGG Media")
    if header.startswith(b"ID3") or (len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xE0) == 0xE0 and ext == ".mp3"):
        return MagicResult("audio/mpeg", FileCategory.MEDIA, "MP3 Audio")
    if header.startswith(b"8BPS"):
        return MagicResult("image/vnd.adobe.photoshop", FileCategory.MEDIA, "Adobe Photoshop (PSD)")
    if header.startswith((b"II*\x00", b"MM\x00*")) and ext in {".tif", ".tiff", ".dng", ".cr2", ".nef"}:
        return MagicResult("image/tiff", FileCategory.MEDIA, "TIFF/RAW Image")

    # 8. Text & Scripts
    text_hit = _detect_script_content(header, ext)
    if text_hit is not None:
        return text_hit

    # 9. Fallback binary
    if ext in EXECUTABLE_EXTENSIONS:
        return MagicResult("application/octet-stream", FileCategory.EXECUTABLE, f"Unverified executable extension ({ext})")
    if ext in ARCHIVE_EXTENSIONS:
        return MagicResult("application/octet-stream", FileCategory.ARCHIVE, f"Archive ({ext})")
    return MagicResult("application/octet-stream", FileCategory.BINARY_OTHER, "Generic Binary Data")


def check_masquerading(file_path: Path, magic: MagicResult) -> list[Finding]:
    """Detect extension spoofing, RLO Unicode filename attacks, and dangerous double extensions."""
    findings: list[Finding] = []
    name = file_path.name
    ext = file_path.suffix.lower()

    # 1. Unicode BiDi / Right-to-Left Override spoofing (MITRE T1036.002)
    bidi_hits = detect_bidi_spoofing(name)
    if bidi_hits:
        findings.append(
            Finding(
                rule_id="MASQ_UNICODE_RLO",
                engine="magic",
                category="masquerading",
                title="Unicode Right-to-Left Override (RLO) filename spoofing",
                description=(
                    "Filename contains hidden Unicode bidirectional override control characters "
                    "commonly abused to visually reverse an executable extension (e.g., making an .exe appear as .pdf)."
                ),
                severity=RiskLevel.CRITICAL,
                score_delta=75,
                mitre_attack=["T1036.002"],
                evidence={"bidi_controls": bidi_hits, "raw_name_repr": repr(name)},
            )
        )

    # 2. Dangerous double extension (e.g., invoice.pdf.exe, photo.jpg.scr) (MITRE T1036.007)
    suffixes = [s.lower() for s in file_path.suffixes]
    if len(suffixes) >= 2:
        last_ext = suffixes[-1]
        prev_ext = suffixes[-2]
        if last_ext in DANGEROUS_DOUBLE_EXT_TAILS and prev_ext in BENIGN_DECOTY_EXTENSIONS:
            findings.append(
                Finding(
                    rule_id="MASQ_DOUBLE_EXTENSION",
                    engine="magic",
                    category="masquerading",
                    title=f"Suspicious double extension ({prev_ext}{last_ext})",
                    description=(
                        f"File combines a decoy document/media extension ({prev_ext}) with an "
                        f"executable/script extension ({last_ext}), a classic social-engineering disguise."
                    ),
                    severity=RiskLevel.HIGH,
                    score_delta=45,
                    mitre_attack=["T1036.007"],
                    evidence={"filename": name, "suffixes": suffixes},
                )
            )

    # 3. Magic-byte vs. extension mismatch (MITRE T1036.008)
    if magic.category == FileCategory.EXECUTABLE and ext and ext not in EXECUTABLE_EXTENSIONS and ext not in {".tmp", ".bak", ".old", ".orig", ".dat", ".node", ".pyd", ".ax", ".mui", ".ime", ".tsp", ".acm", ".flt", ".rll", ".vxd", ".xll"}:
        # High severity if disguised as a benign document or media file
        is_decoy = ext in BENIGN_DECOTY_EXTENSIONS
        findings.append(
            Finding(
                rule_id="MASQ_EXECUTABLE_EXTENSION_MISMATCH",
                engine="magic",
                category="masquerading",
                title=f"Executable binary disguised with '{ext}' extension",
                description=(
                    f"File header identifies as {magic.description}, but its extension is '{ext}'. "
                    "Disguising executables as documents or media is a strong indicator of evasion."
                ),
                severity=RiskLevel.CRITICAL if is_decoy else RiskLevel.HIGH,
                score_delta=65 if is_decoy else 40,
                mitre_attack=["T1036.008"],
                evidence={"magic_type": magic.magic_type, "extension": ext},
            )
        )
    elif magic.category == FileCategory.SHORTCUT and ext != ".lnk":
        findings.append(
            Finding(
                rule_id="MASQ_SHORTCUT_EXTENSION_MISMATCH",
                engine="magic",
                category="masquerading",
                title=f"Windows Shortcut (.lnk) disguised with '{ext or '(none)'}' extension",
                description="File header is a binary Windows Shell Link (.lnk) but does not use the .lnk extension.",
                severity=RiskLevel.HIGH,
                score_delta=45,
                mitre_attack=["T1036.008", "T1547.009"],
                evidence={"magic_type": magic.magic_type, "extension": ext},
            )
        )
    elif magic.category == FileCategory.SCRIPT and ext in MEDIA_EXTENSIONS:
        findings.append(
            Finding(
                rule_id="MASQ_SCRIPT_AS_MEDIA",
                engine="magic",
                category="masquerading",
                title=f"Script code disguised as media file ('{ext}')",
                description=f"File contains {magic.description} content while carrying a media extension '{ext}'.",
                severity=RiskLevel.HIGH,
                score_delta=50,
                mitre_attack=["T1036.008"],
                evidence={"magic_type": magic.magic_type, "extension": ext},
            )
        )

    return findings
