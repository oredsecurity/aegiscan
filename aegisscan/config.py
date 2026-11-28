"""Configuration, scan profiles, and adversarial safety limits for AegisScan."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

from .models import ScanProfile

PACKAGE_DIR = Path(__file__).resolve().parent
if getattr(sys, "frozen", False):
    _EXE_DIR = Path(sys.executable).resolve().parent
    _BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", _EXE_DIR))
    PROJECT_ROOT = _EXE_DIR
    DEFAULT_RULES_DIR = (_EXE_DIR / "rules") if (_EXE_DIR / "rules").exists() else (_BUNDLE_DIR / "rules")
    DEFAULT_DATA_DIR = _EXE_DIR / "data"
    FRONTEND_DIST_DIR = (
        (_EXE_DIR / "frontend" / "dist")
        if (_EXE_DIR / "frontend" / "dist").exists()
        else (_BUNDLE_DIR / "frontend" / "dist")
    )
else:
    PROJECT_ROOT = PACKAGE_DIR.parent
    DEFAULT_RULES_DIR = PROJECT_ROOT / "rules"
    DEFAULT_DATA_DIR = PROJECT_ROOT / "data"
    FRONTEND_DIST_DIR = PROJECT_ROOT / "frontend" / "dist"
DEFAULT_DB_PATH = DEFAULT_DATA_DIR / "aegisscan.db"


@dataclass(frozen=True)
class ProfileLimits:
    """Performance and depth bounds tailored to each scan profile."""

    name: str
    description: str
    # Verified low-risk media/disk blobs larger than this (bytes) get fast header+tail check only
    media_fast_skip_bytes: int
    # Max size for full in-memory YARA scan (bytes); larger files scan header+tail chunks
    max_yara_scan_bytes: int
    # Max size for full SHA-256 hashing on low-risk non-executable blobs (0 = always hash)
    max_full_hash_media_bytes: int
    # Max archive file size to inspect (bytes)
    max_archive_file_bytes: int
    # Whether to hash and YARA-scan verified benign media blobs under media_fast_skip_bytes
    deep_scan_media: bool


PROFILES: dict[ScanProfile, ProfileLimits] = {
    ScanProfile.FAST_TRIAGE: ProfileLimits(
        name="Fast Triage (Large Directories)",
        description=(
            "Inspects magic bytes on every file; performs full hashing, YARA-X, and deep "
            "static analysis on all executables, scripts, documents, shortcuts, archives, "
            "and masquerading/unknown files. Verified media/disk images >25 MB receive fast "
            "header + overlay integrity checks instead of full byte-by-byte scans."
        ),
        media_fast_skip_bytes=25 * 1024 * 1024,  # 25 MB
        max_yara_scan_bytes=32 * 1024 * 1024,  # 32 MB
        max_full_hash_media_bytes=25 * 1024 * 1024,  # 25 MB
        max_archive_file_bytes=150 * 1024 * 1024,  # 150 MB
        deep_scan_media=False,
    ),
    ScanProfile.BALANCED: ProfileLimits(
        name="Balanced Standard",
        description=(
            "Computes SHA-256 and runs YARA-X + deep static analyzers on all files up to 100 MB, "
            "with header/tail + streaming hash inspection on larger files."
        ),
        media_fast_skip_bytes=100 * 1024 * 1024,  # 100 MB
        max_yara_scan_bytes=64 * 1024 * 1024,  # 64 MB
        max_full_hash_media_bytes=100 * 1024 * 1024,
        max_archive_file_bytes=300 * 1024 * 1024,  # 300 MB
        deep_scan_media=True,
    ),
    ScanProfile.FORENSIC: ProfileLimits(
        name="Forensic Exhaustive",
        description=(
            "Computes full streaming SHA-256 on every file regardless of size, runs YARA-X "
            "across bounded 128 MB slices, and performs complete deep static analysis and "
            "archive inspection."
        ),
        media_fast_skip_bytes=0,  # 0 = never fast-skip
        max_yara_scan_bytes=128 * 1024 * 1024,  # 128 MB
        max_full_hash_media_bytes=0,  # 0 = always full hash
        max_archive_file_bytes=512 * 1024 * 1024,  # 512 MB
        deep_scan_media=True,
    ),
}


# Strict adversarial parser safety caps (never exceeded regardless of profile)
class SafetyLimits:
    HEADER_READ_BYTES = 16384  # 16 KB magic / structural header read
    TAIL_READ_BYTES = 65536  # 64 KB overlay / trailer inspection
    ENTROPY_SAMPLE_BYTES = 2 * 1024 * 1024  # 2 MB cap for whole-file entropy sample
    MAX_SCRIPT_BYTES = 4 * 1024 * 1024  # 4 MB cap for script AST/regex parsing
    MAX_PDF_BYTES = 25 * 1024 * 1024  # 25 MB cap for raw PDF static parsing
    MAX_LNK_BYTES = 2 * 1024 * 1024  # 2 MB cap for .lnk binary parsing
    MAX_STRINGS_SCAN_BYTES = 8 * 1024 * 1024  # 8 MB cap for string/IOC extraction
    MAX_IOCS_PER_FILE = 60

    # Archive bomb defenses
    ARCHIVE_MAX_ENTRIES = 500
    ARCHIVE_MAX_DEPTH = 3
    ARCHIVE_MAX_ENTRY_UNCOMPRESSED = 20 * 1024 * 1024  # 20 MB per inner file
    ARCHIVE_MAX_TOTAL_UNCOMPRESSED = 80 * 1024 * 1024  # 80 MB total extracted in RAM
    ARCHIVE_MAX_COMPRESSION_RATIO = 100.0  # >100:1 on non-trivial entry = zip bomb alert
    ARCHIVE_RATIO_MIN_UNCOMPRESSED = 1 * 1024 * 1024  # check ratio once >=1 MB uncompressed

    # YARA-X per-file timeout
    YARA_TIMEOUT_SECONDS = 15

    # Default worker cap
    @staticmethod
    def resolve_workers(requested: int) -> int:
        cpu = os.cpu_count() or 4
        if requested <= 0:
            return max(2, min(cpu, 16))
        return max(1, min(requested, 64))
