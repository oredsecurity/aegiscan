"""Core data models for AegisScan."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    CLEAN = "clean"
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScanProfile(str, Enum):
    FAST_TRIAGE = "fast_triage"
    BALANCED = "balanced"
    FORENSIC = "forensic"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class FileCategory(str, Enum):
    EXECUTABLE = "executable"
    SCRIPT = "script"
    DOCUMENT = "document"
    SHORTCUT = "shortcut"
    ARCHIVE = "archive"
    MEDIA = "media"
    DATABASE = "database"
    TEXT = "text"
    DISK_IMAGE = "disk_image"
    BINARY_OTHER = "binary_other"
    UNKNOWN = "unknown"


class Finding(BaseModel):
    rule_id: str
    engine: str
    category: str
    title: str
    description: str
    severity: RiskLevel
    score_delta: int = Field(ge=0, le=100)
    mitre_attack: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)


class ExtractedIOC(BaseModel):
    ioc_type: str  # url, ip, domain, registry, wallet, path, email
    value_defanged: str
    context: str = ""


class SignatureInfo(BaseModel):
    checked: bool = False
    is_signed: bool = False
    is_valid: bool = False
    status: str = "not_checked"  # valid, unsigned, invalid, untrusted, revoked, error, unsupported
    signer: Optional[str] = None
    issuer: Optional[str] = None
    error: Optional[str] = None


class FileScanResult(BaseModel):
    file_path: str
    file_name: str
    extension: str = ""
    file_size: int = 0
    mtime_ns: int = 0
    sha256: str = ""
    md5: str = ""
    magic_type: str = "unknown"
    file_category: FileCategory = FileCategory.UNKNOWN
    entropy: float = 0.0
    risk_score: int = Field(default=0, ge=0, le=100)
    risk_level: RiskLevel = RiskLevel.CLEAN
    verdict: str = "Clean"
    signature: SignatureInfo = Field(default_factory=SignatureInfo)
    findings: list[Finding] = Field(default_factory=list)
    iocs: list[ExtractedIOC] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    skipped_reason: Optional[str] = None
    error: Optional[str] = None
    scan_duration_ms: float = 0.0
    cached: bool = False
    allowlisted: bool = False


class ScanConfig(BaseModel):
    target_path: str
    profile: ScanProfile = ScanProfile.FAST_TRIAGE
    workers: int = Field(default=0, ge=0, le=64)  # 0 = auto (cpu_count)
    max_file_size_mb: Optional[int] = None  # None = use profile default
    custom_rules_dir: Optional[str] = None
    enable_defender: bool = False
    enable_virustotal: bool = False
    virustotal_api_key: Optional[str] = None
    enable_malwarebazaar: bool = False
    incremental: bool = True
    scan_archives: bool = True
    extract_iocs: bool = True
    verify_signatures: bool = True
    audit_git_metadata: bool = False
    exclude_patterns: list[str] = Field(default_factory=list)


class ScanRecord(BaseModel):
    scan_id: str
    target_path: str
    profile: ScanProfile
    status: ScanStatus
    ruleset_sha256: str = ""
    rule_count: int = 0
    aegis_version: str = "1.0.0"
    started_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: Optional[str] = None
    total_files_discovered: int = 0
    total_bytes_discovered: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    files_cached: int = 0
    bytes_scanned: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    clean_count: int = 0
    error_count: int = 0
    error_message: Optional[str] = None
    config: dict[str, Any] = Field(default_factory=dict)


class AllowlistEntry(BaseModel):
    id: Optional[int] = None
    entry_type: str  # "sha256" or "path_prefix"
    value: str
    reason: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class BlocklistEntry(BaseModel):
    sha256: str
    family: str = "LocalIOC"
    source: str = "user"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
