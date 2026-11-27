"""SQLite WAL persistence layer for scans, findings, IOCs, allowlists, blocklists, and incremental cache."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import DEFAULT_DB_PATH
from .models import (
    AllowlistEntry,
    BlocklistEntry,
    ExtractedIOC,
    FileCategory,
    FileScanResult,
    Finding,
    RiskLevel,
    ScanProfile,
    ScanRecord,
    ScanStatus,
    SignatureInfo,
)

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    target_path TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    ruleset_sha256 TEXT NOT NULL DEFAULT '',
    rule_count INTEGER NOT NULL DEFAULT 0,
    aegis_version TEXT NOT NULL DEFAULT '1.0.0',
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT,
    total_files_discovered INTEGER NOT NULL DEFAULT 0,
    total_bytes_discovered INTEGER NOT NULL DEFAULT 0,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_skipped INTEGER NOT NULL DEFAULT 0,
    files_cached INTEGER NOT NULL DEFAULT 0,
    bytes_scanned INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    info_count INTEGER NOT NULL DEFAULT 0,
    clean_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    config_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS file_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    extension TEXT NOT NULL DEFAULT '',
    file_size INTEGER NOT NULL DEFAULT 0,
    mtime_ns INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    md5 TEXT NOT NULL DEFAULT '',
    magic_type TEXT NOT NULL DEFAULT 'unknown',
    file_category TEXT NOT NULL DEFAULT 'unknown',
    entropy REAL NOT NULL DEFAULT 0.0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'clean',
    verdict TEXT NOT NULL DEFAULT 'Clean',
    signature_json TEXT NOT NULL DEFAULT '{}',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    skipped_reason TEXT,
    error TEXT,
    scan_duration_ms REAL NOT NULL DEFAULT 0.0,
    cached INTEGER NOT NULL DEFAULT 0,
    allowlisted INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_fr_scan_score ON file_results(scan_id, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_fr_scan_level ON file_results(scan_id, risk_level);
CREATE INDEX IF NOT EXISTS idx_fr_scan_path ON file_results(scan_id, file_path);
CREATE INDEX IF NOT EXISTS idx_fr_sha256 ON file_results(sha256);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    file_result_id INTEGER NOT NULL REFERENCES file_results(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    engine TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL,
    score_delta INTEGER NOT NULL DEFAULT 0,
    mitre_json TEXT NOT NULL DEFAULT '[]',
    evidence_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_findings_fr ON findings(file_result_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON findings(scan_id, severity);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    file_result_id INTEGER NOT NULL REFERENCES file_results(id) ON DELETE CASCADE,
    ioc_type TEXT NOT NULL,
    value_defanged TEXT NOT NULL,
    context TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_iocs_fr ON iocs(file_result_id);

CREATE TABLE IF NOT EXISTS file_cache (
    file_path TEXT NOT NULL,
    profile TEXT NOT NULL,
    ruleset_sha256 TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (file_path, profile, ruleset_sha256)
);

CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_type TEXT NOT NULL,
    value TEXT NOT NULL UNIQUE,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_blocklist (
    sha256 TEXT PRIMARY KEY,
    family TEXT NOT NULL DEFAULT 'LocalIOC',
    source TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL
);
"""


class ScanDatabase:
    """Thread-safe SQLite WAL database manager for AegisScan."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
                conn.commit()
            finally:
                conn.close()

    # ── Scans ──────────────────────────────────────────────────────────────

    def create_scan(self, record: ScanRecord) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO scans (
                        scan_id, target_path, profile, status, ruleset_sha256, rule_count,
                        aegis_version, started_at, updated_at, finished_at, config_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.scan_id,
                        record.target_path,
                        record.profile.value,
                        record.status.value,
                        record.ruleset_sha256,
                        record.rule_count,
                        record.aegis_version,
                        record.started_at,
                        record.updated_at,
                        record.finished_at,
                        json.dumps(record.config),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def update_scan(self, scan_id: str, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = datetime.now(timezone.utc).isoformat()
        if "status" in fields and isinstance(fields["status"], ScanStatus):
            fields["status"] = fields["status"].value
        cols = ", ".join(f"{k} = ?" for k in fields.keys())
        vals = list(fields.values()) + [scan_id]
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(f"UPDATE scans SET {cols} WHERE scan_id = ?", vals)
                conn.commit()
            finally:
                conn.close()

    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
                return self._row_to_scan(row) if row else None
            finally:
                conn.close()

    def list_scans(self, limit: int = 50) -> list[ScanRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
                ).fetchall()
                return [self._row_to_scan(r) for r in rows]
            finally:
                conn.close()

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> ScanRecord:
        return ScanRecord(
            scan_id=row["scan_id"],
            target_path=row["target_path"],
            profile=ScanProfile(row["profile"]),
            status=ScanStatus(row["status"]),
            ruleset_sha256=row["ruleset_sha256"],
            rule_count=row["rule_count"],
            aegis_version=row["aegis_version"],
            started_at=row["started_at"],
            updated_at=row["updated_at"],
            finished_at=row["finished_at"],
            total_files_discovered=row["total_files_discovered"],
            total_bytes_discovered=row["total_bytes_discovered"],
            files_scanned=row["files_scanned"],
            files_skipped=row["files_skipped"],
            files_cached=row["files_cached"],
            bytes_scanned=row["bytes_scanned"],
            critical_count=row["critical_count"],
            high_count=row["high_count"],
            medium_count=row["medium_count"],
            low_count=row["low_count"],
            info_count=row["info_count"],
            clean_count=row["clean_count"],
            error_count=row["error_count"],
            error_message=row["error_message"],
            config=json.loads(row["config_json"] or "{}"),
        )

    # ── File Results Batch Insert & Query ──────────────────────────────────

    def insert_file_results_batch(self, scan_id: str, results: list[FileScanResult]) -> None:
        if not results:
            return
        with self._lock:
            conn = self._connect()
            try:
                for res in results:
                    cur = conn.execute(
                        """
                        INSERT INTO file_results (
                            scan_id, file_path, file_name, extension, file_size, mtime_ns,
                            sha256, md5, magic_type, file_category, entropy, risk_score,
                            risk_level, verdict, signature_json, metadata_json,
                            skipped_reason, error, scan_duration_ms, cached, allowlisted
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            res.file_path,
                            res.file_name,
                            res.extension,
                            res.file_size,
                            res.mtime_ns,
                            res.sha256,
                            res.md5,
                            res.magic_type,
                            res.file_category.value,
                            res.entropy,
                            res.risk_score,
                            res.risk_level.value,
                            res.verdict,
                            res.signature.model_dump_json(),
                            json.dumps(res.metadata),
                            res.skipped_reason,
                            res.error,
                            res.scan_duration_ms,
                            1 if res.cached else 0,
                            1 if res.allowlisted else 0,
                        ),
                    )
                    fr_id = cur.lastrowid
                    if res.findings:
                        conn.executemany(
                            """
                            INSERT INTO findings (
                                scan_id, file_result_id, rule_id, engine, category,
                                title, description, severity, score_delta, mitre_json, evidence_json
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    scan_id,
                                    fr_id,
                                    f.rule_id,
                                    f.engine,
                                    f.category,
                                    f.title,
                                    f.description,
                                    f.severity.value,
                                    f.score_delta,
                                    json.dumps(f.mitre_attack),
                                    json.dumps(f.evidence),
                                )
                                for f in res.findings
                            ],
                        )
                    if res.iocs:
                        conn.executemany(
                            """
                            INSERT INTO iocs (
                                scan_id, file_result_id, ioc_type, value_defanged, context
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            [
                                (scan_id, fr_id, i.ioc_type, i.value_defanged, i.context)
                                for i in res.iocs
                            ],
                        )
                conn.commit()
            finally:
                conn.close()

    def get_scanned_paths_for_scan(self, scan_id: str) -> set[str]:
        """Used for resumable scans: returns paths already recorded in this scan_id."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT file_path FROM file_results WHERE scan_id = ?", (scan_id,)
                ).fetchall()
                return {r["file_path"] for r in rows}
            finally:
                conn.close()

    def query_file_results(
        self,
        scan_id: str,
        min_score: int = 0,
        risk_levels: Optional[list[str]] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
        include_details: bool = False,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["scan_id = ?", "risk_score >= ?"]
        params: list[Any] = [scan_id, min_score]

        if risk_levels:
            placeholders = ",".join("?" for _ in risk_levels)
            where.append(f"risk_level IN ({placeholders})")
            params.extend(risk_levels)
        if category:
            where.append("file_category = ?")
            params.append(category)
        if search:
            where.append("(file_path LIKE ? OR file_name LIKE ? OR sha256 LIKE ? OR verdict LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])

        where_sql = " AND ".join(where)
        with self._lock:
            conn = self._connect()
            try:
                total = conn.execute(
                    f"SELECT COUNT(*) AS c FROM file_results WHERE {where_sql}", params
                ).fetchone()["c"]
                rows = conn.execute(
                    f"""
                    SELECT fr.*,
                           (SELECT COUNT(*) FROM findings f WHERE f.file_result_id = fr.id) AS finding_count,
                           (SELECT COUNT(*) FROM iocs i WHERE i.file_result_id = fr.id) AS ioc_count
                    FROM file_results fr
                    WHERE {where_sql}
                    ORDER BY fr.risk_score DESC, fr.id ASC
                    LIMIT ? OFFSET ?
                    """,
                    params + [limit, offset],
                ).fetchall()

                items: list[dict[str, Any]] = []
                for r in rows:
                    item = self._row_to_file_dict(r)
                    item["finding_count"] = r["finding_count"]
                    item["ioc_count"] = r["ioc_count"]
                    if include_details:
                        item["findings"] = self._load_findings(conn, r["id"])
                        item["iocs"] = self._load_iocs(conn, r["id"])
                    items.append(item)
                return items, total
            finally:
                conn.close()

    def get_file_result_detail(self, file_result_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM file_results WHERE id = ?", (file_result_id,)).fetchone()
                if not row:
                    return None
                item = self._row_to_file_dict(row)
                item["findings"] = self._load_findings(conn, file_result_id)
                item["iocs"] = self._load_iocs(conn, file_result_id)
                return item
            finally:
                conn.close()

    def get_all_flagged_results(self, scan_id: str, min_score: int = 1) -> list[dict[str, Any]]:
        items, _ = self.query_file_results(
            scan_id=scan_id, min_score=min_score, limit=50000, offset=0, include_details=True
        )
        return items

    def get_scan_ioc_summary(self, scan_id: str, max_per_bucket: int = 100) -> dict[str, Any]:
        """Aggregate deduplicated defanged IOCs across ALL scanned files (including clean files)."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT i.ioc_type, i.value_defanged, i.context, fr.file_name, fr.file_path
                    FROM iocs i
                    JOIN file_results fr ON fr.id = i.file_result_id
                    WHERE i.scan_id = ?
                    ORDER BY i.id ASC
                    """,
                    (scan_id,),
                ).fetchall()
            finally:
                conn.close()

        buckets: dict[str, dict[tuple[str, str], dict[str, Any]]] = {
            "code_and_binaries": {},
            "manifests_and_lockfiles": {},
            "documentation": {},
            "other": {},
        }
        total_occurrences = 0
        for r in rows:
            total_occurrences += 1
            ctx = str(r["context"] or "")
            if ctx in buckets:
                bucket_name = ctx
            elif ctx in ("exfiltration_webhook", "embedded_url", "embedded_ipv4", "registry_reference", "ethereum_address", "bitcoin_address"):
                bucket_name = "code_and_binaries"
            else:
                bucket_name = "other"

            key = (r["ioc_type"], r["value_defanged"])
            bmap = buckets[bucket_name]
            if key not in bmap:
                bmap[key] = {
                    "ioc_type": r["ioc_type"],
                    "value_defanged": r["value_defanged"],
                    "context": ctx,
                    "occurrences": 0,
                    "files": [],
                }
            entry = bmap[key]
            entry["occurrences"] += 1
            if r["file_name"] not in entry["files"] and len(entry["files"]) < 5:
                entry["files"].append(r["file_name"])

        out_buckets: dict[str, list[dict[str, Any]]] = {}
        total_unique = 0
        for bname, bmap in buckets.items():
            items = sorted(bmap.values(), key=lambda x: (-x["occurrences"], x["value_defanged"]))
            total_unique += len(items)
            out_buckets[bname] = items[:max_per_bucket]

        return {
            "total_unique": total_unique,
            "total_occurrences": total_occurrences,
            "buckets": out_buckets,
        }

    def append_findings_to_file_result(
        self, file_result_id: int, new_findings: list[Finding], new_score: int, new_level: RiskLevel, new_verdict: str
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT scan_id FROM file_results WHERE id = ?", (file_result_id,)).fetchone()
                if not row:
                    return
                scan_id = row["scan_id"]
                if new_findings:
                    conn.executemany(
                        """
                        INSERT INTO findings (
                            scan_id, file_result_id, rule_id, engine, category,
                            title, description, severity, score_delta, mitre_json, evidence_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                scan_id,
                                file_result_id,
                                f.rule_id,
                                f.engine,
                                f.category,
                                f.title,
                                f.description,
                                f.severity.value,
                                f.score_delta,
                                json.dumps(f.mitre_attack),
                                json.dumps(f.evidence),
                            )
                            for f in new_findings
                        ],
                    )
                conn.execute(
                    "UPDATE file_results SET risk_score = ?, risk_level = ?, verdict = ? WHERE id = ?",
                    (new_score, new_level.value, new_verdict, file_result_id),
                )
                conn.commit()
            finally:
                conn.close()

    def merge_file_metadata(self, file_result_id: int, updates: dict[str, Any]) -> None:
        """Merge additional on-demand analysis metadata (e.g. Capstone disassembly, capa) into a file record."""
        if not updates:
            return
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT metadata_json FROM file_results WHERE id = ?", (file_result_id,)
                ).fetchone()
                if not row:
                    return
                meta = json.loads(row["metadata_json"] or "{}")
                meta.update(updates)
                conn.execute(
                    "UPDATE file_results SET metadata_json = ? WHERE id = ?",
                    (json.dumps(meta), file_result_id),
                )
                conn.commit()
            finally:
                conn.close()

    @staticmethod
    def _row_to_file_dict(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": r["id"],
            "scan_id": r["scan_id"],
            "file_path": r["file_path"],
            "file_name": r["file_name"],
            "extension": r["extension"],
            "file_size": r["file_size"],
            "mtime_ns": r["mtime_ns"],
            "sha256": r["sha256"],
            "md5": r["md5"],
            "magic_type": r["magic_type"],
            "file_category": r["file_category"],
            "entropy": r["entropy"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
            "verdict": r["verdict"],
            "signature": json.loads(r["signature_json"] or "{}"),
            "metadata": json.loads(r["metadata_json"] or "{}"),
            "skipped_reason": r["skipped_reason"],
            "error": r["error"],
            "scan_duration_ms": r["scan_duration_ms"],
            "cached": bool(r["cached"]),
            "allowlisted": bool(r["allowlisted"]),
        }

    @staticmethod
    def _load_findings(conn: sqlite3.Connection, file_result_id: int) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT * FROM findings WHERE file_result_id = ? ORDER BY score_delta DESC",
            (file_result_id,),
        ).fetchall()
        return [
            {
                "id": r["id"],
                "rule_id": r["rule_id"],
                "engine": r["engine"],
                "category": r["category"],
                "title": r["title"],
                "description": r["description"],
                "severity": r["severity"],
                "score_delta": r["score_delta"],
                "mitre_attack": json.loads(r["mitre_json"] or "[]"),
                "evidence": json.loads(r["evidence_json"] or "{}"),
            }
            for r in rows
        ]

    @staticmethod
    def _load_iocs(conn: sqlite3.Connection, file_result_id: int) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT * FROM iocs WHERE file_result_id = ?", (file_result_id,)
        ).fetchall()
        return [
            {
                "ioc_type": r["ioc_type"],
                "value_defanged": r["value_defanged"],
                "context": r["context"],
            }
            for r in rows
        ]

    # ── Incremental Scan Cache ─────────────────────────────────────────────

    def lookup_cache(
        self, file_path: str, profile: str, ruleset_sha256: str, file_size: int, mtime_ns: int
    ) -> Optional[FileScanResult]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT result_json FROM file_cache
                    WHERE file_path = ? AND profile = ? AND ruleset_sha256 = ?
                      AND file_size = ? AND mtime_ns = ?
                    """,
                    (file_path, profile, ruleset_sha256, file_size, mtime_ns),
                ).fetchone()
                if not row:
                    return None
                res = FileScanResult.model_validate_json(row["result_json"])
                res.cached = True
                return res
            finally:
                conn.close()

    def store_cache_batch(self, profile: str, ruleset_sha256: str, results: list[FileScanResult]) -> None:
        if not results:
            return
        now = datetime.now(timezone.utc).isoformat()
        rows = [
            (
                r.file_path,
                profile,
                ruleset_sha256,
                r.file_size,
                r.mtime_ns,
                r.model_dump_json(),
                now,
            )
            for r in results
            if not r.error
        ]
        if not rows:
            return
        with self._lock:
            conn = self._connect()
            try:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO file_cache (
                        file_path, profile, ruleset_sha256, file_size, mtime_ns, result_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                conn.commit()
            finally:
                conn.close()

    # ── Allowlist & Local Blocklist ────────────────────────────────────────

    def list_allowlist(self) -> list[AllowlistEntry]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM allowlist ORDER BY created_at DESC").fetchall()
                return [
                    AllowlistEntry(
                        id=r["id"],
                        entry_type=r["entry_type"],
                        value=r["value"],
                        reason=r["reason"],
                        created_at=r["created_at"],
                    )
                    for r in rows
                ]
            finally:
                conn.close()

    def add_allowlist(self, entry_type: str, value: str, reason: str = "") -> AllowlistEntry:
        clean_val = value.strip().lower() if entry_type == "sha256" else value.strip()
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "INSERT OR REPLACE INTO allowlist (entry_type, value, reason, created_at) VALUES (?, ?, ?, ?)",
                    (entry_type, clean_val, reason.strip(), now),
                )
                conn.commit()
                return AllowlistEntry(
                    id=cur.lastrowid, entry_type=entry_type, value=clean_val, reason=reason.strip(), created_at=now
                )
            finally:
                conn.close()

    def delete_allowlist(self, entry_id: int) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM allowlist WHERE id = ?", (entry_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def get_allowlist_sets(self) -> tuple[set[str], list[str]]:
        entries = self.list_allowlist()
        hashes = {e.value.lower() for e in entries if e.entry_type == "sha256"}
        prefixes = [e.value.lower() for e in entries if e.entry_type == "path_prefix"]
        return hashes, prefixes

    def add_blocklist_hashes(self, entries: list[BlocklistEntry]) -> int:
        if not entries:
            return 0
        with self._lock:
            conn = self._connect()
            try:
                conn.executemany(
                    "INSERT OR REPLACE INTO local_blocklist (sha256, family, source, created_at) VALUES (?, ?, ?, ?)",
                    [(e.sha256.lower(), e.family, e.source, e.created_at) for e in entries],
                )
                conn.commit()
                return len(entries)
            finally:
                conn.close()

    def lookup_blocklist(self, sha256: str) -> Optional[BlocklistEntry]:
        if not sha256:
            return None
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM local_blocklist WHERE sha256 = ?", (sha256.lower(),)
                ).fetchone()
                if not row:
                    return None
                return BlocklistEntry(
                    sha256=row["sha256"], family=row["family"], source=row["source"], created_at=row["created_at"]
                )
            finally:
                conn.close()

    def get_blocklist_map(self) -> dict[str, tuple[str, str]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT sha256, family, source FROM local_blocklist").fetchall()
                return {r["sha256"].lower(): (r["family"], r["source"]) for r in rows}
            finally:
                conn.close()

    def blocklist_count(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                return conn.execute("SELECT COUNT(*) AS c FROM local_blocklist").fetchone()["c"]
            finally:
                conn.close()
