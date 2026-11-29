"""Loopback-only FastAPI backend for AegiScan Local Triage Console."""

from __future__ import annotations

import asyncio
import json
import os
import re
import string
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __app_name__, __vendor__, __version__, __website__
from .analyzers.defender_bridge import locate_mpcmdrun, scan_with_defender
from .analyzers.disasm_capa import run_deep_binary_analysis
from .analyzers.emulator_unpacker import get_unicorn_plugin_status, run_emulation_and_unpacking
from .analyzers.threat_intel import lookup_malwarebazaar_hash, lookup_virustotal_hash
from .analyzers.yara_engine import compile_ruleset
from .config import DEFAULT_DB_PATH, DEFAULT_RULES_DIR, FRONTEND_DIST_DIR, PROFILES
from .db import ScanDatabase
from .engine import ScanOrchestrator, analyze_single_file
from .mcp_server import get_mcp_client_config
from .models import Finding, ScanConfig, ScanProfile, ScanStatus, SignatureInfo
from .realtime_guard import RealTimeGuard, run_host_forensic_audit
from .reporting import export_csv, export_html, export_json, export_sarif
from .rules_manager import (
    delete_community_rule,
    get_rules_inventory,
    import_yara_zip_bytes,
    install_unicorn_plugin,
    save_custom_yara_rule,
    sync_capa_rules,
    sync_yara_forge_core,
    uninstall_unicorn_plugin,
    validate_yara_source,
)
from .scoring import calculate_risk_score


class ThreatIntelReq(BaseModel):
    provider: str  # "malwarebazaar" or "virustotal"
    virustotal_api_key: Optional[str] = None


class SingleInspectReq(BaseModel):
    file_path: str
    enable_defender: bool = False


class AllowlistReq(BaseModel):
    entry_type: str  # "sha256" or "path_prefix"
    value: str
    reason: str = ""


class CustomRuleReq(BaseModel):
    filename: str
    source: str


class ValidateRuleReq(BaseModel):
    source: str


class GuardStartReq(BaseModel):
    dirs: list[str] = []
    enable_defender: bool = False


class DeepLabReq(BaseModel):
    file_path: str
    run_emulation: bool = True
    run_disasm_capa: bool = True
    run_defender: bool = False


def create_app(db_path: Path | str | None = None) -> FastAPI:
    db = ScanDatabase(db_path or DEFAULT_DB_PATH)
    orchestrator = ScanOrchestrator(db)
    live_guard = RealTimeGuard(db)

    application = FastAPI(
        title="AegiScan by ORED Security — Local Triage Console API",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
    )

    # Strictly loopback CORS origins only
    application.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:8765",
            "http://localhost:8765",
            "http://127.0.0.1:5173",
            "http://localhost:5173",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type"],
    )

    # DNS-rebinding defense: pure ASGI middleware (zero SSE buffering) rejecting non-loopback Host headers
    class LoopbackHostGuardMiddleware:
        def __init__(self, asgi_app: Any) -> None:
            self.asgi_app = asgi_app

        async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] in ("http", "websocket"):
                headers = dict(scope.get("headers") or [])
                raw_host = headers.get(b"host", b"").decode("latin-1", errors="ignore")
                host = raw_host.split(":")[0].lower()
                if host and host not in ("127.0.0.1", "localhost", "testserver"):
                    resp = JSONResponse(
                        status_code=403,
                        content={"detail": "Access restricted to loopback host only."},
                    )
                    await resp(scope, receive, send)
                    return
            await self.asgi_app(scope, receive, send)

    application.add_middleware(LoopbackHostGuardMiddleware)

    # Store references for testing / introspection
    application.state.db = db
    application.state.orchestrator = orchestrator
    application.state.live_guard = live_guard

    # ── System, Trust & Rules Endpoints ────────────────────────────────────

    @application.get("/api/system/status")
    def system_status() -> dict[str, Any]:
        inv = get_rules_inventory()
        mpcmd = locate_mpcmdrun()
        capa_ok = False
        capstone_ok = False
        dotnet_ok = False
        unicorn_ok = False
        try:
            import capa.version  # noqa: F401
            capa_ok = True
        except ImportError:
            pass
        try:
            import capstone  # noqa: F401
            capstone_ok = True
        except ImportError:
            pass
        try:
            import dnfile  # noqa: F401
            dotnet_ok = True
        except ImportError:
            pass
        uni_status = get_unicorn_plugin_status()
        unicorn_ok = bool(uni_status["available"])
        guard_state = live_guard.status()
        return {
            "app_name": __app_name__,
            "vendor": __vendor__,
            "website": __website__,
            "version": __version__,
            "platform": sys.platform,
            "cpu_count": os.cpu_count() or 4,
            "default_rules_dir": str(DEFAULT_RULES_DIR),
            "ruleset_sha256": inv["ruleset_sha256"],
            "rule_count": inv["total_rules"],
            "rule_files_count": len(inv["files"]),
            "compile_errors": inv["compile_errors"],
            "authenticode_available": sys.platform == "win32",
            "defender_available": mpcmd is not None,
            "defender_path": str(mpcmd) if mpcmd else None,
            "dotnet_available": dotnet_ok,
            "capstone_available": capstone_ok,
            "capa_available": capa_ok,
            "unicorn_available": unicorn_ok,
            "unicorn_plugin": uni_status,
            "ml_classifier_available": True,
            "guard_running": guard_state["running"],
            "guard_watched_count": len(guard_state["watched_dirs"]),
            "capa_rules_count": inv["capa"]["synced_rules_count"] or inv["capa"]["builtin_rules_count"],
            "blocklist_count": db.blocklist_count(),
            "allowlist_count": len(db.list_allowlist()),
            "profiles": {
                k.value: {
                    "name": v.name,
                    "description": v.description,
                    "media_fast_skip_mb": v.media_fast_skip_bytes // (1024 * 1024),
                    "max_yara_scan_mb": v.max_yara_scan_bytes // (1024 * 1024),
                }
                for k, v in PROFILES.items()
            },
            "trust_invariants": [
                "Strictly read-only file access — never executes, modifies, or deletes scanned files.",
                "100% offline by default — zero telemetry, zero background cloud uploads.",
                "Isolated Unicorn CPU emulation runs strictly in synthetic RAM with zero host OS syscalls.",
                "Transparent logistic PE anomaly scorer provides exact per-feature log-odds attributions.",
                "Optional Threat Intel sends SHA-256 hashes only — files never leave your computer.",
                "Windows Defender cross-check always passes -DisableRemediation (report-only).",
                "Symlink/NTFS junction loop guard & strict in-memory zip-bomb protection active.",
                "Loopback-only API (127.0.0.1) with ASGI DNS-rebinding Host header protection.",
            ],
        }

    @application.get("/api/rules")
    def list_rules(custom_dir: Optional[str] = None) -> dict[str, Any]:
        if custom_dir:
            bundle = compile_ruleset(custom_rules_dir=custom_dir)
            return {
                "default_rules_dir": str(DEFAULT_RULES_DIR),
                "ruleset_sha256": bundle.ruleset_sha256,
                "total_rules": bundle.total_rules,
                "compile_errors": bundle.compile_errors,
                "files": [
                    {
                        "name": rf.name,
                        "path": rf.path,
                        "sha256": rf.sha256,
                        "size_bytes": rf.size_bytes,
                        "compiled": rf.compiled,
                        "error": rf.error,
                        "is_community": False,
                        "community_rel": None,
                    }
                    for rf in bundle.rule_files
                ],
            }
        return get_rules_inventory()

    @application.post("/api/rules/validate")
    def validate_rule_endpoint(req: ValidateRuleReq) -> dict[str, Any]:
        ok, count, err = validate_yara_source(req.source)
        return {"valid": ok, "rule_count": count, "error": err}

    @application.post("/api/rules/custom")
    def save_custom_rule_endpoint(req: CustomRuleReq) -> dict[str, Any]:
        try:
            return save_custom_yara_rule(req.filename, req.source)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @application.delete("/api/rules/community/{rel_path:path}")
    def delete_community_rule_endpoint(rel_path: str) -> dict[str, Any]:
        try:
            ok = delete_community_rule(rel_path)
            if not ok:
                raise HTTPException(status_code=404, detail="Community rule not found")
            return {"deleted": True, "rel_path": rel_path}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @application.post("/api/rules/import-zip")
    async def import_rules_zip_endpoint(request: Request, pack_name: str = Query("custom_pack")) -> dict[str, Any]:
        raw = await request.body()
        if not raw or len(raw) > 50 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="ZIP payload must be between 1 byte and 50 MB.")
        try:
            return import_yara_zip_bytes(pack_name, raw)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @application.post("/api/rules/sync/yara-forge")
    def sync_yara_forge_endpoint() -> dict[str, Any]:
        try:
            return sync_yara_forge_core()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"YARA-Forge sync failed: {exc}")

    @application.post("/api/rules/sync/capa")
    def sync_capa_rules_endpoint() -> dict[str, Any]:
        try:
            return sync_capa_rules()
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"capa-rules sync failed: {exc}")

    # ── Optional External Subprocess Plugins (GPLv2 Unicorn CPU Emulator) ──

    @application.get("/api/plugins/unicorn")
    def unicorn_plugin_status_endpoint() -> dict[str, Any]:
        return get_unicorn_plugin_status()

    @application.post("/api/plugins/unicorn/install")
    def install_unicorn_plugin_endpoint() -> dict[str, Any]:
        try:
            return install_unicorn_plugin()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Unicorn plugin install failed: {exc}")

    @application.post("/api/plugins/unicorn/import-zip")
    async def import_unicorn_plugin_zip_endpoint(
        request: Request,
        verify_sha256: bool = Query(True),
    ) -> dict[str, Any]:
        raw = await request.body()
        if not raw or len(raw) > 120 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Plugin ZIP must be between 1 byte and 120 MB.")
        try:
            return install_unicorn_plugin(local_zip_bytes=raw, verify_sha256=verify_sha256)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Unicorn plugin import failed: {exc}")

    @application.delete("/api/plugins/unicorn")
    def uninstall_unicorn_plugin_endpoint() -> dict[str, Any]:
        return uninstall_unicorn_plugin()

    # ── Native AI / MCP Server Setup Config ────────────────────────────────

    @application.get("/api/mcp/config")
    def mcp_config_endpoint() -> dict[str, Any]:
        return get_mcp_client_config()

    # ── Local Directory Browser (for New Scan Folder Picker) ───────────────

    @application.get("/api/fs/browse")
    def browse_filesystem(path: Optional[str] = None) -> dict[str, Any]:
        if not path:
            if sys.platform == "win32":
                drives = [
                    {"name": f"{d}:\\", "path": f"{d}:\\", "is_dir": True}
                    for d in string.ascii_uppercase
                    if os.path.exists(f"{d}:\\")
                ]
                home = str(Path.home())
                return {"current_path": "", "parent_path": None, "home_path": home, "entries": drives}
            path = str(Path.home())

        target = Path(path).expanduser()
        if not target.exists() or not target.is_dir():
            raise HTTPException(status_code=400, detail=f"Directory not found: {path}")

        entries: list[dict[str, Any]] = []
        try:
            with os.scandir(target) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            entries.append({"name": e.name, "path": e.path, "is_dir": True})
                    except OSError:
                        continue
        except PermissionError:
            raise HTTPException(status_code=403, detail="Permission denied reading directory.")

        entries.sort(key=lambda x: x["name"].lower())
        parent = str(target.parent) if target.parent != target else ""
        return {
            "current_path": str(target),
            "parent_path": parent,
            "home_path": str(Path.home()),
            "entries": entries[:250],
        }

    # ── Scans Lifecycle ────────────────────────────────────────────────────

    @application.post("/api/scans")
    def start_scan(config: ScanConfig) -> dict[str, Any]:
        target = Path(config.target_path).expanduser()
        if not target.exists():
            raise HTTPException(status_code=400, detail=f"Target path does not exist: {config.target_path}")
        try:
            rec = orchestrator.start_scan_async(config)
            return rec.model_dump(mode="json")
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @application.get("/api/scans")
    def list_scans(limit: int = Query(30, ge=1, le=200)) -> list[dict[str, Any]]:
        scans = db.list_scans(limit=limit)
        out: list[dict[str, Any]] = []
        for s in scans:
            d = s.model_dump(mode="json")
            live = orchestrator.get_active_progress(s.scan_id)
            if live:
                d["live"] = live
            out.append(d)
        return out

    @application.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str) -> dict[str, Any]:
        rec = db.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Scan not found")
        d = rec.model_dump(mode="json")
        live = orchestrator.get_active_progress(scan_id)
        if live:
            d["live"] = live
        return d

    @application.get("/api/scans/{scan_id}/stream")
    async def stream_scan_progress(scan_id: str) -> StreamingResponse:
        rec = db.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Scan not found")

        async def event_gen() -> Any:
            while True:
                live = orchestrator.get_active_progress(scan_id)
                current_rec = db.get_scan(scan_id)
                if live:
                    payload = live
                elif current_rec:
                    payload = {
                        "scan_id": current_rec.scan_id,
                        "status": current_rec.status.value,
                        "phase": current_rec.status.value,
                        "progress_percent": 100.0 if current_rec.status == ScanStatus.COMPLETED else 0.0,
                        "total_files_discovered": current_rec.total_files_discovered,
                        "total_bytes_discovered": current_rec.total_bytes_discovered,
                        "files_scanned": current_rec.files_scanned,
                        "files_skipped": current_rec.files_skipped,
                        "files_cached": current_rec.files_cached,
                        "bytes_scanned": current_rec.bytes_scanned,
                        "critical_count": current_rec.critical_count,
                        "high_count": current_rec.high_count,
                        "medium_count": current_rec.medium_count,
                        "low_count": current_rec.low_count,
                        "info_count": current_rec.info_count,
                        "clean_count": current_rec.clean_count,
                        "error_count": current_rec.error_count,
                        "files_per_sec": 0.0,
                        "mb_per_sec": 0.0,
                        "eta_seconds": 0,
                        "current_file": "",
                        "recent_flagged": [],
                    }
                else:
                    break
                yield f"data: {json.dumps(payload)}\n\n"
                if not live and current_rec and current_rec.status in (
                    ScanStatus.COMPLETED,
                    ScanStatus.CANCELLED,
                    ScanStatus.FAILED,
                ):
                    break
                await asyncio.sleep(0.5)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    @application.post("/api/scans/{scan_id}/pause")
    def pause_scan(scan_id: str) -> dict[str, Any]:
        if not orchestrator.pause_scan(scan_id):
            raise HTTPException(status_code=404, detail="Active scan not found")
        return {"status": "paused", "scan_id": scan_id}

    @application.post("/api/scans/{scan_id}/resume")
    def resume_scan(scan_id: str) -> dict[str, Any]:
        if not orchestrator.resume_scan(scan_id):
            raise HTTPException(status_code=404, detail="Active scan not found")
        return {"status": "running", "scan_id": scan_id}

    @application.post("/api/scans/{scan_id}/cancel")
    def cancel_scan(scan_id: str) -> dict[str, Any]:
        if not orchestrator.cancel_scan(scan_id):
            raise HTTPException(status_code=404, detail="Active scan not found")
        return {"status": "cancelling", "scan_id": scan_id}

    @application.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str) -> dict[str, Any]:
        orchestrator.cancel_scan(scan_id)
        deleted = db.delete_scan(scan_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Scan not found")
        return {"deleted": True, "scan_id": scan_id}

    # ── File Results & Deep Inspection ─────────────────────────────────────

    @application.get("/api/scans/{scan_id}/files")
    def list_scan_files(
        scan_id: str,
        min_score: int = Query(0, ge=0, le=100),
        risk_levels: Optional[str] = Query(None, description="Comma-separated risk levels"),
        category: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> dict[str, Any]:
        levels = [x.strip().lower() for x in risk_levels.split(",") if x.strip()] if risk_levels else None
        items, total = db.query_file_results(
            scan_id=scan_id,
            min_score=min_score,
            risk_levels=levels,
            category=category,
            search=search,
            limit=limit,
            offset=offset,
            include_details=False,
        )
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @application.get("/api/files/{file_result_id}")
    def get_file_detail(file_result_id: int) -> dict[str, Any]:
        detail = db.get_file_result_detail(file_result_id)
        if not detail:
            raise HTTPException(status_code=404, detail="File result not found")
        return detail

    @application.post("/api/files/{file_result_id}/defender")
    def run_defender_crosscheck(file_result_id: int) -> dict[str, Any]:
        detail = db.get_file_result_detail(file_result_id)
        if not detail:
            raise HTTPException(status_code=404, detail="File result not found")
        fpath = Path(detail["file_path"])
        if not fpath.is_file():
            raise HTTPException(status_code=400, detail="File no longer exists on disk.")

        res = scan_with_defender(fpath)
        new_finding: Optional[Finding] = res.get("finding")
        if new_finding is not None:
            existing_findings = [Finding.model_validate(f) for f in detail["findings"]]
            all_findings = existing_findings + [new_finding]
            sig = SignatureInfo.model_validate(detail.get("signature") or {})
            score, lvl, verdict, _ = calculate_risk_score(all_findings, sig, allowlisted=detail.get("allowlisted", False))
            db.append_findings_to_file_result(file_result_id, [new_finding], score, lvl, verdict)
        return {k: v for k, v in res.items() if k != "finding"}

    @application.post("/api/files/{file_result_id}/deep-analyze")
    def run_deep_disasm_and_capa(file_result_id: int) -> dict[str, Any]:
        detail = db.get_file_result_detail(file_result_id)
        if not detail:
            raise HTTPException(status_code=404, detail="File result not found")
        fpath = Path(detail["file_path"])
        if not fpath.is_file():
            raise HTTPException(status_code=400, detail="File no longer exists on disk.")

        deep = run_deep_binary_analysis(fpath)
        deep_findings: list[Finding] = deep.get("findings", [])

        # Deduplicate against already stored rule_ids
        existing_findings = [Finding.model_validate(f) for f in detail["findings"]]
        existing_ids = {f.rule_id for f in existing_findings}
        fresh_findings = [f for f in deep_findings if f.rule_id not in existing_ids]

        db.merge_file_metadata(
            file_result_id,
            {
                "deep_analysis": {
                    "duration_ms": deep["duration_ms"],
                    "disassembly": deep["disassembly"],
                    "capa": deep["capa"],
                }
            },
        )
        if fresh_findings:
            all_findings = existing_findings + fresh_findings
            sig = SignatureInfo.model_validate(detail.get("signature") or {})
            score, lvl, verdict, _ = calculate_risk_score(
                all_findings, sig, allowlisted=detail.get("allowlisted", False)
            )
            db.append_findings_to_file_result(file_result_id, fresh_findings, score, lvl, verdict)

        return {
            "duration_ms": deep["duration_ms"],
            "disassembly": deep["disassembly"],
            "capa": deep["capa"],
            "new_findings_added": len(fresh_findings),
        }

    @application.post("/api/files/{file_result_id}/emulate")
    def run_emulate_and_unpack(file_result_id: int) -> dict[str, Any]:
        detail = db.get_file_result_detail(file_result_id)
        if not detail:
            raise HTTPException(status_code=404, detail="File result not found")
        fpath = Path(detail["file_path"])
        if not fpath.is_file():
            raise HTTPException(status_code=400, detail="File no longer exists on disk.")

        bundle = compile_ruleset()
        emu = run_emulation_and_unpacking(fpath, yara_rules=bundle.rules)
        emu_findings: list[Finding] = emu.get("findings", [])

        existing_findings = [Finding.model_validate(f) for f in detail["findings"]]
        existing_ids = {f.rule_id for f in existing_findings}
        fresh_findings = [f for f in emu_findings if f.rule_id not in existing_ids]

        emu_payload = {k: v for k, v in emu.items() if k != "findings"}
        db.merge_file_metadata(file_result_id, {"emulation_unpacker": emu_payload})
        if fresh_findings:
            all_findings = existing_findings + fresh_findings
            sig = SignatureInfo.model_validate(detail.get("signature") or {})
            score, lvl, verdict, _ = calculate_risk_score(
                all_findings, sig, allowlisted=detail.get("allowlisted", False)
            )
            db.append_findings_to_file_result(file_result_id, fresh_findings, score, lvl, verdict)

        return {**emu_payload, "new_findings_added": len(fresh_findings)}

    def _run_deep_lab_on_path(
        p: Path,
        *,
        run_emulation: bool,
        run_disasm_capa: bool,
        run_defender: bool,
        display_name: Optional[str] = None,
    ) -> dict[str, Any]:
        bundle = compile_ruleset()
        cfg = ScanConfig(
            target_path=str(p),
            profile=ScanProfile.FORENSIC,
            enable_defender=run_defender,
            verify_signatures=True,
        )
        res = analyze_single_file(str(p), config=cfg, yara_rules=bundle.rules)
        findings = list(res.findings)
        existing_ids = {f.rule_id for f in findings}

        if run_emulation and "emulation_unpacker" not in res.metadata:
            emu = run_emulation_and_unpacking(p, yara_rules=bundle.rules)
            res.metadata["emulation_unpacker"] = {k: v for k, v in emu.items() if k != "findings"}
            for f in emu.get("findings", []):
                if f.rule_id not in existing_ids:
                    existing_ids.add(f.rule_id)
                    findings.append(f)

        if run_disasm_capa and res.magic_type in ("application/x-dosexec", "application/x-elf"):
            deep = run_deep_binary_analysis(p)
            res.metadata["deep_analysis"] = {
                "duration_ms": deep["duration_ms"],
                "disassembly": deep["disassembly"],
                "capa": deep["capa"],
            }
            for f in deep.get("findings", []):
                if f.rule_id not in existing_ids:
                    existing_ids.add(f.rule_id)
                    findings.append(f)

        score, lvl, verdict, rationale = calculate_risk_score(findings, res.signature, allowlisted=res.allowlisted)
        res.findings = findings
        res.risk_score = score
        res.risk_level = lvl
        res.verdict = verdict
        res.metadata["scoring"] = rationale
        if display_name:
            res.file_name = display_name
            res.file_path = f"uploaded://{display_name}"
        return res.model_dump(mode="json")

    @application.post("/api/lab/analyze")
    def deep_lab_analyze(req: DeepLabReq) -> dict[str, Any]:
        """Single-file Deep Lab workbench: full static + ML + Unicorn emulation/unpacking + Capstone + capa."""
        p = Path(req.file_path).expanduser().resolve()
        if not p.is_file():
            raise HTTPException(status_code=400, detail=f"File not found: {req.file_path}")
        return _run_deep_lab_on_path(
            p,
            run_emulation=req.run_emulation,
            run_disasm_capa=req.run_disasm_capa,
            run_defender=req.run_defender,
        )

    @application.post("/api/lab/upload")
    async def deep_lab_upload(
        request: Request,
        filename: str = Query("uploaded_sample.bin"),
        run_emulation: bool = Query(True),
        run_disasm_capa: bool = Query(True),
        run_defender: bool = Query(False),
    ) -> dict[str, Any]:
        """Drag-and-drop / file-picker Deep Lab upload: read-only temp scan with guaranteed cleanup."""
        raw = await request.body()
        if not raw or len(raw) > 100 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Uploaded file must be between 1 byte and 100 MB.")

        # Strict filename sanitization (prevent any path traversal or illegal Windows chars)
        raw_leaf = Path(filename.replace("\\", "/")).name
        safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", raw_leaf).strip(" .")
        if not safe_name or safe_name in (".", ".."):
            safe_name = "uploaded_sample.bin"
        safe_name = safe_name[:160]

        with tempfile.TemporaryDirectory(prefix="aegiscan_lab_") as tmp_dir:
            tmp_path = Path(tmp_dir) / safe_name
            tmp_path.write_bytes(raw)
            return _run_deep_lab_on_path(
                tmp_path,
                run_emulation=run_emulation,
                run_disasm_capa=run_disasm_capa,
                run_defender=run_defender,
                display_name=safe_name,
            )

    # ── Real-Time Live Guard & Host Forensic Audit ─────────────────────────

    @application.get("/api/guard/status")
    def guard_status() -> dict[str, Any]:
        return live_guard.status()

    @application.post("/api/guard/start")
    def guard_start(req: GuardStartReq) -> dict[str, Any]:
        try:
            return live_guard.start(dirs=req.dirs or None, enable_defender=req.enable_defender)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @application.post("/api/guard/stop")
    def guard_stop() -> dict[str, Any]:
        return live_guard.stop()

    @application.post("/api/guard/clear")
    def guard_clear() -> dict[str, Any]:
        live_guard.clear_events()
        return live_guard.status()

    @application.post("/api/guard/host-audit")
    def guard_host_audit() -> dict[str, Any]:
        return run_host_forensic_audit()

    @application.post("/api/files/{file_result_id}/threat-intel")
    def run_threat_intel_lookup(file_result_id: int, req: ThreatIntelReq) -> dict[str, Any]:
        detail = db.get_file_result_detail(file_result_id)
        if not detail:
            raise HTTPException(status_code=404, detail="File result not found")
        sha256 = detail.get("sha256", "")
        if not sha256 or len(sha256) != 64:
            raise HTTPException(status_code=400, detail="File has no full SHA-256 hash.")

        if req.provider == "malwarebazaar":
            res = lookup_malwarebazaar_hash(sha256)
        elif req.provider == "virustotal":
            res = lookup_virustotal_hash(sha256, api_key=req.virustotal_api_key)
        else:
            raise HTTPException(status_code=400, detail="Provider must be 'malwarebazaar' or 'virustotal'.")

        new_finding: Optional[Finding] = res.get("finding")
        if new_finding is not None:
            existing_findings = [Finding.model_validate(f) for f in detail["findings"]]
            all_findings = existing_findings + [new_finding]
            sig = SignatureInfo.model_validate(detail.get("signature") or {})
            score, lvl, verdict, _ = calculate_risk_score(all_findings, sig, allowlisted=detail.get("allowlisted", False))
            db.append_findings_to_file_result(file_result_id, [new_finding], score, lvl, verdict)
        return {k: v for k, v in res.items() if k != "finding"}

    @application.post("/api/inspect-path")
    def inspect_single_path(req: SingleInspectReq) -> dict[str, Any]:
        p = Path(req.file_path).expanduser().resolve()
        if not p.is_file():
            raise HTTPException(status_code=400, detail=f"File not found: {req.file_path}")
        bundle = compile_ruleset()
        cfg = ScanConfig(
            target_path=str(p),
            profile=ScanProfile.FORENSIC,
            enable_defender=req.enable_defender,
        )
        res = analyze_single_file(str(p), config=cfg, yara_rules=bundle.rules)
        return res.model_dump(mode="json")

    # ── Reports Export ─────────────────────────────────────────────────────

    @application.get("/api/scans/{scan_id}/iocs")
    def get_scan_iocs(scan_id: str) -> dict[str, Any]:
        if not db.get_scan(scan_id):
            raise HTTPException(status_code=404, detail="Scan not found")
        return db.get_scan_ioc_summary(scan_id)

    @application.get("/api/scans/{scan_id}/export/{fmt}")
    def export_report(scan_id: str, fmt: str, min_score: int = Query(1, ge=0, le=100)) -> Any:
        fmt_low = fmt.lower()
        try:
            if fmt_low == "sarif":
                data = export_sarif(db, scan_id, min_score=min_score)
                return JSONResponse(
                    content=data,
                    headers={"Content-Disposition": f'attachment; filename="aegisscan-{scan_id}.sarif.json"'},
                )
            if fmt_low == "json":
                data = export_json(db, scan_id, min_score=min_score)
                return JSONResponse(
                    content=data,
                    headers={"Content-Disposition": f'attachment; filename="aegisscan-{scan_id}.json"'},
                )
            if fmt_low == "csv":
                csv_text = export_csv(db, scan_id, min_score=min_score)
                return PlainTextResponse(
                    content=csv_text,
                    media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="aegisscan-{scan_id}.csv"'},
                )
            if fmt_low == "html":
                html_text = export_html(db, scan_id, min_score=min_score)
                return HTMLResponse(
                    content=html_text,
                    headers={"Content-Disposition": f'attachment; filename="aegisscan-{scan_id}.html"'},
                )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        raise HTTPException(status_code=400, detail="Supported formats: sarif, json, csv, html")

    # ── Allowlist Management ───────────────────────────────────────────────

    @application.get("/api/allowlist")
    def get_allowlist() -> list[dict[str, Any]]:
        return [e.model_dump(mode="json") for e in db.list_allowlist()]

    @application.post("/api/allowlist")
    def create_allowlist(req: AllowlistReq) -> dict[str, Any]:
        if req.entry_type not in ("sha256", "path_prefix"):
            raise HTTPException(status_code=400, detail="entry_type must be 'sha256' or 'path_prefix'")
        if not req.value.strip():
            raise HTTPException(status_code=400, detail="value cannot be empty")
        entry = db.add_allowlist(req.entry_type, req.value, req.reason)
        return entry.model_dump(mode="json")

    @application.delete("/api/allowlist/{entry_id}")
    def remove_allowlist(entry_id: int) -> dict[str, Any]:
        if not db.delete_allowlist(entry_id):
            raise HTTPException(status_code=404, detail="Allowlist entry not found")
        return {"deleted": True, "id": entry_id}

    # ── Serve Built Frontend SPA ───────────────────────────────────────────

    if FRONTEND_DIST_DIR.is_dir():
        assets_dir = FRONTEND_DIST_DIR / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @application.get("/{full_path:path}")
        def serve_spa(full_path: str) -> Any:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API route not found")
            if full_path:
                candidate = (FRONTEND_DIST_DIR / full_path).resolve()
                if FRONTEND_DIST_DIR.resolve() in candidate.parents and candidate.is_file():
                    return FileResponse(str(candidate))
            index_file = FRONTEND_DIST_DIR / "index.html"
            if index_file.is_file():
                return FileResponse(str(index_file))
            return HTMLResponse("<h1>AegiScan by ORED Security API Running</h1>")

    return application


app = create_app()
