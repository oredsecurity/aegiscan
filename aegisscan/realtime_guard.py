"""ORED Live Guard: Real-Time Folder Watchdog (watchfiles) & Read-Only Host Persistence/Process Auditor.

Strictly read-only and user-mode — complements Windows Defender's kernel driver by
providing instant static triage on newly dropped files (e.g. Downloads, Desktop) and
one-click forensic auditing of Windows Autoruns (Registry Run/RunOnce + Startup folders)
and active running process binaries.
"""

from __future__ import annotations

import ctypes
import os
import re
import sys
import threading
import time
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .analyzers.authenticode import verify_authenticode
from .analyzers.yara_engine import compile_ruleset
from .db import ScanDatabase
from .engine import analyze_single_file
from .models import ScanConfig, ScanProfile
from .safety import is_regular_safe_file

SUSPICIOUS_PROC_PATHS = ("\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\", "\\programdata\\")
TEMP_DOWNLOAD_SUFFIXES = (".crdownload", ".part", ".tmp", ".download", ".partial")
SUSPICIOUS_AUTORUN_CMD_RE = re.compile(
    r"(?:powershell(?:\.exe)?[^\r\n]{0,120}(?:-enc|-w\s+hidden|iex\b|downloadstring)|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|certutil|regsvr32|rundll32[^\r\n]{0,80}javascript)",
    re.IGNORECASE,
)


class RealTimeGuard:
    """Rust-backed watchfiles folder monitor that runs instant read-only static triage on new/modified files."""

    def __init__(self, db: ScanDatabase) -> None:
        self.db = db
        self._lock = threading.RLock()
        self._watched_dirs: list[str] = []
        self._running = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._events: list[dict[str, Any]] = []
        self._enable_defender = False
        self._started_at: Optional[str] = None
        self._files_inspected = 0
        self._alerts_raised = 0
        self._last_error: Optional[str] = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "watched_dirs": list(self._watched_dirs),
                "enable_defender": self._enable_defender,
                "started_at": self._started_at,
                "files_inspected": self._files_inspected,
                "alerts_raised": self._alerts_raised,
                "last_error": self._last_error,
                "recent_events": list(self._events[-60:])[::-1],
            }

    def configure(self, dirs: list[str], enable_defender: bool = False) -> dict[str, Any]:
        clean: list[str] = []
        for d in dirs:
            p = Path(d).expanduser().resolve()
            if p.is_dir() and str(p) not in clean:
                clean.append(str(p))
        with self._lock:
            self._watched_dirs = clean
            self._enable_defender = enable_defender
        return self.status()

    def start(self, dirs: Optional[list[str]] = None, enable_defender: Optional[bool] = None) -> dict[str, Any]:
        if dirs is not None:
            self.configure(dirs, enable_defender=enable_defender if enable_defender is not None else self._enable_defender)
        elif enable_defender is not None:
            with self._lock:
                self._enable_defender = enable_defender

        with self._lock:
            if self._running:
                self.stop()
            if not self._watched_dirs:
                # Default to user's Downloads folder if it exists
                dl = Path.home() / "Downloads"
                if dl.is_dir():
                    self._watched_dirs = [str(dl)]
                else:
                    raise ValueError("Add at least one valid folder to watch before starting Live Guard.")

            self._stop_event = threading.Event()
            self._running = True
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._last_error = None
            watch_list = list(self._watched_dirs)
            use_def = self._enable_defender

        self._thread = threading.Thread(
            target=self._watch_loop,
            args=(watch_list, use_def),
            daemon=True,
            name="aegiscan-live-guard",
        )
        self._thread.start()
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            self._running = False
            t = self._thread
        if t and t.is_alive():
            t.join(timeout=2.0)
        return self.status()

    def clear_events(self) -> None:
        with self._lock:
            self._events.clear()

    def _watch_loop(self, watch_dirs: list[str], use_defender: bool) -> None:
        try:
            from watchfiles import Change, watch
        except ImportError as exc:
            with self._lock:
                self._last_error = f"watchfiles not available: {exc}"
                self._running = False
            return

        bundle = compile_ruleset()
        blocklist_map = self.db.get_blocklist_map()
        allow_hashes, allow_prefixes = self.db.get_allowlist_sets()
        recently_scanned: dict[str, float] = {}

        try:
            for changes in watch(*watch_dirs, stop_event=self._stop_event, debounce=600, step=250):
                if self._stop_event.is_set():
                    break
                for change_type, path_str in changes:
                    if change_type == Change.deleted:
                        continue
                    p = Path(path_str)
                    if p.suffix.lower() in TEMP_DOWNLOAD_SUFFIXES:
                        continue
                    now = time.monotonic()
                    if now - recently_scanned.get(path_str, 0.0) < 3.0:
                        continue
                    if not p.is_file() or not is_regular_safe_file(p):
                        continue
                    recently_scanned[path_str] = now

                    cfg = ScanConfig(
                        target_path=path_str,
                        profile=ScanProfile.FAST_TRIAGE,
                        enable_defender=use_defender,
                        verify_signatures=True,
                        scan_archives=True,
                    )
                    res = analyze_single_file(
                        path_str,
                        config=cfg,
                        yara_rules=bundle.rules,
                        blocklist_map=blocklist_map,
                        allow_hashes=allow_hashes,
                        allow_prefixes=allow_prefixes,
                    )

                    event = {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "event_type": "created" if change_type == Change.added else "modified",
                        "file_path": res.file_path,
                        "file_name": res.file_name,
                        "file_size": res.file_size,
                        "magic_type": res.magic_type,
                        "sha256": res.sha256,
                        "risk_score": res.risk_score,
                        "risk_level": res.risk_level.value,
                        "verdict": res.verdict,
                        "signature_status": res.signature.status,
                        "top_findings": [f.title for f in res.findings[:4]],
                    }
                    with self._lock:
                        self._files_inspected += 1
                        if res.risk_score >= 35:
                            self._alerts_raised += 1
                        self._events.append(event)
                        if len(self._events) > 250:
                            self._events = self._events[-250:]
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
                self._running = False


# ── Read-Only Windows Host Persistence & Running Process Forensic Audit ────

def _extract_exe_from_cmdline(cmd: str) -> Optional[Path]:
    """Safely parse the target executable/script path out of a Windows Registry Run command string."""
    s = cmd.strip()
    if not s:
        return None
    if s.startswith('"'):
        end = s.find('"', 1)
        cand = s[1:end] if end > 1 else s.strip('"')
    else:
        cand = s.split()[0]
    cand = os.path.expandvars(cand)
    p = Path(cand)
    try:
        return p if p.is_file() else None
    except OSError:
        return None


def _audit_windows_autoruns() -> list[dict[str, Any]]:
    """Read-only inspection of HKCU/HKLM Run/RunOnce Registry keys and Windows Startup folders."""
    entries: list[dict[str, Any]] = []
    if sys.platform != "win32":
        return entries

    import winreg

    reg_targets = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce"),
    ]

    for hive, subkey, label in reg_targets:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                idx = 0
                while idx < 200:
                    try:
                        name, val, _vtype = winreg.EnumValue(key, idx)
                        idx += 1
                    except OSError:
                        break
                    cmd_str = str(val or "")
                    target_path = _extract_exe_from_cmdline(cmd_str)
                    suspicious_reasons: list[str] = []
                    sig_status = "not_checked"
                    sig_signer: Optional[str] = None

                    if SUSPICIOUS_AUTORUN_CMD_RE.search(cmd_str):
                        suspicious_reasons.append("Invokes script/LOLBin interpreter in startup command")
                    low_cmd = cmd_str.lower()
                    if any(sp in low_cmd for sp in SUSPICIOUS_PROC_PATHS):
                        suspicious_reasons.append("Startup binary resides in Temp/Downloads/Public/AppData")

                    if target_path and target_path.suffix.lower() in (".exe", ".dll", ".com", ".scr"):
                        sig, _ = verify_authenticode(target_path)
                        sig_status = sig.status
                        sig_signer = sig.signer
                        if not sig.is_valid and any(sp in str(target_path).lower() for sp in SUSPICIOUS_PROC_PATHS):
                            suspicious_reasons.append("Unsigned executable in user-writable path")

                    entries.append(
                        {
                            "location": label,
                            "name": name,
                            "command": cmd_str[:300],
                            "resolved_path": str(target_path) if target_path else None,
                            "signature_status": sig_status,
                            "signer": sig_signer,
                            "suspicious": bool(suspicious_reasons),
                            "reasons": suspicious_reasons,
                        }
                    )
        except OSError:
            continue

    # Startup folders
    startup_dirs = [
        ("User Startup", Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
        ("All Users Startup", Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\Startup"),
    ]
    for label, sdir in startup_dirs:
        try:
            if not sdir.is_dir():
                continue
            for item in sdir.iterdir():
                if not item.is_file() or item.name.lower() == "desktop.ini":
                    continue
                susp = item.suffix.lower() in (".ps1", ".vbs", ".bat", ".cmd", ".hta", ".js")
                entries.append(
                    {
                        "location": label,
                        "name": item.name,
                        "command": str(item),
                        "resolved_path": str(item),
                        "signature_status": "not_checked",
                        "signer": None,
                        "suspicious": susp,
                        "reasons": [f"Script file ({item.suffix}) in Startup folder"] if susp else [],
                    }
                )
        except OSError:
            continue

    entries.sort(key=lambda x: (not x["suspicious"], x["location"], x["name"].lower()))
    return entries


def _audit_running_processes(max_unique_binaries: int = 80) -> list[dict[str, Any]]:
    """Read-only enumeration of running Windows process executable paths & Authenticode trust."""
    if sys.platform != "win32":
        return []

    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_void_p),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return []

    by_path: dict[str, dict[str, Any]] = {}
    try:
        pe32 = PROCESSENTRY32W()
        pe32.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(pe32))
        while ok:
            pid = pe32.th32ProcessID
            name = pe32.szExeFile
            if pid > 4:
                h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if h_proc:
                    try:
                        buf = ctypes.create_unicode_buffer(1024)
                        size = wintypes.DWORD(1024)
                        if kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
                            img_path = buf.value
                            key = img_path.lower()
                            if key not in by_path:
                                by_path[key] = {
                                    "name": name,
                                    "path": img_path,
                                    "pids": [pid],
                                }
                            else:
                                by_path[key]["pids"].append(pid)
                    finally:
                        kernel32.CloseHandle(h_proc)
            ok = kernel32.Process32NextW(snap, ctypes.byref(pe32))
    finally:
        kernel32.CloseHandle(snap)

    out: list[dict[str, Any]] = []
    for entry in list(by_path.values())[:max_unique_binaries]:
        p = Path(entry["path"])
        low = entry["path"].lower()
        in_risky_dir = any(sp in low for sp in SUSPICIOUS_PROC_PATHS)
        sig_status = "not_checked"
        sig_valid = False
        sig_signer: Optional[str] = None
        try:
            if p.is_file():
                sig, _ = verify_authenticode(p)
                sig_status = sig.status
                sig_valid = sig.is_valid
                sig_signer = sig.signer
        except OSError:
            pass

        reasons: list[str] = []
        if in_risky_dir and not sig_valid:
            reasons.append("Unsigned active process running from Temp/AppData/Downloads/Public")
        elif sig_status in ("invalid_digest", "revoked"):
            reasons.append(f"Active process binary has {sig_status} Authenticode signature")

        out.append(
            {
                "name": entry["name"],
                "path": entry["path"],
                "pid_count": len(entry["pids"]),
                "sample_pid": entry["pids"][0],
                "signature_valid": sig_valid,
                "signature_status": sig_status,
                "signer": sig_signer,
                "in_user_writable_dir": in_risky_dir,
                "suspicious": bool(reasons),
                "reasons": reasons,
            }
        )

    out.sort(key=lambda x: (not x["suspicious"], x["signature_valid"], x["name"].lower()))
    return out


def run_host_forensic_audit() -> dict[str, Any]:
    """Run a fast, strictly read-only Windows persistence & running process forensic audit."""
    t0 = time.perf_counter()
    autoruns = _audit_windows_autoruns()
    processes = _audit_running_processes()
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "autoruns": autoruns,
        "autorun_suspicious_count": sum(1 for a in autoruns if a["suspicious"]),
        "processes": processes,
        "process_suspicious_count": sum(1 for p in processes if p["suspicious"]),
    }
