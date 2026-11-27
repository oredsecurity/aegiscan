"""Optional read-only Windows Defender CLI cross-check bridge (MpCmdRun.exe).

Always passes `-DisableRemediation` so Windows Defender strictly reports detections
without modifying, deleting, or silently quarantining files on disk.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

from ..models import Finding, RiskLevel

DEFENDER_PATHS = [
    Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe"),
    Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform"),
]


def locate_mpcmdrun() -> Optional[Path]:
    """Locate Windows Defender's MpCmdRun.exe on Windows."""
    if sys.platform != "win32":
        return None
    primary = Path(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
    if primary.is_file():
        return primary
    platform_dir = Path(r"C:\ProgramData\Microsoft\Windows Defender\Platform")
    if platform_dir.is_dir():
        candidates = sorted(platform_dir.glob("*/MpCmdRun.exe"), reverse=True)
        if candidates:
            return candidates[0]
    return None


def scan_with_defender(file_path: Path, timeout_seconds: int = 45) -> dict:
    """Invoke Windows Defender read-only scan (-DisableRemediation) on a single file."""
    mpcmd = locate_mpcmdrun()
    if mpcmd is None:
        return {"available": False, "status": "unavailable", "threat_name": None, "finding": None}

    cmd = [
        str(mpcmd),
        "-Scan",
        "-ScanType",
        "3",
        "-DisableRemediation",
        "-File",
        str(file_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return {"available": True, "status": "timeout", "threat_name": None, "finding": None}
    except Exception as exc:
        return {"available": True, "status": "error", "error": str(exc), "threat_name": None, "finding": None}

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # Exit code 2 = threat found; exit code 0 = no threats found
    if proc.returncode == 2 or "found threats" in output.lower():
        m = re.search(r"Threat\s*:\s*([^\r\n]+)", output, re.IGNORECASE)
        threat_name = m.group(1).strip() if m else "WindowsDefender.DetectedThreat"
        finding = Finding(
            rule_id="DEFENDER_DETECTION",
            engine="defender",
            category="signature_match",
            title=f"Windows Defender Detection: {threat_name}",
            description=(
                f"Microsoft Defender AV flagged this file as '{threat_name}' during a read-only "
                "cross-check (-DisableRemediation; file was not altered)."
            ),
            severity=RiskLevel.CRITICAL,
            score_delta=95,
            mitre_attack=["T1204"],
            evidence={"threat_name": threat_name, "exit_code": proc.returncode},
        )
        return {
            "available": True,
            "status": "threat_found",
            "threat_name": threat_name,
            "finding": finding,
            "raw_excerpt": output.strip()[:400],
        }

    if proc.returncode == 0:
        return {
            "available": True,
            "status": "clean",
            "threat_name": None,
            "finding": None,
            "raw_excerpt": output.strip()[:300],
        }

    return {
        "available": True,
        "status": f"exit_{proc.returncode}",
        "threat_name": None,
        "finding": None,
        "raw_excerpt": output.strip()[:300],
    }
