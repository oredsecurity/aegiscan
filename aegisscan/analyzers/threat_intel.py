"""Strictly opt-in, hash-only threat intelligence lookups.

PRIVACY GUARANTEE: AegiScan NEVER uploads files, filenames, or content to any
external service. Only cryptographic SHA-256 hashes are transmitted when explicitly
enabled by the user.
"""

from __future__ import annotations

import os
from typing import Any, Optional

import httpx

from ..models import Finding, RiskLevel


def check_local_blocklist(sha256: str, blocklist_map: dict[str, tuple[str, str]]) -> Optional[Finding]:
    """100% offline SHA-256 lookup against user-imported IOC hash feeds."""
    if not sha256 or not blocklist_map:
        return None
    hit = blocklist_map.get(sha256.lower())
    if not hit:
        return None
    family, source = hit
    return Finding(
        rule_id="LOCAL_BLOCKLIST_SHA256",
        engine="blocklist",
        category="signature_match",
        title=f"Local IOC Blocklist Match: {family}",
        description=f"File SHA-256 matched local threat-intelligence blocklist entry '{family}' (source: {source}).",
        severity=RiskLevel.CRITICAL,
        score_delta=98,
        mitre_attack=["T1204"],
        evidence={"sha256": sha256, "family": family, "source": source},
    )


def lookup_malwarebazaar_hash(sha256: str, timeout: float = 10.0) -> dict[str, Any]:
    """Hash-only lookup against abuse.ch MalwareBazaar API (strictly opt-in)."""
    if not sha256 or len(sha256) != 64:
        return {"source": "malwarebazaar", "status": "invalid_hash", "finding": None}
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_info", "hash": sha256},
                headers={"User-Agent": "AegiScan/2.0 (hash-only-lookup)"},
            )
            resp.raise_for_status()
            payload = resp.json()
    except Exception as exc:
        return {"source": "malwarebazaar", "status": "error", "error": str(exc), "finding": None}

    q_status = payload.get("query_status", "")
    if q_status == "ok" and payload.get("data"):
        entry = payload["data"][0]
        signature = entry.get("signature") or "MalwareBazaar.KnownMalware"
        tags = entry.get("tags") or []
        finding = Finding(
            rule_id="TI_MALWAREBAZAAR_HIT",
            engine="threat_intel",
            category="signature_match",
            title=f"MalwareBazaar Known Malware Hash: {signature}",
            description=(
                f"SHA-256 hash matched a confirmed malware sample in abuse.ch MalwareBazaar "
                f"(family: {signature})."
            ),
            severity=RiskLevel.CRITICAL,
            score_delta=98,
            mitre_attack=["T1204"],
            evidence={
                "sha256": sha256,
                "signature": signature,
                "tags": tags[:10],
                "first_seen": entry.get("first_seen"),
            },
        )
        return {
            "source": "malwarebazaar",
            "status": "malicious",
            "signature": signature,
            "tags": tags,
            "finding": finding,
        }

    return {"source": "malwarebazaar", "status": "not_found", "finding": None}


def lookup_virustotal_hash(sha256: str, api_key: Optional[str] = None, timeout: float = 12.0) -> dict[str, Any]:
    """Hash-only GET lookup against VirusTotal v3 API (/api/v3/files/{sha256}). Never uploads files."""
    key = api_key or os.environ.get("VT_API_KEY") or os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        return {"source": "virustotal", "status": "missing_api_key", "finding": None}
    if not sha256 or len(sha256) != 64:
        return {"source": "virustotal", "status": "invalid_hash", "finding": None}

    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": key, "User-Agent": "AegiScan/2.0 (hash-only-lookup)"},
            )
            if resp.status_code == 404:
                return {"source": "virustotal", "status": "not_found", "finding": None}
            resp.raise_for_status()
            payload = resp.json()
    except Exception as exc:
        return {"source": "virustotal", "status": "error", "error": str(exc), "finding": None}

    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values()) if stats else 0
    popular_label = (
        attrs.get("popular_threat_classification", {}).get("suggested_threat_label")
        or attrs.get("meaningful_name")
        or "VirusTotal.Detection"
    )

    finding: Optional[Finding] = None
    if malicious >= 3:
        finding = Finding(
            rule_id="TI_VIRUSTOTAL_MALICIOUS",
            engine="threat_intel",
            category="signature_match",
            title=f"VirusTotal Hash Consensus: {malicious}/{total} engines ({popular_label})",
            description=f"SHA-256 hash is flagged malicious by {malicious} out of {total} AV engines on VirusTotal.",
            severity=RiskLevel.CRITICAL if malicious >= 8 else RiskLevel.HIGH,
            score_delta=96 if malicious >= 8 else 78,
            mitre_attack=["T1204"],
            evidence={
                "sha256": sha256,
                "malicious": malicious,
                "suspicious": suspicious,
                "total_engines": total,
                "threat_label": popular_label,
            },
        )
    elif malicious >= 1 or suspicious >= 2:
        finding = Finding(
            rule_id="TI_VIRUSTOTAL_LOW_DETECTIONS",
            engine="threat_intel",
            category="signature_match",
            title=f"VirusTotal Partial Detection: {malicious} malicious / {suspicious} suspicious of {total}",
            description="A small subset of AV engines on VirusTotal flagged this SHA-256 hash; verify for possible false positives.",
            severity=RiskLevel.MEDIUM,
            score_delta=40,
            mitre_attack=[],
            evidence={
                "sha256": sha256,
                "malicious": malicious,
                "suspicious": suspicious,
                "total_engines": total,
                "threat_label": popular_label,
            },
        )

    return {
        "source": "virustotal",
        "status": "found",
        "malicious": malicious,
        "suspicious": suspicious,
        "total_engines": total,
        "threat_label": popular_label,
        "finding": finding,
    }
