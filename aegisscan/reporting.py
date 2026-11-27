"""Auditable report exporters: OASIS SARIF 2.1.0, JSON, CSV, and self-contained offline HTML."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .db import ScanDatabase
from .models import ScanRecord


def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def _file_uri(path_str: str) -> str:
    try:
        return Path(path_str).resolve().as_uri()
    except Exception:
        return "file:///" + path_str.replace("\\", "/").lstrip("/")


def export_sarif(db: ScanDatabase, scan_id: str, min_score: int = 1) -> dict[str, Any]:
    """Generate an OASIS SARIF 2.1.0 compliant static analysis report."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan not found: {scan_id}")
    flagged = db.get_all_flagged_results(scan_id, min_score=min_score)

    rules_index: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for item in flagged:
        uri = _file_uri(item["file_path"])
        for f in item.get("findings", []):
            rid = f["rule_id"]
            if rid not in rules_index:
                rules_index[rid] = {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": f["title"]},
                    "fullDescription": {"text": f["description"]},
                    "properties": {
                        "engine": f["engine"],
                        "category": f["category"],
                        "severity": f["severity"],
                        "tags": [f"MITRE/{t}" for t in f.get("mitre_attack", [])],
                    },
                }

            sarif_results.append(
                {
                    "ruleId": rid,
                    "level": _sarif_level(f["severity"]),
                    "message": {
                        "text": f"{f['title']} (File risk score: {item['risk_score']}/100, SHA-256: {item['sha256'] or 'N/A'}). {f['description']}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                            }
                        }
                    ],
                    "properties": {
                        "riskScore": item["risk_score"],
                        "riskLevel": item["risk_level"],
                        "sha256": item["sha256"],
                        "magicType": item["magic_type"],
                        "mitreAttack": f.get("mitre_attack", []),
                        "evidence": f.get("evidence", {}),
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegiScan by ORED Security",
                        "version": __version__,
                        "informationUri": "https://oredsecurity.com",
                        "rules": list(rules_index.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": scan.status.value == "completed",
                        "startTimeUtc": scan.started_at,
                        "endTimeUtc": scan.finished_at or datetime.now(timezone.utc).isoformat(),
                        "properties": {
                            "scanId": scan.scan_id,
                            "targetPath": scan.target_path,
                            "profile": scan.profile.value,
                            "rulesetSha256": scan.ruleset_sha256,
                            "ruleCount": scan.rule_count,
                        },
                    }
                ],
                "results": sarif_results,
            }
        ],
    }


def export_json(db: ScanDatabase, scan_id: str, min_score: int = 1) -> dict[str, Any]:
    """Generate full chain-of-custody JSON audit report."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan not found: {scan_id}")
    flagged = db.get_all_flagged_results(scan_id, min_score=min_score)
    return {
        "manifest": {
            "tool": "AegiScan by ORED Security",
            "website": "https://oredsecurity.com",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "scan_id": scan.scan_id,
            "target_path": scan.target_path,
            "profile": scan.profile.value,
            "status": scan.status.value,
            "ruleset_sha256": scan.ruleset_sha256,
            "rule_count": scan.rule_count,
            "iocs_defanged": True,
        },
        "summary": scan.model_dump(mode="json"),
        "ioc_summary": db.get_scan_ioc_summary(scan_id),
        "flagged_files": flagged,
    }


def export_csv(db: ScanDatabase, scan_id: str, min_score: int = 1) -> str:
    """Generate CSV triage spreadsheet of flagged files."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan not found: {scan_id}")
    flagged = db.get_all_flagged_results(scan_id, min_score=min_score)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "risk_score",
            "risk_level",
            "verdict",
            "file_path",
            "file_size_bytes",
            "magic_type",
            "entropy",
            "sha256",
            "signature_status",
            "finding_count",
            "mitre_techniques",
            "top_findings",
            "defanged_iocs",
        ]
    )
    for item in flagged:
        findings = item.get("findings", [])
        mitre = sorted({t for f in findings for t in f.get("mitre_attack", [])})
        top_titles = " | ".join(f["title"] for f in findings[:4])
        iocs = " | ".join(i["value_defanged"] for i in item.get("iocs", [])[:5])
        sig_status = (item.get("signature") or {}).get("status", "not_checked")
        writer.writerow(
            [
                item["risk_score"],
                item["risk_level"],
                item["verdict"],
                item["file_path"],
                item["file_size"],
                item["magic_type"],
                item["entropy"],
                item["sha256"],
                sig_status,
                len(findings),
                ", ".join(mitre),
                top_titles,
                iocs,
            ]
        )
    return buf.getvalue()


def export_html(db: ScanDatabase, scan_id: str, min_score: int = 1) -> str:
    """Generate a self-contained, zero-CDN offline HTML audit report."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan not found: {scan_id}")
    flagged = db.get_all_flagged_results(scan_id, min_score=min_score)

    def _esc(val: Any) -> str:
        return html.escape(str(val or ""))

    rows_html: list[str] = []
    for item in flagged:
        sev = item["risk_level"]
        sig = item.get("signature") or {}
        sig_badge = (
            f"Valid ({_esc(sig.get('signer') or 'OS Verified')})"
            if sig.get("is_valid")
            else _esc(sig.get("status", "not_checked"))
        )
        findings_li = "".join(
            f"<li><strong>[{_esc(f['severity'].upper())} +{f['score_delta']}] {_esc(f['title'])}</strong> "
            f"<span class='tag'>{_esc(f['engine'])}</span> "
            f"{''.join(f'<span class=\"mitre\">{_esc(m)}</span>' for m in f.get('mitre_attack', []))}"
            f"<div class='desc'>{_esc(f['description'])}</div></li>"
            for f in item.get("findings", [])
        )
        iocs_li = "".join(
            f"<li><code>[{_esc(i['ioc_type'])}]</code> <code>{_esc(i['value_defanged'])}</code></li>"
            for i in item.get("iocs", [])[:15]
        )
        rows_html.append(
            f"""
            <details class="card sev-{_esc(sev)}">
              <summary>
                <span class="score sev-badge-{_esc(sev)}">{item['risk_score']}</span>
                <span class="path">{_esc(item['file_path'])}</span>
                <span class="meta">{_esc(item['magic_type'])} &bull; {item['file_size']:,} B &bull; {len(item.get('findings', []))} finding(s)</span>
              </summary>
              <div class="body">
                <div class="kv"><strong>Verdict:</strong> {_esc(item['verdict'])}</div>
                <div class="kv"><strong>SHA-256:</strong> <code>{_esc(item['sha256'])}</code></div>
                <div class="kv"><strong>Authenticode:</strong> {sig_badge} &nbsp;|&nbsp; <strong>Entropy:</strong> {item['entropy']}</div>
                <h4>Static Analysis Findings</h4>
                <ul>{findings_li}</ul>
                {f'<h4>Defanged IOCs</h4><ul>{iocs_li}</ul>' if iocs_li else ''}
              </div>
            </details>
            """
        )

    ioc_summary = db.get_scan_ioc_summary(scan_id, max_per_bucket=60)
    ioc_sections_html: list[str] = []
    bucket_labels = {
        "code_and_binaries": "Code, Scripts &amp; Binaries",
        "manifests_and_lockfiles": "Manifests &amp; Lockfiles",
        "documentation": "Documentation",
        "other": "Other Artifacts",
    }
    for bkey, blabel in bucket_labels.items():
        bitems = ioc_summary["buckets"].get(bkey, [])
        if not bitems:
            continue
        li = "".join(
            f"<li><code>[{_esc(it['ioc_type'])}]</code> <code>{_esc(it['value_defanged'])}</code> "
            f"<span class='meta'>({it['occurrences']}&times; &bull; {_esc(', '.join(it['files'][:3]))})</span></li>"
            for it in bitems
        )
        ioc_sections_html.append(
            f"<details class='card'><summary><span class='path'>{blabel}</span>"
            f"<span class='meta'>{len(bitems)} unique IOC(s)</span></summary>"
            f"<div class='body'><ul>{li}</ul></div></details>"
        )

    gb_scanned = scan.bytes_scanned / (1024 ** 3)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AegiScan by ORED Security — Audit Report ({_esc(scan.scan_id)})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b111b; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px 0; font-size: 26px; color: #f8fafc; }}
  .sub {{ color: #94a3b8; font-size: 13px; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .stat {{ background: #131c2e; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; }}
  .stat .k {{ font-size: 11px; text-transform: uppercase; color: #94a3b8; letter-spacing: .06em; }}
  .stat .v {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .manifest {{ background: #131c2e; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; margin-bottom: 24px; font-size: 13px; }}
  .card {{ background: #131c2e; border: 1px solid #1e293b; border-left: 4px solid #475569; border-radius: 8px; margin-bottom: 10px; }}
  .sev-critical {{ border-left-color: #ef4444; }}
  .sev-high {{ border-left-color: #f97316; }}
  .sev-medium {{ border-left-color: #eab308; }}
  .sev-low {{ border-left-color: #38bdf8; }}
  summary {{ cursor: pointer; padding: 12px 16px; display: flex; align-items: center; gap: 12px; list-style: none; }}
  .score {{ font-weight: 700; padding: 3px 9px; border-radius: 6px; font-size: 13px; min-width: 28px; text-align: center; }}
  .sev-badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .sev-badge-medium {{ background: #713f12; color: #fef08a; }}
  .sev-badge-low {{ background: #0c4a6e; color: #bae6fd; }}
  .sev-badge-info {{ background: #1e293b; color: #cbd5e1; }}
  .path {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 13px; flex: 1; word-break: break-all; }}
  .meta {{ color: #94a3b8; font-size: 12px; }}
  .body {{ padding: 0 18px 16px 18px; border-top: 1px solid #1e293b; font-size: 13px; }}
  .kv {{ margin-top: 8px; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #7dd3fc; }}
  .tag {{ background: #1e293b; color: #cbd5e1; padding: 1px 6px; border-radius: 4px; font-size: 11px; margin-left: 6px; }}
  .mitre {{ background: #312e81; color: #c7d2fe; padding: 1px 6px; border-radius: 4px; font-size: 11px; margin-left: 4px; }}
  .desc {{ color: #94a3b8; margin: 3px 0 8px 0; }}
  ul {{ padding-left: 20px; }}
</style>
</head>
<body>
<div class="container">
  <h1>AegiScan by ORED Security — Static Security Audit Report</h1>
  <div class="sub">oredsecurity.com &bull; Offline self-contained report &bull; Zero external assets &bull; All IOCs defanged</div>
  <div class="manifest">
    <div><strong>Scan ID:</strong> <code>{_esc(scan.scan_id)}</code> &nbsp;|&nbsp; <strong>Profile:</strong> <code>{_esc(scan.profile.value)}</code> &nbsp;|&nbsp; <strong>Status:</strong> {_esc(scan.status.value)}</div>
    <div><strong>Target:</strong> <code>{_esc(scan.target_path)}</code></div>
    <div><strong>Ruleset SHA-256:</strong> <code>{_esc(scan.ruleset_sha256)}</code> ({scan.rule_count} rules) &nbsp;|&nbsp; <strong>AegiScan:</strong> v{_esc(scan.aegis_version)}</div>
  </div>
  <div class="grid">
    <div class="stat"><div class="k">Files Scanned</div><div class="v">{scan.files_scanned:,}</div></div>
    <div class="stat"><div class="k">Data Processed</div><div class="v">{gb_scanned:.2f} GB</div></div>
    <div class="stat"><div class="k">Critical</div><div class="v" style="color:#f87171">{scan.critical_count:,}</div></div>
    <div class="stat"><div class="k">High</div><div class="v" style="color:#fb923c">{scan.high_count:,}</div></div>
    <div class="stat"><div class="k">Medium</div><div class="v" style="color:#facc15">{scan.medium_count:,}</div></div>
    <div class="stat"><div class="k">Low / Info</div><div class="v" style="color:#38bdf8">{scan.low_count + scan.info_count:,}</div></div>
  </div>
  <h2>Flagged Files ({len(flagged):,})</h2>
  {''.join(rows_html) if rows_html else '<p>No files matched the minimum risk score threshold.</p>'}
  <h2>Observed IOCs &amp; Domains Inventory ({ioc_summary['total_unique']:,} unique, auto-defanged)</h2>
  {''.join(ioc_sections_html) if ioc_sections_html else '<p>No external URLs, public IPs, or IOCs observed across scanned files.</p>'}
</div>
</body>
</html>
"""
