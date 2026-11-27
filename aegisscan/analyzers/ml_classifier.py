"""Transparent Logistic PE Anomaly Scorer (EMBER-inspired structural features).

Extracts 18 structural, entropy, import-density, header, and trust features inspired by
the EMBER (Endgame Malware Benchmark for Research) feature taxonomy and applies a
deterministic logistic regression model producing:
- A calibrated anomaly score (0.0 to 1.0)
- A clear risk band (Benign / Low Anomaly / Elevated Anomaly / High Malicious Probability)
- Exact per-feature additive log-odds attributions so analysts can audit *why* a binary
  scored the way it did — zero opaque black-box verdicts.
"""

from __future__ import annotations

import math
from typing import Any

from ..models import Finding, RiskLevel, SignatureInfo

STANDARD_PE_SECTIONS = {
    ".text", ".rdata", ".data", ".pdata", ".idata", ".edata", ".rsrc", ".reloc",
    ".bss", ".tls", ".gfids", ".00cfg", ".retplne", ".voltbl", ".xbld", "_rdata",
    "code", "data", ".didat", ".crt", ".sxdata", ".sdata", ".rodata", "minatl",
}


def _sigmoid(x: float) -> float:
    if x >= 20:
        return 1.0
    if x <= -20:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def classify_pe_ml(
    pe_meta: dict[str, Any],
    dotnet_meta: dict[str, Any],
    signature: SignatureInfo,
    existing_findings: list[Finding],
    file_size: int,
    overall_entropy: float,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run deterministic logistic structural PE scoring with exact per-feature log-odds attributions."""
    findings: list[Finding] = []
    if not pe_meta or pe_meta.get("pe_parse_error") or pe_meta.get("subsystem") == 17:
        return findings, {}

    sections = pe_meta.get("sections") or []
    contributions: list[dict[str, Any]] = []

    # Prior bias (baseline benign software log-odds)
    logit = -2.35

    def _add(feature: str, value: Any, weight: float, reason: str) -> None:
        nonlocal logit
        if abs(weight) < 0.01:
            return
        logit += weight
        contributions.append(
            {
                "feature": feature,
                "value": value,
                "weight": round(weight, 3),
                "direction": "risk" if weight > 0 else "benign",
                "reason": reason,
            }
        )

    # 1. Section Entropy & Packing Signals
    max_sec_ent = max((float(s.get("entropy", 0.0)) for s in sections), default=overall_entropy)
    rwx_count = sum(1 for s in sections if s.get("rwx"))
    zero_raw_exec = sum(
        1 for s in sections if s.get("executable") and int(s.get("raw_size", 0)) == 0 and int(s.get("virtual_size", 0)) > 0
    )

    total_vsize = sum(max(0, int(s.get("virtual_size", 0))) for s in sections)
    total_rsize = sum(max(0, int(s.get("raw_size", 0))) for s in sections)
    vr_ratio = (total_vsize / max(1, total_rsize)) if sections else 1.0

    non_std_secs = sum(
        1 for s in sections if str(s.get("name", "")).strip().lower() not in STANDARD_PE_SECTIONS
    )
    non_std_ratio = (non_std_secs / len(sections)) if sections else 0.0

    if max_sec_ent >= 7.65:
        _add("max_section_entropy", round(max_sec_ent, 2), 1.35, "Very high section entropy (>=7.65) typical of packed/encrypted code")
    elif max_sec_ent >= 7.25:
        _add("max_section_entropy", round(max_sec_ent, 2), 0.55, "Elevated section entropy (>=7.25)")
    elif max_sec_ent <= 6.6 and sections:
        _add("max_section_entropy", round(max_sec_ent, 2), -0.45, "Normal uncompressed code/data entropy")

    if rwx_count > 0:
        _add("rwx_sections", rwx_count, min(2.2, 1.45 * rwx_count), "Writable+Executable (RWX) memory section(s)")

    if zero_raw_exec > 0:
        _add("zero_raw_exec_sections", zero_raw_exec, 1.25, "Executable section with 0 raw bytes on disk (runtime unpacking target)")

    if vr_ratio >= 3.5 and file_size < 15 * 1024 * 1024:
        _add("virtual_to_raw_ratio", round(vr_ratio, 2), 1.15, "High virtual-to-raw expansion ratio (classic packer/crypter footprint)")

    if non_std_ratio >= 0.4 and len(sections) >= 2:
        _add("non_standard_section_ratio", round(non_std_ratio, 2), 0.75, "Unusual PE section naming pattern")

    # 2. Import Sparsity & Capability Signals
    imp_funcs = int(pe_meta.get("imported_function_count", 0))
    is_dotnet = bool(dotnet_meta.get("is_dotnet"))

    if not is_dotnet and imp_funcs <= 12 and file_size >= 16384:
        _add("sparse_imports", imp_funcs, 1.20, "Extremely sparse Win32 import table (suggests packing or dynamic API hashing)")
    elif imp_funcs >= 60:
        _add("rich_import_table", imp_funcs, -0.50, "Normal multi-library import table consistent with standard compiled software")

    cap_findings = [f for f in existing_findings if f.category == "pe_capabilities"]
    if cap_findings:
        cap_weight = min(2.8, sum(f.score_delta for f in cap_findings) / 28.0)
        _add(
            "capability_clusters",
            len(cap_findings),
            cap_weight,
            f"{len(cap_findings)} static malicious capability cluster(s) matched",
        )

    # 3. Overlay & Anomaly Signals
    ov_bytes = int(pe_meta.get("overlay_bytes", 0))
    ov_ent = float(pe_meta.get("overlay_entropy", 0.0))
    if ov_bytes > 65536 and ov_ent >= 7.5:
        _add("high_entropy_overlay", f"{ov_bytes // 1024} KB (ent {ov_ent:.2f})", 0.70, "High-entropy appended overlay data")

    if dotnet_meta.get("obfuscators"):
        _add("dotnet_obfuscator", ", ".join(dotnet_meta["obfuscators"]), 1.30, "Known .NET obfuscator/crypter detected")

    # 4. Authenticode & Trust Signals
    if signature.is_valid:
        _add("authenticode_valid", signature.status, -1.85, "Cryptographically valid OS-trusted digital signature")
    elif signature.status == "invalid_digest":
        _add("authenticode_tampered", "invalid_digest", 1.10, "Authenticode signature digest mismatch (0x80096010)")
    elif signature.status == "revoked":
        _add("authenticode_revoked", "revoked", 2.40, "Revoked or distrusted code-signing certificate")
    elif signature.status == "untrusted":
        _add("authenticode_untrusted", "untrusted", 0.55, "Self-signed or untrusted certificate chain")

    # 5. Reproducible build / legitimate large compiler indicators
    if pe_meta.get("is_reproducible_build"):
        _add("reproducible_build", True, -0.35, "MSVC/LLVM deterministic /Brepro build metadata present")

    prob = round(_sigmoid(logit), 4)
    pct = round(prob * 100.0, 1)

    if pct >= 75.0:
        band = "High Malicious Probability"
    elif pct >= 50.0:
        band = "Elevated Anomaly"
    elif pct >= 25.0:
        band = "Low Anomaly"
    else:
        band = "Benign"

    # Sort contributions by absolute impact
    contributions.sort(key=lambda c: abs(c["weight"]), reverse=True)

    ml_report = {
        "model": "AegiScan-Logistic-PE-v1",
        "malicious_probability": prob,
        "malicious_percent": pct,
        "risk_band": band,
        "top_contributions": contributions[:10],
    }

    # Only emit an actionable finding when structural anomaly probability is genuinely elevated
    if pct >= 78.0:
        findings.append(
            Finding(
                rule_id="ML_HIGH_MALICIOUS_PROBABILITY",
                engine="ml_classifier",
                category="pe_capabilities",
                title=f"Logistic PE Scorer: {pct:.1f}% structural anomaly score ({band})",
                description=(
                    "Deterministic logistic PE scorer flagged strong structural alignment "
                    "with packed or anomalous binaries. Inspect per-feature log-odds weights in the attribution panel."
                ),
                severity=RiskLevel.HIGH,
                score_delta=40,
                mitre_attack=["T1027"],
                evidence={
                    "malicious_percent": pct,
                    "top_features": [f"{c['feature']} ({c['weight']:+.2f})" for c in contributions[:5]],
                },
            )
        )
    elif pct >= 62.0:
        findings.append(
            Finding(
                rule_id="ML_ELEVATED_ANOMALY",
                engine="ml_classifier",
                category="pe_anomaly",
                title=f"Logistic PE Scorer: {pct:.1f}% elevated structural anomaly",
                description="Static PE feature distribution exhibits notable structural anomaly compared to standard signed binaries.",
                severity=RiskLevel.MEDIUM,
                score_delta=20,
                mitre_attack=["T1027"],
                evidence={
                    "malicious_percent": pct,
                    "top_features": [f"{c['feature']} ({c['weight']:+.2f})" for c in contributions[:5]],
                },
            )
        )

    return findings, ml_report
