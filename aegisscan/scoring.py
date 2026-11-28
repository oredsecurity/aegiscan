"""Transparent, auditable risk scoring engine for AegisScan.

Combines findings across independent engines with per-category caps so heuristic signals
cannot blindly drown out real threats, while applying documented Authenticode dampening
only to soft heuristics on OS-verified signed binaries.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Tuple

from .models import Finding, RiskLevel, SignatureInfo

# Hard-detection categories that are NEVER dampened by digital signatures
HARD_DETECTION_ENGINES = {"yara-x", "defender", "threat_intel", "blocklist", "evasion"}

# Maximum score contribution per category to avoid false-positive stacking
CATEGORY_CAPS: dict[str, int] = {
    "signature_match": 100,  # YARA / AV / TI hash match
    "evasion": 95,  # API hashing, direct/indirect syscall stubs, XOR/stack-string obfuscation
    "masquerading": 85,
    "pe_capabilities": 80,
    "pe_anomaly": 40,
    "elf_macho": 55,
    "script_threat": 85,
    "script_obfuscation": 55,
    "document_macro": 80,
    "document_pdf": 75,
    "shortcut_lnk": 80,
    "archive_threat": 85,
    "entropy": 20,
    "ioc": 20,
    "authenticode": 35,
    "git_supply_chain": 90,
    "source_supply_chain": 85,
    "source_hygiene": 80,
    "forensic_capability": 10,
}


def score_to_level(score: int) -> Tuple[RiskLevel, str]:
    if score >= 80:
        return RiskLevel.CRITICAL, "Critical Threat Indicator"
    if score >= 60:
        return RiskLevel.HIGH, "High Risk — Manual Triage Required"
    if score >= 35:
        return RiskLevel.MEDIUM, "Suspicious — Review Recommended"
    if score >= 15:
        return RiskLevel.LOW, "Low Risk Heuristic"
    if score > 0:
        return RiskLevel.INFO, "Informational"
    return RiskLevel.CLEAN, "Clean"


def calculate_risk_score(
    findings: list[Finding],
    signature: SignatureInfo,
    allowlisted: bool = False,
) -> Tuple[int, RiskLevel, str, dict]:
    """Compute final 0-100 risk score, risk level, verdict, and transparent rationale."""
    if allowlisted:
        return (
            0,
            RiskLevel.CLEAN,
            "Allowlisted (Suppressed)",
            {"allowlisted": True, "raw_finding_count": len(findings)},
        )

    if not findings:
        return 0, RiskLevel.CLEAN, "Clean", {"category_scores": {}, "signature_dampening": False}

    # Deduplicate identical rule_ids (keep highest delta per rule)
    best_by_rule: dict[str, Finding] = {}
    for f in findings:
        prev = best_by_rule.get(f.rule_id)
        if prev is None or f.score_delta > prev.score_delta:
            best_by_rule[f.rule_id] = f

    cat_totals: dict[str, int] = defaultdict(int)
    has_hard_hit = False
    max_single_hard = 0

    for f in best_by_rule.values():
        cat_totals[f.category] += f.score_delta
        if f.engine in HARD_DETECTION_ENGINES and f.severity in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            has_hard_hit = True
            max_single_hard = max(max_single_hard, f.score_delta)

    capped_totals: dict[str, int] = {}
    total_score = 0
    for cat, raw_val in cat_totals.items():
        cap = CATEGORY_CAPS.get(cat, 60)
        capped = min(raw_val, cap)
        capped_totals[cat] = capped
        total_score += capped

    # Cross-engine corroboration bonus: if 2+ distinct analytical categories fire at >=25 pts
    strong_categories = sum(1 for v in capped_totals.values() if v >= 25)
    corroboration_bonus = 10 if strong_categories >= 2 else 0
    total_score += corroboration_bonus

    # Transparent Authenticode dampening:
    # Legitimate signed binaries (e.g., vendor installers, browsers, drivers) often have
    # compressed/packed sections or powerful WinAPI imports. If WinVerifyTrust validates
    # the signature AND there are NO hard detections (YARA/AV/TI/masquerading), dampen
    # soft heuristics by 55%.
    dampened = False
    has_masquerading = capped_totals.get("masquerading", 0) > 0
    if signature.is_valid and not has_hard_hit and not has_masquerading and total_score > 0:
        total_score = int(round(total_score * 0.45))
        dampened = True

    if has_hard_hit:
        total_score = max(total_score, max_single_hard)

    final_score = max(0, min(100, total_score))
    level, verdict = score_to_level(final_score)

    rationale = {
        "category_scores": capped_totals,
        "corroboration_bonus": corroboration_bonus,
        "signature_dampening": dampened,
        "has_hard_detection": has_hard_hit,
    }
    return final_score, level, verdict, rationale
