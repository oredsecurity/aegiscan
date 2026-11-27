"""VirusTotal YARA-X (Rust-backed) rule compiler and memory-safe pattern scanner.

Automatically loads all .yar / .yara files from the built-in rules directory and any
optional custom rules directory (e.g. YARA-Forge, Signature-Base, Elastic rules),
and produces a deterministic SHA-256 manifest of the active ruleset for auditability.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import yara_x

from ..config import DEFAULT_RULES_DIR, SafetyLimits
from ..models import Finding, RiskLevel


@dataclass
class RuleFileInfo:
    path: str
    name: str
    sha256: str
    size_bytes: int
    compiled: bool
    error: Optional[str] = None


@dataclass
class RulesetBundle:
    rules: Optional[yara_x.Rules]
    ruleset_sha256: str
    rule_files: list[RuleFileInfo]
    total_rules: int
    compile_errors: list[str]


def _parse_severity(raw: str | None) -> RiskLevel:
    mapping = {
        "critical": RiskLevel.CRITICAL,
        "high": RiskLevel.HIGH,
        "medium": RiskLevel.MEDIUM,
        "low": RiskLevel.LOW,
        "info": RiskLevel.INFO,
    }
    return mapping.get((raw or "high").strip().lower(), RiskLevel.HIGH)


def _default_score_for_severity(sev: RiskLevel) -> int:
    return {
        RiskLevel.CRITICAL: 88,
        RiskLevel.HIGH: 72,
        RiskLevel.MEDIUM: 45,
        RiskLevel.LOW: 20,
        RiskLevel.INFO: 8,
        RiskLevel.CLEAN: 0,
    }[sev]


def discover_rule_files(rules_dirs: list[Path]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for d in rules_dirs:
        if not d or not d.exists() or not d.is_dir():
            continue
        for ext in ("*.yar", "*.yara"):
            for p in sorted(d.rglob(ext)):
                resolved = p.resolve()
                if resolved not in seen and resolved.is_file():
                    seen.add(resolved)
                    files.append(resolved)
    return files


def compile_ruleset(custom_rules_dir: str | Path | None = None) -> RulesetBundle:
    """Compile all .yar/.yara files into a YARA-X Rules object with deterministic SHA-256 manifest."""
    dirs = [DEFAULT_RULES_DIR]
    if custom_rules_dir:
        dirs.append(Path(custom_rules_dir))

    rule_paths = discover_rule_files(dirs)
    compiler = yara_x.Compiler(relaxed_re_syntax=True)
    rule_infos: list[RuleFileInfo] = []
    compile_errors: list[str] = []
    manifest_hash = hashlib.sha256()

    for rp in rule_paths:
        try:
            source = rp.read_text(encoding="utf-8", errors="replace")
            raw_bytes = source.encode("utf-8")
            file_sha = hashlib.sha256(raw_bytes).hexdigest()
            manifest_hash.update(f"{rp.name}:{file_sha}\n".encode("utf-8"))

            # Isolate rule compilation in its own namespace per file to avoid identifier collisions
            ns = f"ns_{file_sha[:12]}"
            compiler.new_namespace(ns)
            try:
                compiler.add_source(source, origin=str(rp))
                rule_infos.append(
                    RuleFileInfo(
                        path=str(rp),
                        name=rp.name,
                        sha256=file_sha,
                        size_bytes=len(raw_bytes),
                        compiled=True,
                    )
                )
            except Exception as exc:
                err_msg = f"{rp.name}: {exc}"
                compile_errors.append(err_msg)
                rule_infos.append(
                    RuleFileInfo(
                        path=str(rp),
                        name=rp.name,
                        sha256=file_sha,
                        size_bytes=len(raw_bytes),
                        compiled=False,
                        error=str(exc),
                    )
                )
        except OSError as exc:
            compile_errors.append(f"{rp.name}: read error ({exc})")

    # If a bad custom rule poisoned the compiler, rebuild cleanly skipping failing files
    rules_obj: Optional[yara_x.Rules] = None
    if compile_errors and any(info.compiled for info in rule_infos):
        compiler = yara_x.Compiler(relaxed_re_syntax=True)
        for info in rule_infos:
            if not info.compiled:
                continue
            try:
                src = Path(info.path).read_text(encoding="utf-8", errors="replace")
                compiler.new_namespace(f"ns_{info.sha256[:12]}")
                compiler.add_source(src, origin=info.path)
            except Exception:
                info.compiled = False
        try:
            rules_obj = compiler.build()
        except Exception as exc:
            compile_errors.append(f"Final YARA-X build error: {exc}")
            rules_obj = None
    elif rule_infos:
        try:
            rules_obj = compiler.build()
        except Exception as exc:
            compile_errors.append(f"YARA-X build error: {exc}")
            rules_obj = None

    # Count rules in compiled bundle
    total_rules = 0
    if rules_obj is not None:
        try:
            # Estimate via source rule declarations for compiled files (yara-x Rules doesn't expose len directly in all versions)
            import re

            for info in rule_infos:
                if info.compiled:
                    src = Path(info.path).read_text(encoding="utf-8", errors="replace")
                    total_rules += len(re.findall(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*", src))
        except Exception:
            total_rules = sum(1 for i in rule_infos if i.compiled)

    return RulesetBundle(
        rules=rules_obj,
        ruleset_sha256=manifest_hash.hexdigest(),
        rule_files=rule_infos,
        total_rules=total_rules,
        compile_errors=compile_errors,
    )


def serialize_rules(rules: Optional[yara_x.Rules]) -> Optional[bytes]:
    """Serialize compiled YARA-X rules to bytes for fast transfer to worker processes."""
    if rules is None:
        return None
    import io

    buf = io.BytesIO()
    rules.serialize_into(buf)
    return buf.getvalue()


def deserialize_rules(data: Optional[bytes]) -> Optional[yara_x.Rules]:
    """Deserialize compiled YARA-X rules inside a worker process."""
    if not data:
        return None
    import io

    return yara_x.Rules.deserialize_from(io.BytesIO(data))


def scan_bytes_yara(rules: Optional[yara_x.Rules], data: bytes, context_label: str = "") -> list[Finding]:
    """Run YARA-X against an in-memory byte buffer with timeout protection."""
    if rules is None or not data:
        return []
    findings: list[Finding] = []
    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(SafetyLimits.YARA_TIMEOUT_SECONDS)
    try:
        results = scanner.scan(data)
    except Exception:
        return []

    for rule in results.matching_rules:
        meta = dict(rule.metadata) if getattr(rule, "metadata", None) else {}
        sev = _parse_severity(str(meta.get("severity", "high")))
        raw_score = meta.get("score")
        score = int(raw_score) if isinstance(raw_score, int) else _default_score_for_severity(sev)
        mitre_raw = str(meta.get("mitre", "")).strip()
        mitre_list = [m.strip() for m in mitre_raw.split(",") if m.strip()] if mitre_raw else []
        category = str(meta.get("category", "signature_match"))
        description = str(meta.get("description", f"Matched YARA-X rule {rule.identifier}"))

        matched_patterns: list[str] = []
        try:
            for pat in rule.patterns:
                if pat.matches:
                    matched_patterns.append(f"{pat.identifier} ({len(pat.matches)} hit(s))")
        except Exception:
            pass

        title = f"YARA-X Match: {rule.identifier}"
        if context_label:
            title += f" [{context_label}]"

        findings.append(
            Finding(
                rule_id=f"YARA_{rule.identifier}",
                engine="yara-x",
                category=category,
                title=title,
                description=description,
                severity=sev,
                score_delta=max(0, min(100, score)),
                mitre_attack=mitre_list,
                evidence={
                    "rule_identifier": rule.identifier,
                    "namespace": rule.namespace,
                    "matched_patterns": matched_patterns[:10],
                    "context": context_label or "file",
                },
            )
        )
    return findings


def scan_file_yara(rules: Optional[yara_x.Rules], file_path: Path, max_bytes: int) -> list[Finding]:
    """Scan a file safely with YARA-X, using bounded header+tail slicing for very large files."""
    if rules is None:
        return []
    try:
        size = file_path.stat().st_size
    except OSError:
        return []
    if size == 0:
        return []

    if size <= max_bytes:
        try:
            data = file_path.read_bytes()
        except OSError:
            return []
        return scan_bytes_yara(rules, data)

    # Bounded scan for huge files: scan leading half + trailing half of budget
    half = max(1024 * 1024, max_bytes // 2)
    findings: list[Finding] = []
    seen_rules: set[str] = set()
    try:
        with open(file_path, "rb") as fh:
            head = fh.read(half)
            for f in scan_bytes_yara(rules, head, context_label="head slice"):
                if f.rule_id not in seen_rules:
                    seen_rules.add(f.rule_id)
                    findings.append(f)
            if size > half:
                fh.seek(max(half, size - half))
                tail = fh.read(half)
                for f in scan_bytes_yara(rules, tail, context_label="tail slice"):
                    if f.rule_id not in seen_rules:
                        seen_rules.add(f.rule_id)
                        findings.append(f)
    except OSError:
        return findings
    return findings
