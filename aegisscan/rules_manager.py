"""Community YARA Ruleset Manager & Mandiant capa-rules Manager.

Keeps AegisScan 100% offline by default while providing safe, compile-validated
import/authoring of custom YARA rules, ZIP rule packs, and explicit opt-in sync
for YARA-Forge Core and official Mandiant FLARE capa-rules.
"""

from __future__ import annotations

import hashlib
import io
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

import httpx
import yara_x

from .analyzers.yara_engine import compile_ruleset
from .config import DEFAULT_DATA_DIR, DEFAULT_RULES_DIR
from .safety import has_path_traversal

COMMUNITY_RULES_DIR = DEFAULT_RULES_DIR / "community"
CAPA_CUSTOM_RULES_DIR = DEFAULT_DATA_DIR / "capa-rules"
CAPA_BUILTIN_RULES_DIR = DEFAULT_RULES_DIR / "capa"

SAFE_PACK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def validate_yara_source(source: str, origin: str = "custom.yar") -> tuple[bool, int, str | None]:
    """Compile-validate YARA source with YARA-X without touching disk."""
    try:
        compiler = yara_x.Compiler(relaxed_re_syntax=True)
        compiler.add_source(source, origin=origin)
        compiler.build()
        rule_count = len(re.findall(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*", source))
        return True, rule_count, None
    except Exception as exc:
        return False, 0, str(exc)


def save_custom_yara_rule(filename: str, source: str) -> dict[str, Any]:
    """Validate and save a custom .yar rule file into rules/community/."""
    clean_name = Path(filename).name.strip()
    if not clean_name.endswith((".yar", ".yara")):
        clean_name += ".yar"
    if not SAFE_PACK_NAME_RE.match(clean_name):
        raise ValueError("Invalid rule filename. Use only letters, numbers, dots, underscores, and hyphens.")

    ok, count, err = validate_yara_source(source, origin=clean_name)
    if not ok:
        raise ValueError(f"YARA-X compilation failed: {err}")

    COMMUNITY_RULES_DIR.mkdir(parents=True, exist_ok=True)
    dest = COMMUNITY_RULES_DIR / clean_name
    dest.write_text(source, encoding="utf-8")
    bundle = compile_ruleset()
    return {
        "saved": True,
        "file_name": clean_name,
        "path": str(dest),
        "rules_in_file": count,
        "total_active_rules": bundle.total_rules,
        "ruleset_sha256": bundle.ruleset_sha256,
    }


def delete_community_rule(rel_name: str) -> bool:
    """Delete a rule file or pack folder strictly inside rules/community/."""
    if not COMMUNITY_RULES_DIR.exists():
        return False
    target = (COMMUNITY_RULES_DIR / rel_name).resolve()
    comm_root = COMMUNITY_RULES_DIR.resolve()
    if comm_root not in target.parents:
        raise ValueError("Cannot delete files outside the community rules directory.")
    if target.is_file():
        target.unlink()
        return True
    if target.is_dir():
        shutil.rmtree(target)
        return True
    return False


def import_yara_zip_bytes(pack_name: str, zip_bytes: bytes) -> dict[str, Any]:
    """Safely extract, compile-validate, and install a YARA ruleset ZIP pack into rules/community/<pack_name>."""
    clean_pack = re.sub(r"[^A-Za-z0-9._-]", "_", pack_name.strip())[:48] or "imported_pack"
    if not SAFE_PACK_NAME_RE.match(clean_pack):
        raise ValueError("Invalid pack name.")

    extracted: list[tuple[str, str]] = []
    total_uncomp = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in zf.infolist()[:500]:
            if info.is_dir():
                continue
            if has_path_traversal(info.filename):
                continue
            if not info.filename.lower().endswith((".yar", ".yara")):
                continue
            if info.file_size > 25 * 1024 * 1024 or total_uncomp + info.file_size > 80 * 1024 * 1024:
                continue
            raw = zf.read(info)
            total_uncomp += len(raw)
            src = raw.decode("utf-8", errors="replace")
            ok, count, _err = validate_yara_source(src, origin=Path(info.filename).name)
            if ok and count > 0:
                safe_file = re.sub(r"[^A-Za-z0-9._-]", "_", Path(info.filename).name)
                extracted.append((safe_file, src))

    if not extracted:
        raise ValueError("No valid YARA-X compatible .yar/.yara files were found in the archive.")

    pack_dir = COMMUNITY_RULES_DIR / clean_pack
    if pack_dir.exists():
        shutil.rmtree(pack_dir)
    pack_dir.mkdir(parents=True, exist_ok=True)

    written_files = 0
    for fname, src in extracted:
        dest = pack_dir / fname
        dest.write_text(src, encoding="utf-8")
        written_files += 1

    bundle = compile_ruleset()
    return {
        "pack_name": clean_pack,
        "files_installed": written_files,
        "total_active_rules": bundle.total_rules,
        "ruleset_sha256": bundle.ruleset_sha256,
        "zip_sha256": hashlib.sha256(zip_bytes).hexdigest(),
    }


def sync_yara_forge_core(timeout: float = 45.0) -> dict[str, Any]:
    """Explicit opt-in download of the official YARA-Forge Core community ruleset from GitHub."""
    api_url = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
    headers = {"User-Agent": "AegiScan/2.0", "Accept": "application/vnd.github+json"}
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        rel = client.get(api_url, headers=headers)
        rel.raise_for_status()
        release_data = rel.json()
        tag = release_data.get("tag_name", "latest")
        assets = release_data.get("assets", [])
        dl_url = None
        for asset in assets:
            aname = str(asset.get("name", "")).lower()
            if "core" in aname and aname.endswith(".zip"):
                dl_url = asset.get("browser_download_url")
                break
        if not dl_url:
            raise RuntimeError("Could not locate yara-forge-rules-core.zip in latest YARA-Forge release.")

        zip_resp = client.get(dl_url, headers={"User-Agent": "AegiScan/2.0"})
        zip_resp.raise_for_status()
        result = import_yara_zip_bytes("yara_forge_core", zip_resp.content)
        result["release_tag"] = tag
        result["source_url"] = dl_url
        return result


def sync_capa_rules(timeout: float = 60.0) -> dict[str, Any]:
    """Explicit opt-in download of official Mandiant FLARE capa-rules from GitHub."""
    api_url = "https://api.github.com/repos/mandiant/capa-rules/releases/latest"
    headers = {"User-Agent": "AegiScan/2.0", "Accept": "application/vnd.github+json"}
    with httpx.Client(timeout=timeout, follow_redirects=True) as client:
        rel = client.get(api_url, headers=headers)
        rel.raise_for_status()
        release_data = rel.json()
        tag = release_data.get("tag_name", "latest")
        zip_url = release_data.get("zipball_url")
        if not zip_url:
            raise RuntimeError("Could not locate zipball_url in latest mandiant/capa-rules release.")

        zip_resp = client.get(zip_url, headers={"User-Agent": "AegiScan/2.0"})
        zip_resp.raise_for_status()

    if CAPA_CUSTOM_RULES_DIR.exists():
        shutil.rmtree(CAPA_CUSTOM_RULES_DIR)
    CAPA_CUSTOM_RULES_DIR.mkdir(parents=True, exist_ok=True)

    yml_count = 0
    with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or has_path_traversal(info.filename):
                continue
            if not info.filename.lower().endswith((".yml", ".yaml")):
                continue
            parts = info.filename.replace("\\", "/").split("/", 1)
            rel_sub = parts[1] if len(parts) > 1 else parts[0]
            if has_path_traversal(rel_sub):
                continue
            dest = (CAPA_CUSTOM_RULES_DIR / rel_sub).resolve()
            if CAPA_CUSTOM_RULES_DIR.resolve() not in dest.parents:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(zf.read(info))
            yml_count += 1

    return {
        "synced": True,
        "release_tag": tag,
        "capa_rules_dir": str(CAPA_CUSTOM_RULES_DIR),
        "rule_files_installed": yml_count,
    }


def get_rules_inventory() -> dict[str, Any]:
    """Return full inventory of built-in rules, community YARA packs, and Mandiant capa rules."""
    bundle = compile_ruleset()
    comm_root = COMMUNITY_RULES_DIR.resolve()
    files_out: list[dict[str, Any]] = []
    for rf in bundle.rule_files:
        p = Path(rf.path).resolve()
        is_comm = comm_root in p.parents
        rel_comm = str(p.relative_to(comm_root)).replace("\\", "/") if is_comm else None
        files_out.append(
            {
                "name": rf.name,
                "path": rf.path,
                "sha256": rf.sha256,
                "size_bytes": rf.size_bytes,
                "compiled": rf.compiled,
                "error": rf.error,
                "is_community": is_comm,
                "community_rel": rel_comm,
            }
        )

    builtin_capa = len(list(CAPA_BUILTIN_RULES_DIR.rglob("*.yml"))) if CAPA_BUILTIN_RULES_DIR.exists() else 0
    synced_capa = len(list(CAPA_CUSTOM_RULES_DIR.rglob("*.yml"))) if CAPA_CUSTOM_RULES_DIR.exists() else 0

    return {
        "default_rules_dir": str(DEFAULT_RULES_DIR),
        "community_rules_dir": str(COMMUNITY_RULES_DIR),
        "ruleset_sha256": bundle.ruleset_sha256,
        "total_rules": bundle.total_rules,
        "compile_errors": bundle.compile_errors,
        "files": files_out,
        "capa": {
            "builtin_rules_count": builtin_capa,
            "synced_rules_count": synced_capa,
            "synced_rules_dir": str(CAPA_CUSTOM_RULES_DIR),
        },
    }
