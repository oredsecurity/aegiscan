"""Empirical end-to-end tests for the optional GPLv2 Unicorn subprocess plugin bridge & SHA-256 installer."""

from __future__ import annotations

import os
import pathlib
import struct

import pytest
from fastapi.testclient import TestClient

from aegisscan import rules_manager
from aegisscan.analyzers import emulator_unpacker
from aegisscan.analyzers.yara_engine import compile_ruleset
from aegisscan.api import create_app
from tests.test_v2_engines import _make_self_modifying_pe64

BUILT_PLUGIN_ZIP = pathlib.Path(
    os.environ.get(
        "AEGISCAN_UNICORN_PLUGIN_ZIP",
        str(pathlib.Path(__file__).resolve().parents[2] / "aegiscan-unicorn-plugin" / "aegiscan-unicorn-win64.zip"),
    )
)


def _make_in_ram_pe_and_ioc_writer_pe64() -> bytes:
    """Build a synthetic x86-64 PE that writes 'MZ...PE\\0\\0' + 'http://198.51.100.77/unpacked' into its RWX section."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe_sig = b"PE\x00\x00"
    fh = struct.pack("<HHIIIHH", 0x8664, 1, 0x65000000, 0, 0, 0xF0, 0x0022)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x020B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x0200)
    struct.pack_into("<I", opt, 56, 0x4000)
    struct.pack_into("<I", opt, 60, 0x0200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 108, 16)

    # Emit x86-64 code writing b"MZ\x90\x00PE\x00\x00 http://198.51.100.77/unpacked" into [rip + 0x120]
    secret = b"MZ\x90\x00PE\x00\x00 http://198.51.100.77/unpacked\x00"
    code = bytearray()
    # lea rdi, [rip + 0x200] -> 48 8d 3d 00 02 00 00
    code.extend(b"\x48\x8d\x3d\x00\x02\x00\x00")
    for idx, ch in enumerate(secret):
        # mov byte ptr [rdi + idx], ch  -> c6 47 <idx> <ch>
        code.extend(bytes([0xC6, 0x47, idx, ch]))
    code.append(0xC3)  # ret

    padded = bytes(code).ljust(0x0400, b"\x90")
    sec = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", len(padded), 0x1000, len(padded), 0x0200, 0, 0, 0, 0, 0xE0000020)
    headers = (bytes(dos) + pe_sig + fh + bytes(opt) + sec).ljust(0x0200, b"\x00")
    return headers + padded


def test_unicorn_plugin_sha256_tamper_rejection(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tampered or mismatched SHA-256 archives must be rejected BEFORE any extraction."""
    monkeypatch.setattr(rules_manager, "UNICORN_PLUGIN_DIR", tmp_path / "plugins" / "unicorn")
    with pytest.raises(ValueError, match="SHA-256 verification failed"):
        rules_manager.install_unicorn_plugin(local_zip_bytes=b"not-a-valid-zip", verify_sha256=True)
    assert not (tmp_path / "plugins" / "unicorn").exists()


@pytest.mark.skipif(not BUILT_PLUGIN_ZIP.is_file(), reason="Built standalone aegiscan-unicorn-win64.zip not present")
def test_unicorn_subprocess_plugin_install_emulate_and_api(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Full end-to-end proof: install real GPLv2 zip with pinned SHA-256, run subprocess emulation, verify YARA/IOC/OEP & API."""
    plugin_dir = tmp_path / "plugins" / "unicorn"
    monkeypatch.setattr(rules_manager, "UNICORN_PLUGIN_DIR", plugin_dir)
    monkeypatch.setattr(emulator_unpacker, "DEFAULT_DATA_DIR", tmp_path)

    # 1. Install offline via exact pinned SHA-256 verification
    res_inst = rules_manager.install_unicorn_plugin(local_zip_bytes=BUILT_PLUGIN_ZIP.read_bytes(), verify_sha256=True)
    assert res_inst["installed"] is True
    assert res_inst["sha256_verified"] is True
    assert res_inst["version_info"]["license"] == "GPL-2.0-only"

    st = emulator_unpacker.get_unicorn_plugin_status()
    assert st["available"] is True
    assert st["mode"] == "subprocess_plugin"
    assert st["plugin_installed"] is True

    bundle = compile_ruleset()

    # 2. Self-modifying OEP jump across strict JSON subprocess boundary
    selfmod = tmp_path / "selfmod.exe"
    selfmod.write_bytes(_make_self_modifying_pe64())
    f1, r1 = emulator_unpacker.emulate_pe_in_unicorn(selfmod, yara_rules=bundle.rules)
    assert r1["mode"] == "subprocess_plugin"
    assert r1["emulated"] is True
    assert r1["oep_jump_detected"] is True
    assert any(f.rule_id == "EMU_SELF_MODIFYING_OEP_JUMP" for f in f1)

    # 3. In-RAM hidden PE + C2 URL decryption crossing JSON subprocess boundary -> triggers CRITICAL finding + defanged IOC!
    unpack_pe = tmp_path / "ram_unpacker.exe"
    unpack_pe.write_bytes(_make_in_ram_pe_and_ioc_writer_pe64())
    f2, r2 = emulator_unpacker.emulate_pe_in_unicorn(unpack_pe, yara_rules=bundle.rules)
    assert r2["mode"] == "subprocess_plugin"
    assert r2["unpacked_pe_found"] is True
    assert any(f.rule_id == "EMU_UNPACKED_PE_IN_MEMORY" for f in f2)
    assert any("198[.]51[.]100[.]77" in ioc["value_defanged"] for ioc in r2.get("unpacked_iocs", []))

    # 4. Verify FastAPI endpoints (/api/plugins/unicorn GET + DELETE)
    app = create_app(db_path=tmp_path / "plugin_api.db")
    client = TestClient(app)
    r_get = client.get("/api/plugins/unicorn")
    assert r_get.status_code == 200
    assert r_get.json()["mode"] == "subprocess_plugin"

    r_del = client.delete("/api/plugins/unicorn")
    assert r_del.status_code == 200
    assert r_del.json()["uninstalled"] is True
    assert not plugin_dir.exists()
