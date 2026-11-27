"""Tests for AegiScan v2 engines: Unicorn CPU Emulator/Unpacker, EMBER ML Classifier, 37 YARA-X + 13 capa rules, Live Guard, Deep Lab & ORED branding."""

import struct
from pathlib import Path

from fastapi.testclient import TestClient

from aegisscan.analyzers.emulator_unpacker import run_emulation_and_unpacking
from aegisscan.analyzers.ml_classifier import classify_pe_ml
from aegisscan.analyzers.yara_engine import compile_ruleset
from aegisscan.api import create_app
from aegisscan.config import DEFAULT_DATA_DIR, DEFAULT_RULES_DIR
from aegisscan.models import SignatureInfo
from aegisscan.realtime_guard import run_host_forensic_audit
from tests.fixtures_generator import make_synthetic_minimal_pe


def _make_self_modifying_pe64() -> bytes:
    """Build a synthetic x86-64 PE that writes a `ret` (0xC3) into its own RWX section and jumps into it."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    pe_sig = b"PE\x00\x00"
    fh = struct.pack("<HHIIIHH", 0x8664, 1, 0x65000000, 0, 0, 0xF0, 0x0022)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x020B)
    struct.pack_into("<I", opt, 16, 0x1000)  # EntryPoint RVA = 0x1000
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x0200)
    struct.pack_into("<I", opt, 56, 0x4000)
    struct.pack_into("<I", opt, 60, 0x0200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 108, 16)

    # x86-64:
    # lea rax, [rip + 0x20]         (48 8d 05 20 00 00 00)
    # mov byte ptr [rax], 0xc3      (c6 00 c3)  -> self-modifying write into page!
    # jmp rax                       (ff e0)     -> jump into newly written code (OEP jump!)
    code = (
        b"\x48\x8d\x05\x20\x00\x00\x00"
        b"\xc6\x00\xc3"
        b"\xff\xe0"
    ).ljust(0x0400, b"\x90")

    sec = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        len(code),
        0x1000,
        len(code),
        0x0200,
        0,
        0,
        0,
        0,
        0xE0000020,
    )
    headers = (bytes(dos) + pe_sig + fh + bytes(opt) + sec).ljust(0x0200, b"\x00")
    return headers + code


def test_unicorn_cpu_emulation_self_modifying_and_xor_unpacker(tmp_path: Path) -> None:
    bundle = compile_ruleset()

    # 1. Self-modifying OEP jump inside isolated Unicorn x86-64 VM
    pe_path = tmp_path / "selfmod.exe"
    pe_path.write_bytes(_make_self_modifying_pe64())
    res = run_emulation_and_unpacking(pe_path, yara_rules=bundle.rules)
    emu = res["emulation"]
    assert emu["available"] is True
    assert emu["emulated"] is True
    assert emu["instructions_executed"] >= 3
    assert emu["oep_jump_detected"] is True
    assert any(f.rule_id == "EMU_SELF_MODIFYING_OEP_JUMP" for f in res["findings"])

    # 2. Single-byte XOR obfuscated payload + embedded secondary PE carving
    xor_key = 0x55
    hidden_str = bytes(b ^ xor_key for b in b"https://c2.ored-test.invalid/stage2.bin")
    outer = make_synthetic_minimal_pe(rwx=False, high_entropy_section=False)
    inner = make_synthetic_minimal_pe(rwx=False, high_entropy_section=False)
    combo_path = tmp_path / "dropper_xor.exe"
    combo_path.write_bytes(outer + inner + b"\x00" * 64 + hidden_str)

    res2 = run_emulation_and_unpacking(combo_path, yara_rules=bundle.rules)
    ids2 = {f.rule_id for f in res2["findings"]}
    assert "UNPACK_EMBEDDED_PE_CARVED" in ids2
    assert "UNPACK_XOR_OBFUSCATED_PAYLOAD" in ids2
    assert any(h["xor_key"] == "0x55" for h in res2["xor_hits"])


def test_ember_ml_classifier_calibration() -> None:
    # Benign signed binary -> low probability (< 15%)
    benign_pe = {
        "sections": [
            {"name": ".text", "virtual_size": 120000, "raw_size": 120320, "entropy": 6.2, "rwx": False, "executable": True},
            {"name": ".rdata", "virtual_size": 40000, "raw_size": 40960, "entropy": 4.9, "rwx": False, "executable": False},
        ],
        "imported_function_count": 140,
        "is_reproducible_build": True,
    }
    valid_sig = SignatureInfo(checked=True, is_signed=True, is_valid=True, status="valid")
    f_ben, rep_ben = classify_pe_ml(benign_pe, {}, valid_sig, [], 200000, 5.8)
    assert rep_ben["malicious_percent"] < 15.0
    assert rep_ben["risk_band"] == "Benign"
    assert f_ben == []

    # Packed RWX unsigned binary with sparse imports & high expansion ratio -> High Malicious Probability
    packed_pe = {
        "sections": [
            {"name": "UPX0", "virtual_size": 500000, "raw_size": 0, "entropy": 0.0, "rwx": True, "executable": True},
            {"name": "UPX1", "virtual_size": 100000, "raw_size": 98304, "entropy": 7.88, "rwx": True, "executable": True},
        ],
        "imported_function_count": 6,
    }
    unsigned_sig = SignatureInfo(checked=True, is_signed=False, is_valid=False, status="unsigned")
    f_mal, rep_mal = classify_pe_ml(packed_pe, {}, unsigned_sig, [], 100000, 7.8)
    assert rep_mal["malicious_percent"] >= 80.0
    assert any(f.rule_id == "ML_HIGH_MALICIOUS_PROBABILITY" for f in f_mal)
    assert len(rep_mal["top_contributions"]) >= 3


def test_expanded_yara_and_capa_rulesets() -> None:
    bundle = compile_ruleset()
    assert bundle.rules is not None
    assert not bundle.compile_errors
    assert bundle.total_rules >= 35

    import capa.rules

    cache_dir = DEFAULT_DATA_DIR / "capa-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    capa_rs = capa.rules.get_rules([DEFAULT_RULES_DIR / "capa"], cache_dir=cache_dir, enable_cache=True)
    assert len(capa_rs.rules) >= 13


def test_live_guard_host_audit_and_deep_lab_api(tmp_path: Path) -> None:
    rep = run_host_forensic_audit()
    assert "autoruns" in rep
    assert "processes" in rep
    assert rep["duration_ms"] >= 0

    app = create_app(db_path=tmp_path / "v2_api.db")
    client = TestClient(app)

    # Guard status
    gs = client.get("/api/guard/status")
    assert gs.status_code == 200
    assert gs.json()["running"] is False

    # Deep Lab single-file analysis
    pe_path = tmp_path / "lab_sample.exe"
    pe_path.write_bytes(_make_self_modifying_pe64())
    lab = client.post(
        "/api/lab/analyze",
        json={
            "file_path": str(pe_path),
            "run_emulation": True,
            "run_disasm_capa": True,
            "run_defender": False,
        },
    )
    assert lab.status_code == 200
    body = lab.json()
    assert body["metadata"].get("ml") is not None
    assert body["metadata"].get("emulation_unpacker", {}).get("emulation", {}).get("oep_jump_detected") is True
    assert body["metadata"].get("deep_analysis", {}).get("disassembly", {}).get("available") is True
