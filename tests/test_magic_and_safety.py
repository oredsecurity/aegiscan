"""Unit tests for magic-byte identification, masquerading detection, and safety primitives."""

from pathlib import Path

from aegisscan.magic_id import check_masquerading, classify_magic
from aegisscan.models import FileCategory, RiskLevel
from aegisscan.safety import defang_ip, defang_url, detect_bidi_spoofing, has_path_traversal, shannon_entropy
from tests.fixtures_generator import make_synthetic_minimal_pe


def test_magic_classification_and_pe_masquerade(tmp_path: Path) -> None:
    pe_bytes = make_synthetic_minimal_pe()
    fake_pdf = tmp_path / "quarterly_report.pdf"
    fake_pdf.write_bytes(pe_bytes)

    magic = classify_magic(pe_bytes[:4096], ".pdf")
    assert magic.magic_type == "application/x-dosexec"
    assert magic.category == FileCategory.EXECUTABLE

    findings = check_masquerading(fake_pdf, magic)
    rule_ids = {f.rule_id for f in findings}
    assert "MASQ_EXECUTABLE_EXTENSION_MISMATCH" in rule_ids
    assert any(f.severity == RiskLevel.CRITICAL for f in findings)


def test_unicode_rlo_and_double_extension(tmp_path: Path) -> None:
    rlo_file = tmp_path / "invoice_\u202efdp.exe"
    double_ext = tmp_path / "photo.jpg.exe"

    assert detect_bidi_spoofing(rlo_file.name)
    magic = classify_magic(b"MZ" + b"\x00" * 62, ".exe")

    f_rlo = check_masquerading(rlo_file, magic)
    assert any(f.rule_id == "MASQ_UNICODE_RLO" for f in f_rlo)

    f_dbl = check_masquerading(double_ext, magic)
    assert any(f.rule_id == "MASQ_DOUBLE_EXTENSION" for f in f_dbl)


def test_defanging_and_path_traversal_guards() -> None:
    assert defang_url("https://evil.example.org/stage2?a=1") == "hxxps://evil[.]example[.]org/stage2?a=1"
    assert defang_url("http://198.51.100.5/a.bin") == "hxxp://198[.]51[.]100[.]5/a.bin"
    assert defang_ip("203.0.113.42") == "203[.]0[.]113[.]42"

    assert has_path_traversal("../../etc/passwd")
    assert has_path_traversal(r"C:\Windows\System32\evil.dll")
    assert has_path_traversal("/abs/path/file")
    assert not has_path_traversal("folder/subdir/readme.txt")


def test_entropy_bounds() -> None:
    assert shannon_entropy(b"\x00" * 4096) == 0.0
    assert shannon_entropy(bytes(range(256)) * 16) == 8.0
