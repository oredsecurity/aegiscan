"""API tests for AegisScan FastAPI backend, loopback guard, scan lifecycle, and exports."""

import time
from pathlib import Path

from fastapi.testclient import TestClient

from aegisscan.api import create_app
from tests.fixtures_generator import make_synthetic_obfuscated_ps1


def test_api_status_dns_rebinding_guard_and_scan_flow(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api_test.db")
    client = TestClient(app)

    # 1. DNS-rebinding Host header protection
    bad = client.get("/api/system/status", headers={"Host": "evil.attacker.com"})
    assert bad.status_code == 403

    # 2. Normal system status & rules
    r = client.get("/api/system/status")
    assert r.status_code == 200
    status = r.json()
    assert status["app_name"] == "AegiScan"
    assert status["vendor"] == "ORED Security"
    assert status["website"] == "https://oredsecurity.com"
    assert status["rule_count"] >= 35
    assert not status["compile_errors"]

    rr = client.get("/api/rules")
    assert rr.status_code == 200
    assert len(rr.json()["files"]) >= 6

    # 3. Run async scan via API
    corpus = tmp_path / "api_corpus"
    corpus.mkdir()
    (corpus / "clean.txt").write_text("Hello world\n", encoding="utf-8")
    (corpus / "bad.ps1").write_bytes(make_synthetic_obfuscated_ps1())

    start_resp = client.post(
        "/api/scans",
        json={
            "target_path": str(corpus),
            "profile": "fast_triage",
            "workers": 1,
            "verify_signatures": False,
        },
    )
    assert start_resp.status_code == 200
    scan_id = start_resp.json()["scan_id"]

    # Wait up to 10s for completion
    for _ in range(50):
        st = client.get(f"/api/scans/{scan_id}").json()
        if st["status"] in ("completed", "failed"):
            break
        time.sleep(0.1)
    assert st["status"] == "completed"
    assert st["files_scanned"] == 2
    assert (st["critical_count"] + st["high_count"]) >= 1

    # 4. Query flagged files + deep-dive detail
    files_resp = client.get(f"/api/scans/{scan_id}/files?min_score=35")
    assert files_resp.status_code == 200
    items = files_resp.json()["items"]
    assert len(items) == 1
    assert items[0]["file_name"] == "bad.ps1"

    detail = client.get(f"/api/files/{items[0]['id']}").json()
    assert len(detail["findings"]) >= 3
    assert detail["sha256"]

    # 5. Export endpoints
    for fmt in ("sarif", "json", "csv", "html"):
        exp = client.get(f"/api/scans/{scan_id}/export/{fmt}")
        assert exp.status_code == 200

    # 6. Allowlist CRUD
    al_add = client.post(
        "/api/allowlist",
        json={"entry_type": "sha256", "value": detail["sha256"], "reason": "Verified test"},
    )
    assert al_add.status_code == 200
    al_id = al_add.json()["id"]
    assert any(x["id"] == al_id for x in client.get("/api/allowlist").json())
    assert client.delete(f"/api/allowlist/{al_id}").status_code == 200
