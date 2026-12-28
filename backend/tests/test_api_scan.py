from fastapi.testclient import TestClient

from app import main
from app.main import app

client = TestClient(app)


def _noop_execute(scan_id, domain, confirmed, github_user, options):
    db = main.SessionLocal()
    try:
        row = db.get(main.Scan, scan_id)
        if row:
            row.status = "done"
            row.phase = "Done"
            row.result_json = "{}"
            db.commit()
    finally:
        db.close()


def test_create_scan_requires_consent():
    r = client.post("/api/scan", json={"domain": "example.com", "confirmed": False})
    assert r.status_code == 400


def test_create_scan_with_consent(monkeypatch):
    monkeypatch.setattr(main, "_execute_scan", _noop_execute)
    r = client.post("/api/scan", json={"domain": "example.com", "confirmed": True})
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "running"
    assert "id" in data
    assert data["domain"] == "example.com"
