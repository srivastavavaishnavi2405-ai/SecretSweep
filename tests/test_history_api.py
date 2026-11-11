
import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.db.database import Base
from app.api import history as history_api
from app.db.models import ScanHistory, ScanFinding


@pytest.fixture
def test_client(tmp_path, monkeypatch):

    database_path = tmp_path / "test_history.db"

    test_engine = create_engine(
        f"sqlite:///{database_path}",
        connect_args={"check_same_thread": False}
    )

    TestSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine
    )

    Base.metadata.create_all(bind=test_engine)

    monkeypatch.setattr(
        history_api,
        "SessionLocal",
        TestSessionLocal
    )

    with TestClient(app) as client:
        yield client

    test_engine.dispose()


def test_get_scan_history(test_client):

    response = test_client.get("/api/history")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_compare_missing_scan(test_client):

    response = test_client.get("/api/compare/99999/99998")

    assert response.status_code == 404


def test_compare_same_scan(test_client):

    response = test_client.get("/api/compare/1/1")

    assert response.status_code == 400


def test_compare_new_resolved_remaining(test_client):

    db = history_api.SessionLocal()

    try:

        old_scan = ScanHistory(
            scanned_files=2,
            total_findings=2,
            risk_score=17,
            risk_level="HIGH",
            status="COMPLETED"
        )

        new_scan = ScanHistory(
            scanned_files=2,
            total_findings=2,
            risk_score=14,
            risk_level="HIGH",
            status="COMPLETED"
        )

        db.add_all([old_scan, new_scan])
        db.flush()

        db.add_all([

            ScanFinding(
                scan_id=old_scan.id,
                finding_type="AWS Access Key",
                severity="CRITICAL",
                file_path="config.py",
                line_number=1,
                fingerprint="common"
            ),

            ScanFinding(
                scan_id=old_scan.id,
                finding_type="Hardcoded Password",
                severity="HIGH",
                file_path="settings.py",
                line_number=2,
                fingerprint="resolved"
            ),

            ScanFinding(
                scan_id=new_scan.id,
                finding_type="AWS Access Key",
                severity="CRITICAL",
                file_path="config.py",
                line_number=1,
                fingerprint="common"
            ),

            ScanFinding(
                scan_id=new_scan.id,
                finding_type="GitHub Token",
                severity="HIGH",
                file_path="app.py",
                line_number=5,
                fingerprint="new"
            )

        ])

        db.commit()

        old_id = old_scan.id
        new_id = new_scan.id

    finally:
        db.close()

    response = test_client.get(
        f"/api/compare/{old_id}/{new_id}"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["new_findings"] == 1
    assert data["resolved_findings"] == 1
    assert data["remaining_findings"] == 1

    assert data["security_score_change"] == 3

    assert len(data["details"]["new"]) == 1
    assert len(data["details"]["resolved"]) == 1
    assert len(data["details"]["remaining"]) == 1

