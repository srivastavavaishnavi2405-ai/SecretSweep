
import io
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.db.database import Base
from app.api import scan as scan_api
from app.db.models import ScanFinding, ScanHistory


@pytest.fixture
def test_client(tmp_path, monkeypatch):

    database_path = tmp_path / "test_secretsweep.db"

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
        scan_api,
        "SessionLocal",
        TestSessionLocal
    )

    with TestClient(app) as client:
        yield client

    test_engine.dispose()


def create_test_zip():

    zip_buffer = io.BytesIO()

    with zipfile.ZipFile(zip_buffer, "w") as archive:

        archive.writestr(
            "config.py",
            'aws_key = "AKIA1234567890ABCDEF"\n'
            'password = "testpassword123"\n'
        )

    zip_buffer.seek(0)

    return zip_buffer


def test_successful_repository_scan(test_client):

    zip_file = create_test_zip()

    response = test_client.post(
        "/api/scan",
        files={
            "file": (
                "sample.zip",
                zip_file,
                "application/zip"
            )
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["scan_id"] > 0
    assert data["total_findings"] == 2
    assert data["risk_score"] > 0


def test_scan_findings_saved_in_database(test_client):

    zip_file = create_test_zip()

    response = test_client.post(
        "/api/scan",
        files={
            "file": (
                "sample.zip",
                zip_file,
                "application/zip"
            )
        }
    )

    assert response.status_code == 200

    scan_id = response.json()["scan_id"]

    db = scan_api.SessionLocal()

    try:
        history = db.query(ScanHistory).filter(
            ScanHistory.id == scan_id
        ).first()

        findings = db.query(ScanFinding).filter(
            ScanFinding.scan_id == scan_id
        ).all()

        assert history is not None
        assert len(findings) == 2

    finally:
        db.close()


def test_reject_non_zip_file(test_client):

    response = test_client.post(
        "/api/scan",
        files={
            "file": (
                "sample.txt",
                b"print('Hello')",
                "text/plain"
            )
        }
    )

    assert response.status_code == 400
