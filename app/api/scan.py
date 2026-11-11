
import hashlib

from fastapi import APIRouter, UploadFile, File, HTTPException
from fastapi.responses import StreamingResponse

from app.services.zip_scanner import scan_zip_bytes, MAX_UPLOAD_SIZE
from app.core.risk_engine import calculate_risk
from app.services.pdf_report import generate_pdf_report

from app.db.database import SessionLocal
from app.db.models import ScanHistory, ScanFinding

router = APIRouter()


def generate_fingerprint(finding):
    identity = "|".join([
        finding["file"],
        finding["type"],
        finding["preview"]
    ])

    return hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()


@router.post("/scan")
async def scan_repository(file: UploadFile = File(...)):

    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=400,
            detail="Please upload a ZIP file"
        )

    zip_data = await file.read(MAX_UPLOAD_SIZE + 1)

    if len(zip_data) > MAX_UPLOAD_SIZE:
        raise HTTPException(
            status_code=413,
            detail="ZIP file exceeds 10 MB limit"
        )

    db = None

    try:
        result = scan_zip_bytes(zip_data)

        risk = calculate_risk(result["findings"])
        result.update(risk)

        db = SessionLocal()

        history = ScanHistory(
            scanned_files=result["scanned_files"],
            total_findings=result["total_findings"],
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            status="COMPLETED"
        )

        db.add(history)
        db.flush()

        for finding in result["findings"]:
            stored_finding = ScanFinding(
                scan_id=history.id,
                finding_type=finding["type"],
                severity=finding["severity"],
                file_path=finding["file"],
                line_number=finding["line"],
                fingerprint=generate_fingerprint(finding)
            )

            db.add(stored_finding)

        db.commit()

        result["scan_id"] = history.id

        return result

    except ValueError as error:
        if db:
            db.rollback()

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        if db:
            db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Repository scan failed"
        )

    finally:
        if db:
            db.close()

        await file.close()


@router.post("/report/pdf")
async def download_pdf_report(scan_data: dict):

    try:
        pdf_buffer = generate_pdf_report(scan_data)

        return StreamingResponse(
            pdf_buffer,
            media_type="application/pdf",
            headers={
                "Content-Disposition":
                'attachment; filename="secretsweep-report.pdf"'
            }
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Could not generate PDF report"
        )
