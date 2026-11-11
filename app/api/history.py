
from fastapi import APIRouter, HTTPException

from app.db.database import SessionLocal
from app.db.models import ScanHistory, ScanFinding

router = APIRouter()


@router.get("/history")
def get_scan_history():

    db = SessionLocal()

    try:
        records = (
            db.query(ScanHistory)
            .order_by(ScanHistory.id.desc())
            .all()
        )

        return [
            {
                "id": record.id,
                "scanned_at": record.scanned_at.isoformat()
                    if record.scanned_at else None,
                "scanned_files": record.scanned_files,
                "total_findings": record.total_findings,
                "risk_score": record.risk_score,
                "risk_level": record.risk_level,
                "status": record.status
            }
            for record in records
        ]

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve scan history"
        )

    finally:
        db.close()


@router.get("/compare/{old_scan_id}/{new_scan_id}")
def compare_scans(old_scan_id: int, new_scan_id: int):

    if old_scan_id == new_scan_id:
        raise HTTPException(
            status_code=400,
            detail="Please select two different scans"
        )

    db = SessionLocal()

    try:
        old_scan = db.query(ScanHistory).filter(
            ScanHistory.id == old_scan_id
        ).first()

        new_scan = db.query(ScanHistory).filter(
            ScanHistory.id == new_scan_id
        ).first()

        if not old_scan or not new_scan:
            raise HTTPException(
                status_code=404,
                detail="One or both scans were not found"
            )

        old_findings = db.query(ScanFinding).filter(
            ScanFinding.scan_id == old_scan_id
        ).all()

        new_findings = db.query(ScanFinding).filter(
            ScanFinding.scan_id == new_scan_id
        ).all()

        old_map = {
            item.fingerprint: item for item in old_findings
        }

        new_map = {
            item.fingerprint: item for item in new_findings
        }

        old_fingerprints = set(old_map.keys())
        new_fingerprints = set(new_map.keys())

        newly_detected = [
            new_map[key] for key in new_fingerprints - old_fingerprints
        ]

        resolved = [
            old_map[key] for key in old_fingerprints - new_fingerprints
        ]

        remaining = [
            new_map[key] for key in old_fingerprints & new_fingerprints
        ]

        return {
            "old_scan_id": old_scan_id,
            "new_scan_id": new_scan_id,
            "new_findings": len(newly_detected),
            "resolved_findings": len(resolved),
            "remaining_findings": len(remaining),
            "security_score_change": (
                (100 - new_scan.risk_score)
                - (100 - old_scan.risk_score)
            ),
            "details": {
                "new": [
                    {
                        "type": item.finding_type,
                        "severity": item.severity,
                        "file": item.file_path,
                        "line": item.line_number
                    }
                    for item in newly_detected
                ],
                "resolved": [
                    {
                        "type": item.finding_type,
                        "severity": item.severity,
                        "file": item.file_path,
                        "line": item.line_number
                    }
                    for item in resolved
                ],
                "remaining": [
                    {
                        "type": item.finding_type,
                        "severity": item.severity,
                        "file": item.file_path,
                        "line": item.line_number
                    }
                    for item in remaining
                ]
            }
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Could not compare scans"
        )

    finally:
        db.close()
