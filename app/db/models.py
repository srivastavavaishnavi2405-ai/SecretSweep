
from sqlalchemy import (
    Column,
    Integer,
    String,
    DateTime,
    ForeignKey,
    UniqueConstraint
)
from datetime import datetime, timezone

from app.db.database import Base


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)

    scanned_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc)
    )

    scanned_files = Column(Integer, default=0)
    total_findings = Column(Integer, default=0)
    risk_score = Column(Integer, default=0)
    risk_level = Column(String(20), default="SAFE")
    status = Column(String(20), default="COMPLETED")


class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id = Column(Integer, primary_key=True, index=True)

    scan_id = Column(
        Integer,
        ForeignKey("scan_history.id"),
        nullable=False,
        index=True
    )

    finding_type = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False)
    file_path = Column(String(500), nullable=False)
    line_number = Column(Integer, nullable=False)

    fingerprint = Column(String(64), nullable=False)

    __table_args__ = (
        UniqueConstraint(
            "scan_id",
            "fingerprint",
            name="unique_scan_finding"
        ),
    )
