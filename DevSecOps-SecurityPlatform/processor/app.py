import sys

sys.path.insert(
    0,
    r".\common"
)

from report_service import ReportService
from datetime import datetime

from fastapi import FastAPI
from pydantic import BaseModel
from sqlalchemy import text

from parser import load_semgrep_report
from lifecycle import process_findings
from postgres import SessionLocal



app = FastAPI()


# =====================================================
# MODELS
# =====================================================

class ScanRequest(BaseModel):

    organization: str
    repository: str
    branch: str
    scan_mode: str
    report_file: str


class ApprovalRequest(BaseModel):

    finding_id: int
    approved_by: str


class ReportRequest(BaseModel):

    organization: str
    mail_to: list[str]
    mail_cc: list[str]


# =====================================================
# HEALTH
# =====================================================

@app.get("/")
def health():

    return {
        "status": "running"
    }


# =====================================================
# PROCESS SEMGREP REPORT
# =====================================================

@app.post("/process")
def process_scan(request: ScanRequest):

    db = SessionLocal()

    try:

        report = load_semgrep_report(
            request.report_file
        )

        process_findings(
            db,
            request.organization,
            request.repository,
            request.branch,
            report
        )

        return {
            "status": "success"
        }

    except Exception as e:

        return {
            "status": "failed",
            "error": str(e)
        }

    finally:

        db.close()


# =====================================================
# APPROVE FINDING
# =====================================================

@app.post("/finding/approve")
def approve_finding(request: ApprovalRequest):

    db = SessionLocal()

    try:

        db.execute(
            text("""
                UPDATE findings
                SET
                    approval_status = 'APPROVED',
                    approved_by = :approved_by,
                    approved_at = :approved_at
                WHERE id = :id
            """),
            {
                "id": request.finding_id,
                "approved_by": request.approved_by,
                "approved_at": datetime.utcnow()
            }
        )

        db.commit()

        return {
            "status": "success",
            "message": "Finding approved"
        }

    except Exception as e:

        return {
            "status": "failed",
            "error": str(e)
        }

    finally:

        db.close()


# =====================================================
# REJECT FINDING
# =====================================================

@app.post("/finding/reject")
def reject_finding(request: ApprovalRequest):

    db = SessionLocal()

    try:

        db.execute(
            text("""
                UPDATE findings
                SET
                    approval_status = 'REJECTED',
                    approved_by = :approved_by,
                    approved_at = :approved_at
                WHERE id = :id
            """),
            {
                "id": request.finding_id,
                "approved_by": request.approved_by,
                "approved_at": datetime.utcnow()
            }
        )

        db.commit()

        return {
            "status": "success",
            "message": "Finding rejected"
        }

    except Exception as e:

        return {
            "status": "failed",
            "error": str(e)
        }

    finally:

        db.close()


# =====================================================
# GET PENDING FINDINGS
# =====================================================

@app.get("/findings/pending")
def get_pending_findings():

    db = SessionLocal()

    try:

        rows = db.execute(
            text("""
                SELECT
                    id,
                    repository,
                    rule_id,
                    severity,
                    age_days,
                    approval_status
                FROM findings
                WHERE approval_status = 'PENDING'
                ORDER BY severity DESC
            """)
        ).fetchall()

        return [
            dict(row._mapping)
            for row in rows
        ]

    except Exception as e:

        return {
            "status": "failed",
            "error": str(e)
        }

    finally:

        db.close()


# =====================================================
# SEND SEMGREP REPORT
# =====================================================

@app.post("/send-report")
def send_report(request: ReportRequest):

    try:

        result = ReportService().send_scan_report(
            organization=request.organization,
            scan_type="semgrep",
            mail_to=request.mail_to,
            mail_cc=request.mail_cc
        )

        return result

    except Exception as ex:

        return {
            "status": "failed",
            "error": str(ex)
        }