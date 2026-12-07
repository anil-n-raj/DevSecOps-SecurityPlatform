import sys
from dependency_exception_processor import save_scan_exception
from outdated_processor import process_outdated_packages
sys.path.insert(
    0,
    r".\common"
)

from report_service import ReportService


from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional
from parser import load_dependency_report
from lifecycle import process_dependency_findings
from postgres import SessionLocal



app = FastAPI()


class ScanRequest(BaseModel):

    organization: str
    repository: str
    branch: str
    report_file: str


class ReportRequest(BaseModel):

    organization: str
    mail_to: list[str]
    mail_cc: list[str]


class OutdatedPackage(BaseModel):
    organization: str
    repository: str
    branch: str
    package_name: str
    current_version: Optional[str] = None
    latest_version: Optional[str] = None
    package_manager: str
    
class ScanExceptionRequest(BaseModel):

    organization: str
    repository: str
    project_name: str
    scan_status: str
    scan_failure_reason: str
    ai_recommendation: Optional[str] = None
    owner_action: Optional[str] = None
    security_impact: Optional[str] = None
    
@app.get("/")
def health():

    return {
        "status": "running"
    }


@app.post("/process")
def process_scan(request: ScanRequest):

    db = SessionLocal()

    try:

        report = load_dependency_report(
            request.report_file
        )

        process_dependency_findings(
            db,
            request.organization,
            request.repository,
            request.branch,
            report
        )

        return {
            "status": "success"
        }

    except Exception as ex:

        return {
            "status": "failed",
            "error": str(ex)
        }

    finally:

        db.close()

@app.post("/process-outdated")
def process_outdated(
    packages: list[OutdatedPackage]
):

    db = SessionLocal()

    try:

        process_outdated_packages(
            db,
            [p.model_dump() for p in packages]
        )

        return {
            "status": "success"
        }

    except Exception as ex:

        db.rollback()

        return {
            "status": "failed",
            "error": str(ex)
        }

    finally:

        db.close()

@app.post("/send-report")
def send_report(request: ReportRequest):

    try:

        result = ReportService().send_scan_report(
            organization=request.organization,
            scan_type="owasp",
            mail_to=request.mail_to,
            mail_cc=request.mail_cc
        )

        return result

    except Exception as ex:

        return {
            "status": "failed",
            "error": str(ex)
        }
        
@app.post("/process-scan-exception")
def process_scan_exception(
    request: ScanExceptionRequest
):

    db = SessionLocal()

    try:

        save_scan_exception(
            db,
            request.dict()
        )

        return {
            "status": "success"
        }

    finally:

        db.close()