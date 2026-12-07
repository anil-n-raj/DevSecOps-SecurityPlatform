from datetime import datetime
from ai_semgrep_service import get_semgrep_ai_analysis
from sqlalchemy import text
from fingerprint import generate_fingerprint


def process_findings(
    db,
    organization,
    repository,
    branch,
    report
):

    results = report.get("results", [])

    current_fingerprints = []

    now = datetime.utcnow()

    # =====================================================
    # PROCESS CURRENT FINDINGS
    # =====================================================

    for finding in results:

        rule_id = finding.get("check_id", "")

        file_path = finding.get("path", "")

        line_number = (
            finding.get("start", {})
            .get("line", 0)
        )

        message = (
            finding.get("extra", {})
            .get("message", "")
        )

        severity = (
            finding.get("extra", {})
            .get("severity", "INFO")
        )

        
        ai_result = get_semgrep_ai_analysis(
            db,
            rule_id,
            severity,
            message
        )
        
        ai_business_impact = None
        ai_technical_risk = None
        ai_remediation = None
        ai_secure_example = None
        
        if ai_result:
        
            ai_business_impact = (
                ai_result.get(
                    "business_impact"
                )
            )
        
            ai_technical_risk = (
                ai_result.get(
                    "technical_risk"
                )
            )
        
            ai_remediation = (
                ai_result.get(
                    "remediation"
                )
            )
        
            ai_secure_example = (
                ai_result.get(
                    "secure_code_example"
                )
            )
        
        code_snippet = (
            finding.get("extra", {})
            .get("lines", "")
        )

        fingerprint = generate_fingerprint(
            rule_id,
            file_path,
            line_number,
            code_snippet
        )

        current_fingerprints.append(
            fingerprint
        )

        existing = db.execute(
            text("""
                SELECT
                    id,
                    first_seen
                FROM findings
                WHERE fingerprint = :fingerprint
            """),
            {
                "fingerprint": fingerprint
            }
        ).fetchone()

        if existing:

            age_days = (
                now - existing.first_seen
            ).days

            db.execute(
                text("""
                    UPDATE findings
                    SET
                        last_seen = :last_seen,
                        age_days = :age_days,
                        ai_business_impact = :ai_business_impact,
                        ai_technical_risk = :ai_technical_risk,
                        ai_remediation = :ai_remediation,
                        ai_secure_example = :ai_secure_example,
                        ai_generated_at = :ai_generated_at,
                        status = 'OPEN',
                        closed_date = NULL
                    WHERE fingerprint = :fingerprint
                """),
                {
                    "last_seen": now,
                    "age_days": age_days,
                    
                    "ai_business_impact": ai_business_impact,
                    "ai_technical_risk": ai_technical_risk,
                    "ai_remediation": ai_remediation,
                    "ai_secure_example": ai_secure_example,
                    "ai_generated_at": now,
    
                    "fingerprint": fingerprint
                }
            )

        else:

            db.execute(
                text("""
                    INSERT INTO findings
                    (
                        fingerprint,
                        organization,
                        repository,
                        branch,
                        rule_id,
                        severity,
                        file_path,
                        line_number,
                        message,
                        code_snippet,
                        ai_business_impact,
                        ai_technical_risk,
                        ai_remediation,
                        ai_secure_example,
                        ai_generated_at,
                        status,
                        first_seen,
                        last_seen,
                        age_days
                    )
                    VALUES
                    (
                        :fingerprint,
                        :organization,
                        :repository,
                        :branch,
                        :rule_id,
                        :severity,
                        :file_path,
                        :line_number,
                        :message,
                        :code_snippet,
                        :ai_business_impact,
                        :ai_technical_risk,
                        :ai_remediation,
                        :ai_secure_example,
                        :ai_generated_at,
                        'OPEN',
                        :first_seen,
                        :last_seen,
                        0
                    )
                """),
                {
                    "fingerprint": fingerprint,
                    "organization": organization,
                    "repository": repository,
                    "branch": branch,
                    "rule_id": rule_id,
                    "severity": severity,
                    "file_path": file_path,
                    "line_number": line_number,
                    "message": message,
                    "code_snippet": code_snippet,
                    "ai_business_impact": ai_business_impact,
                    "ai_technical_risk": ai_technical_risk,
                    "ai_remediation": ai_remediation,
                    "ai_secure_example": ai_secure_example,
                    "ai_generated_at": now,
                    "first_seen": now,
                    "last_seen": now
                }
            )

    # =====================================================
    # CLOSE REMOVED FINDINGS
    # =====================================================

    existing_findings = db.execute(
        text("""
            SELECT
                id,
                fingerprint
            FROM findings
            WHERE
                organization = :organization
                AND repository = :repository
                AND branch = :branch
                AND status = 'OPEN'
        """),
        {
            "organization": organization,
            "repository": repository,
            "branch": branch
        }
    ).fetchall()

    for finding in existing_findings:

        if finding.fingerprint not in current_fingerprints:

            db.execute(
                text("""
                    UPDATE findings
                    SET
                        status = 'CLOSED',
                        closed_date = :closed_date
                    WHERE id = :id
                """),
                {
                    "closed_date": now,
                    "id": finding.id
                }
            )

    db.commit()
    
