from sqlalchemy import text
from ai_client import generate_semgrep_remediation


def get_semgrep_ai_analysis(
    db,
    rule_id,
    severity,
    message
):

    existing = db.execute(
        text("""
            SELECT
                business_impact,
                technical_risk,
                remediation,
                secure_code_example
            FROM ai_semgrep_cache
            WHERE rule_id = :rule_id
        """),
        {
            "rule_id": rule_id
        }
    ).fetchone()

    if existing:

        return {
            "business_impact": existing.business_impact,
            "technical_risk": existing.technical_risk,
            "remediation": existing.remediation,
            "secure_code_example": existing.secure_code_example
        }

    ai_result = generate_semgrep_remediation(
        rule_id,
        severity,
        message
    )

    if not ai_result:
        return None

    db.execute(
        text("""
            INSERT INTO ai_semgrep_cache
            (
                rule_id,
                severity,
                business_impact,
                technical_risk,
                remediation,
                secure_code_example
            )
            VALUES
            (
                :rule_id,
                :severity,
                :business_impact,
                :technical_risk,
                :remediation,
                :secure_code_example
            )
            ON CONFLICT (rule_id)
            DO NOTHING
        """),
        {
            "rule_id": rule_id,
            "severity": severity,
            "business_impact": ai_result.get("business_impact"),
            "technical_risk": ai_result.get("technical_risk"),
            "remediation": ai_result.get("remediation"),
            "secure_code_example": ai_result.get("secure_code_example")
        }
    )

    db.commit()

    return ai_result