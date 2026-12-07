from sqlalchemy import text
from ai_client import generate_remediation


def get_ai_analysis(
    db,
    cve,
    severity,
    description,
    package_name,
    package_version
):

    existing = db.execute(
        text("""
            SELECT
                business_impact,
                technical_risk,
                remediation,
                upgrade_guidance
            FROM ai_remediation_cache
            WHERE cve=:cve
        """),
        {
            "cve": cve
        }
    ).fetchone()

    if existing:

        return {
            "business_impact": existing.business_impact,
            "technical_risk": existing.technical_risk,
            "remediation": existing.remediation,
            "upgrade_guidance": existing.upgrade_guidance
        }

    ai_result = generate_remediation(
        cve,
        severity,
        description,
        package_name,
        package_version
    )

    if not ai_result:

        return None

    db.execute(
    text("""
        INSERT INTO ai_remediation_cache
        (
            cve,
            severity,
            business_impact,
            technical_risk,
            remediation,
            upgrade_guidance
        )
        VALUES
        (
            :cve,
            :severity,
            :business_impact,
            :technical_risk,
            :remediation,
            :upgrade_guidance
        )
        ON CONFLICT (cve)
        DO NOTHING
    """),
    {
        "cve": cve,
        "severity": severity,
        "business_impact": ai_result.get("business_impact"),
        "technical_risk": ai_result.get("technical_risk"),
        "remediation": ai_result.get("remediation"),
        "upgrade_guidance": ai_result.get("upgrade_guidance")
    }
    )
    
    db.commit()
    
    print(f"AI CACHE SAVED: {cve}")
    
    return ai_result