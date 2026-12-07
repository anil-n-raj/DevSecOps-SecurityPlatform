from postgres import SessionLocal
from sqlalchemy import text

from ai_semgrep_service import get_semgrep_ai_analysis

db = SessionLocal()

try:

    missing_rules = db.execute(
        text("""
            SELECT DISTINCT
                f.rule_id,
                f.severity,
                f.message
            FROM findings f
            LEFT JOIN ai_semgrep_cache c
                ON f.rule_id = c.rule_id
            WHERE c.rule_id IS NULL
        """)
    ).fetchall()

    print(f"Found {len(missing_rules)} rules to process")

    for row in missing_rules:

        print(f"Processing: {row.rule_id}")

        try:

            get_semgrep_ai_analysis(
                db,
                row.rule_id,
                row.severity,
                row.message
            )

            print("SUCCESS")

        except Exception as ex:

            print(f"FAILED: {ex}")

    print("Backfill completed")

finally:

    db.close()