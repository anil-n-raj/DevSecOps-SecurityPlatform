from sqlalchemy import text
from exception_ai import get_ai_recommendation


def save_scan_exception(
    db,
    exception_data
):

    ai_data = get_ai_recommendation(
        exception_data["repository"],
        exception_data["project_name"],
        exception_data["scan_status"],
        exception_data["scan_failure_reason"]
    )

    db.execute(
        text("""
            INSERT INTO dependency_scan_exceptions
            (
                organization,
                repository,
                project_name,

                scan_status,

                scan_failure_reason,

                ai_recommendation,

                owner_action,

                security_impact
            )
            VALUES
            (
                :organization,
                :repository,
                :project_name,

                :scan_status,

                :scan_failure_reason,

                :ai_recommendation,

                :owner_action,

                :security_impact
            )
        """),
        {
            "organization":
                exception_data["organization"],

            "repository":
                exception_data["repository"],

            "project_name":
                exception_data["project_name"],

            "scan_status":
                exception_data["scan_status"],

            "scan_failure_reason":
                exception_data["scan_failure_reason"],

            "ai_recommendation":
                ai_data.get("developer_action"),

            "owner_action":
                ai_data.get("owner"),

            "security_impact":
                ai_data.get("security_impact")
        }
    )

    db.commit()