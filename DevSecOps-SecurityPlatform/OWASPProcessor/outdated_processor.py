from sqlalchemy import text
from datetime import datetime, date
from outdated_library_ai import generate_outdated_recommendation
import hashlib

from package_classifier import classify_package


# =========================================================
# PRODUCT IDENTIFICATION
# =========================================================

def identify_product(
    package_name,
    package_manager
):

    package_name = (
        package_name or ""
    ).lower().strip()

    package_manager = (
        package_manager or ""
    ).lower().strip()


    # -----------------------------------------------------
    # Angular
    # -----------------------------------------------------

    if package_name.startswith("@angular"):

        return "angular"


    # -----------------------------------------------------
    # Microsoft.Data.SqlClient
    #
    # IMPORTANT:
    # This is a NuGet package but it has its own lifecycle.
    # It must NOT be treated as .NET runtime lifecycle.
    # -----------------------------------------------------

    if package_name == "microsoft.data.sqlclient":

        return "microsoft.data.sqlclient"


    # -----------------------------------------------------
    # NPM
    # -----------------------------------------------------

    if package_manager == "npm":

        return "nodejs"


    # -----------------------------------------------------
    # Existing NuGet fallback
    #
    # Keep existing behaviour for now so we don't
    # unintentionally change other existing reports.
    # -----------------------------------------------------

    if package_manager == "nuget":
        return "dotnet"


    return None


# =========================================================
# EOL CYCLE
# =========================================================

def get_eol_cycle(
    product,
    version
):

    if not product or not version:

        return None

    version = (
        version.strip()
    )

    parts = version.split(".")


    # -----------------------------------------------------
    # Microsoft.Data.SqlClient
    #
    # 6.1.0 -> 6.1
    # 6.1.1 -> 6.1
    # 6.1.6 -> 6.1
    #
    # Microsoft lifecycle is maintained at 6.1 level.
    # -----------------------------------------------------

    if product == "microsoft.data.sqlclient":

        if len(parts) >= 2:

            return (
                f"{parts[0]}."
                f"{parts[1]}"
            )

        return parts[0]


    # -----------------------------------------------------
    # Existing behaviour for dotnet/angular/nodejs
    #
    # Existing eol_catalog contains cycles such as:
    #
    # dotnet 6
    # angular 18
    # nodejs 20
    #
    # -----------------------------------------------------

    return parts[0]


# =========================================================
# EOL LOOKUP
# =========================================================

def lookup_eol(
    db,
    product,
    version
):

    if not product:

        return None


    cycle = get_eol_cycle(
        product,
        version
    )

    if not cycle:

        return None


    print("")
    print("=============== EOL LOOKUP ===============")
    print(f"EOL Product : {product}")
    print(f"Version     : {version}")
    print(f"EOL Cycle   : {cycle}")
    print("===========================================")


    row = db.execute(
        text(
            """
            SELECT
                eol_date,
                support_status
            FROM eol_catalog
            WHERE
                LOWER(product_name)=LOWER(:product)
                AND cycle=:cycle
            """
        ),
        {
            "product": product,
            "cycle": cycle
        }
    ).fetchone()


    if row:

        print(
            f"EOL Result  : "
            f"date={row.eol_date}, "
            f"status={row.support_status}"
        )

    else:

        print(
            "EOL Result  : NOT FOUND"
        )


    return row


# =========================================================
# PROCESS OUTDATED PACKAGES
# =========================================================

def process_outdated_packages(
    db,
    packages
):

    current_hashes = set()

    now = datetime.utcnow()


    for package in packages:

        print(
            "\n================ OUTDATED PACKAGE ================"
        )

        print(
            f"Package : {package['package_name']}"
        )

        print(
            f"Current : {package.get('current_version')}"
        )

        print(
            f"Latest  : {package.get('latest_version')}"
        )

        print(
            f"Manager : {package.get('package_manager')}"
        )

        print(
            "=================================================\n"
        )


        # =================================================
        # HASH
        # =================================================

        package_hash = hashlib.sha256(
            (
                package["organization"]
                + package["repository"]
                + package["branch"]
                + package["package_name"].lower().strip()
            ).encode()
        ).hexdigest()


        current_hashes.add(
            package_hash
        )


        # =================================================
        # PRODUCT
        # =================================================

        product = identify_product(
            package["package_name"],
            package["package_manager"]
        )


        print(
            f"EOL Product : {product}"
        )


        # =================================================
        # CLASSIFY PACKAGE
        # =================================================

        classification = classify_package(
            package_name=package["package_name"],
            package_manager=package.get(
                "package_manager",
                ""
            ),
            vendor="",
            product="",
            package_path="",
            purl=""
        )


        package_type = classification[
            "package_type"
        ]


        # =================================================
        # DETECTED IN / PACKAGE PATH
        # =================================================

        package_path_row = db.execute(
            text(
                """
                SELECT
                    STRING_AGG(
                        DISTINCT package_path,
                        CHR(10)
                    ) AS package_path
                FROM dependency_findings
                WHERE
                    organization=:organization
                    AND repository=:repository
                    AND branch=:branch
                    AND package_name=:package_name
                    AND package_path IS NOT NULL
                    AND package_path <> ''
                """
            ),
            {
                "organization":
                    package["organization"],

                "repository":
                    package["repository"],

                "branch":
                    package["branch"],

                "package_name":
                    package["package_name"]
            }
        ).fetchone()


        package_path = (
            package_path_row.package_path
            if (
                package_path_row
                and
                package_path_row.package_path
            )
            else None
        )


        # =================================================
        # CURRENT VERSION
        # =================================================

        actual_current_version = (
            package.get(
                "current_version"
            )
        )

        latest_version = (
            package.get(
                "latest_version"
            )
        )


        db_current_version = (
            actual_current_version
            or "UNKNOWN"
        )


        # =================================================
        # CLOSE PACKAGE IF NO LONGER OUTDATED
        # =================================================

        if (
            actual_current_version
            and latest_version
            and actual_current_version == latest_version
        ):

            db.execute(
                text(
                    """
                    UPDATE outdated_libraries
                    SET
                        current_version=:current_version,
                        latest_version=:latest_version,
                        package_type=:package_type,
                        package_path=:package_path,
                        status='CLOSED',
                        closed_date=:closed_date,
                        last_seen=:last_seen
                    WHERE package_hash=:package_hash
                    """
                ),
                {
                    "current_version":
                        actual_current_version,

                    "latest_version":
                        latest_version,

                    "package_type":
                        package_type,

                    "package_path":
                        package_path,

                    "closed_date":
                        now,

                    "last_seen":
                        now,

                    "package_hash":
                        package_hash
                }
            )

            continue


        # =================================================
        # DEFAULT EOL VALUES
        # =================================================

        eol_date = None

        support_status = "UNKNOWN"

        eol_status = None

        days_to_eol = None


        # =================================================
        # EOL LOOKUP
        # =================================================

        if actual_current_version:

            eol_row = lookup_eol(
                db,
                product,
                actual_current_version
            )


            if eol_row:

                eol_date = (
                    eol_row.eol_date
                )
            
                support_status = (
                    eol_row.support_status
                    or "UNKNOWN"
                )
            
                if eol_date:
            
                    days_to_eol = (
                        eol_date
                        -
                        date.today()
                    ).days
            
                    if days_to_eol <= 0:
            
                        support_status = "EOL"
            
                        eol_status = "EOL"
            
                    elif days_to_eol <= 365:
            
                        support_status = "SUPPORTED"
            
                        eol_status = "NEAR_EOL"
            
                    else:
            
                        support_status = "SUPPORTED"
            
                        eol_status = "SUPPORTED"
            
                else:
            
                    # Lifecycle is supported but no EOL date is defined
                    if support_status.upper() == "SUPPORTED":
            
                        eol_status = "SUPPORTED"


        # =================================================
        # AI RECOMMENDATION
        # =================================================

        ai_result = (
            generate_outdated_recommendation(
                package["package_name"],
                actual_current_version,
                package.get("latest_version"),
                support_status
            )
        )


        # =================================================
        # EXISTING RECORD
        # =================================================

        existing = db.execute(
            text(
                """
                SELECT
                    id,
                    first_seen
                FROM outdated_libraries
                WHERE package_hash=:package_hash
                """
            ),
            {
                "package_hash":
                    package_hash
            }
        ).fetchone()


        # =================================================
        # UPDATE EXISTING
        # =================================================

        if existing:

            age_days = (
                now -
                existing.first_seen
            ).days


            db.execute(
                text(
                    """
                    UPDATE outdated_libraries
                    SET
                        current_version=:current_version,
                        latest_version=:latest_version,
                        package_type=:package_type,
                        package_path=:package_path,
                        package_manager=:package_manager,

                        eol_product=:eol_product,
                        eol_date=:eol_date,
                        days_to_eol=:days_to_eol,
                        eol_status=:eol_status,
                        support_status=:support_status,

                        ai_recommendation=:ai_recommendation,
                        owner_action=:owner_action,
                        security_impact=:security_impact,

                        last_seen=:last_seen,
                        age_days=:age_days,

                        status='OPEN',
                        closed_date=NULL

                    WHERE package_hash=:package_hash
                    """
                ),
                {
                    "current_version":
                        db_current_version,

                    "latest_version":
                        latest_version,

                    "package_type":
                        package_type,

                    "package_path":
                        package_path,

                    "package_manager":
                        package["package_manager"],

                    "eol_product":
                        product,

                    "eol_date":
                        eol_date,

                    "days_to_eol":
                        days_to_eol,

                    "eol_status":
                        eol_status,

                    "support_status":
                        support_status,

                    "ai_recommendation":
                        ai_result["recommendation"],

                    "owner_action":
                        ai_result["owner"],

                    "security_impact":
                        ai_result["risk"],

                    "last_seen":
                        now,

                    "age_days":
                        age_days,

                    "package_hash":
                        package_hash
                }
            )


        # =================================================
        # INSERT NEW
        # =================================================

        else:

            db.execute(
                text(
                    """
                    INSERT INTO outdated_libraries
                    (
                        organization,
                        repository,
                        branch,

                        package_name,
                        package_type,
                        package_path,

                        current_version,
                        latest_version,

                        package_manager,

                        eol_product,
                        eol_date,
                        days_to_eol,
                        eol_status,
                        support_status,

                        ai_recommendation,
                        owner_action,
                        security_impact,

                        package_hash,

                        status,

                        first_seen,
                        last_seen,
                        age_days
                    )

                    VALUES
                    (
                        :organization,
                        :repository,
                        :branch,

                        :package_name,
                        :package_type,
                        :package_path,

                        :current_version,
                        :latest_version,

                        :package_manager,

                        :eol_product,
                        :eol_date,
                        :days_to_eol,
                        :eol_status,
                        :support_status,

                        :ai_recommendation,
                        :owner_action,
                        :security_impact,

                        :package_hash,

                        'OPEN',

                        :first_seen,
                        :last_seen,
                        0
                    )
                    """
                ),
                {
                    "organization":
                        package["organization"],

                    "repository":
                        package["repository"],

                    "branch":
                        package["branch"],

                    "package_name":
                        package["package_name"],

                    "package_type":
                        package_type,

                    "package_path":
                        package_path,

                    "current_version":
                        db_current_version,

                    "latest_version":
                        latest_version,

                    "package_manager":
                        package["package_manager"],

                    "eol_product":
                        product,

                    "eol_date":
                        eol_date,

                    "days_to_eol":
                        days_to_eol,

                    "eol_status":
                        eol_status,

                    "support_status":
                        support_status,

                    "ai_recommendation":
                        ai_result["recommendation"],

                    "owner_action":
                        ai_result["owner"],

                    "security_impact":
                        ai_result["risk"],

                    "package_hash":
                        package_hash,

                    "first_seen":
                        now,

                    "last_seen":
                        now
                }
            )


    # =====================================================
    # CLOSE RESOLVED OUTDATED PACKAGES
    # =====================================================

    repositories = {
        (
            p["organization"],
            p["repository"],
            p["branch"]
        )
        for p in packages
    }


    for organization, repository, branch in repositories:

        existing_packages = db.execute(
            text(
                """
                SELECT
                    id,
                    package_hash
                FROM outdated_libraries
                WHERE
                    organization=:organization
                    AND repository=:repository
                    AND branch=:branch
                    AND status='OPEN'
                """
            ),
            {
                "organization":
                    organization,

                "repository":
                    repository,

                "branch":
                    branch
            }
        ).fetchall()


        for row in existing_packages:

            if row.package_hash not in current_hashes:

                db.execute(
                    text(
                        """
                        UPDATE outdated_libraries
                        SET
                            status='CLOSED',
                            closed_date=:closed_date
                        WHERE id=:id
                        """
                    ),
                    {
                        "closed_date":
                            now,

                        "id":
                            row.id
                    }
                )


    # =====================================================
    # COMMIT
    # =====================================================

    db.commit()