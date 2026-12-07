import requests
from postgres import SessionLocal
from sqlalchemy import text


# =========================================================
# Products maintained through endoflife.date
# =========================================================

PRODUCTS = [
    "dotnet",
    "angular",
    "nodejs"
]


# =========================================================
# Microsoft.Data.SqlClient Lifecycle
#
# Source:
# Microsoft SqlClient Driver Support Lifecycle
#
# 6.1 = LTS
# End of Support = 2028-08-14
# Latest 6.1 patch = 6.1.6
#
# =========================================================

SQLCLIENT_PRODUCT = "microsoft.data.sqlclient"

SQLCLIENT_LIFECYCLE = [
    {
        "cycle": "7.0",
        "latest_version": "7.0.2",
        "eol_date": None,
        "support_status": "Supported"
    },
    {
        "cycle": "6.1",
        "latest_version": "6.1.6",
        "eol_date": "2028-08-14",
        "support_status": "Supported"
    },
    {
        "cycle": "6.0",
        "latest_version": "6.0.5",
        "eol_date": "2026-02-14",
        "support_status": "EOL"
    },
    {
        "cycle": "5.2",
        "latest_version": "5.2.3",
        "eol_date": "2025-08-28",
        "support_status": "EOL"
    },
    {
        "cycle": "5.1",
        "latest_version": "5.1.9",
        "eol_date": "2026-01-20",
        "support_status": "EOL"
    },
    {
        "cycle": "5.0",
        "latest_version": "5.0.2",
        "eol_date": "2023-07-19",
        "support_status": "EOL"
    },
    {
        "cycle": "4.1",
        "latest_version": "4.1.1",
        "eol_date": "2023-01-29",
        "support_status": "EOL"
    },
    {
        "cycle": "4.0",
        "latest_version": "4.0.6",
        "eol_date": "2024-11-19",
        "support_status": "EOL"
    },
    {
        "cycle": "3.1",
        "latest_version": "3.1.7",
        "eol_date": "2025-03-30",
        "support_status": "EOL"
    },
    {
        "cycle": "3.0",
        "latest_version": "3.0.1",
        "eol_date": "2022-05-18",
        "support_status": "EOL"
    },
    {
        "cycle": "2.1",
        "latest_version": "2.1.7",
        "eol_date": "2023-11-20",
        "support_status": "EOL"
    },
    {
        "cycle": "2.0",
        "latest_version": "2.0.1",
        "eol_date": "2021-05-19",
        "support_status": "EOL"
    },
    {
        "cycle": "1.1",
        "latest_version": "1.1.4",
        "eol_date": "2022-11-21",
        "support_status": "EOL"
    },
    {
        "cycle": "1.0",
        "latest_version": "1.0.19269.1",
        "eol_date": "2020-05-20",
        "support_status": "EOL"
    }
]


print("=================================")
print("EOL SYNC STARTED")
print("=================================")

db = SessionLocal()

try:

    # =====================================================
    # ENDofLIFE.DATE PRODUCTS
    # =====================================================

    for product in PRODUCTS:

        print("")
        print(f"Processing: {product}")

        url = f"https://endoflife.date/api/{product}.json"

        response = requests.get(
            url,
            timeout=30
        )

        response.raise_for_status()

        data = response.json()

        print(
            f"Downloaded {len(data)} records"
        )

        # -------------------------------------------------
        # Delete existing data for this product
        # -------------------------------------------------

        db.execute(
            text("""
                DELETE FROM eol_catalog
                WHERE product_name = :p
            """),
            {
                "p": product
            }
        )

        # -------------------------------------------------
        # Insert lifecycle records
        # -------------------------------------------------

        for row in data:

            eol_value = row.get("eol")

            # =============================================
            # HANDLE EOL VALUE
            # =============================================

            if isinstance(eol_value, bool):

                if eol_value is True:
                    support_status = "EOL"
                else:
                    support_status = "Supported"

                eol_value = None

            elif eol_value:

                support_status = "EOL"

            else:

                support_status = "Supported"
                eol_value = None

            print(
                f"{product} | "
                f"cycle={row.get('cycle')} | "
                f"latest={row.get('latest')} | "
                f"eol={row.get('eol')} | "
                f"status={support_status}"
            )

            db.execute(
                text("""
                    INSERT INTO eol_catalog
                    (
                        product_name,
                        cycle,
                        latest_version,
                        eol_date,
                        support_status
                    )
                    VALUES
                    (
                        :product,
                        :cycle,
                        :latest,
                        :eol,
                        :support_status
                    )
                """),
                {
                    "product": product,
                    "cycle": row.get("cycle"),
                    "latest": row.get("latest"),
                    "eol": eol_value,
                    "support_status": support_status
                }
            )

        print(
            f"{product} sync completed"
        )


    # =====================================================
    # MICROSOFT.DATA.SQLCLIENT
    # =====================================================

    print("")
    print(
        f"Processing: {SQLCLIENT_PRODUCT}"
    )

    # -----------------------------------------------------
    # Delete existing SqlClient lifecycle data
    # -----------------------------------------------------

    db.execute(
        text("""
            DELETE FROM eol_catalog
            WHERE product_name = :product
        """),
        {
            "product": SQLCLIENT_PRODUCT
        }
    )

    # -----------------------------------------------------
    # Insert Microsoft.Data.SqlClient lifecycle
    # -----------------------------------------------------

    for row in SQLCLIENT_LIFECYCLE:

        print(
            f"{SQLCLIENT_PRODUCT} | "
            f"cycle={row['cycle']} | "
            f"latest={row['latest_version']} | "
            f"eol={row['eol_date']} | "
            f"status={row['support_status']}"
        )

        db.execute(
            text("""
                INSERT INTO eol_catalog
                (
                    product_name,
                    cycle,
                    latest_version,
                    eol_date,
                    support_status
                )
                VALUES
                (
                    :product,
                    :cycle,
                    :latest,
                    :eol,
                    :support_status
                )
            """),
            {
                "product": SQLCLIENT_PRODUCT,
                "cycle": row["cycle"],
                "latest": row["latest_version"],
                "eol": row["eol_date"],
                "support_status": row["support_status"]
            }
        )

    print(
        f"{SQLCLIENT_PRODUCT} sync completed"
    )


    # =====================================================
    # COMMIT
    # =====================================================

    db.commit()

    print("")
    print("=================================")
    print("DATABASE COMMIT SUCCESSFUL")
    print("=================================")


except Exception as ex:

    db.rollback()

    print("")
    print("=================================")
    print("EOL SYNC FAILED")
    print("=================================")

    print(str(ex))

    raise


finally:

    db.close()


print("")
print("=================================")
print("EOL SYNC COMPLETED")
print("=================================")