import re


def get_major_version(version):

    if not version:
        return None

    match = re.search(r"\d+", str(version))

    if not match:
        return None

    return int(match.group())


def generate_outdated_recommendation(
    package_name,
    current_version,
    latest_version,
    support_status
):

    # ==========================================
    # VERSION NOT AVAILABLE
    # ==========================================

    if not current_version:

        return {
            "recommendation":
                "Installed version could not be determined. "
                "Verify dependency manifests and rerun the scan.",

            "owner":
                "Development Team",

            "risk":
                "Unknown dependency version may hide unsupported or vulnerable software."
        }

    # ==========================================
    # END OF LIFE
    # ==========================================

    if support_status in [
        "EOL",
        "OUT_OF_SUPPORT"
    ]:

        return {
            "recommendation":
                f"{package_name} is no longer supported. "
                "Upgrade immediately to a supported release.",

            "owner":
                "Development Team",

            "risk":
                "Unsupported software no longer receives security fixes or vendor support."
        }

    # ==========================================
    # UNKNOWN SUPPORT STATUS
    # ==========================================

    if support_status == "UNKNOWN":

        return {
            "recommendation":
                "Installed version could not be determined. "
                "Verify dependency manifests and rerun the scan.",

            "owner":
                "Development Team",

            "risk":
                "Unable to determine support status or upgrade requirements."
        }

    # ==========================================
    # LATEST VERSION MISSING
    # ==========================================

    if not latest_version:

        return {
            "recommendation":
                "Latest version information is unavailable. "
                "Review package repository and determine upgrade path.",

            "owner":
                "Development Team",

            "risk":
                "Unable to assess upgrade requirements accurately."
        }

    # ==========================================
    # VERSION GAP ANALYSIS
    # ==========================================

    try:

        current_major = get_major_version(
            current_version
        )

        latest_major = get_major_version(
            latest_version
        )

        if current_major is None or latest_major is None:

            return {
                "recommendation":
                    "Review dependency version and upgrade strategy.",

                "owner":
                    "Development Team",

                "risk":
                    "Dependency version format could not be interpreted."
            }

        major_gap = (
            latest_major -
            current_major
        )

        # --------------------------------------
        # LARGE VERSION GAP
        # --------------------------------------

        if major_gap >= 2:

            return {
                "recommendation":
                    f"{package_name} is significantly behind the latest release. "
                    "Review release notes and perform a phased upgrade after validating breaking changes.",

                "owner":
                    "Development Team",

                    "risk":
                    "Large version gaps increase security, stability, and compatibility risks."
            }

        # --------------------------------------
        # SINGLE MAJOR VERSION BEHIND
        # --------------------------------------

        if major_gap == 1:

            return {
                "recommendation":
                    f"Upgrade {package_name} from "
                    f"{current_version} to {latest_version}. "
                    "Review release notes for potential breaking changes.",

                "owner":
                    "Development Team",

                "risk":
                    "Running an older major version may expose known defects and security issues."
            }

        # --------------------------------------
        # MINOR/PATCH UPGRADE
        # --------------------------------------

        return {
            "recommendation":
                f"Upgrade {package_name} from "
                f"{current_version} to {latest_version} "
                "to receive maintenance updates and bug fixes.",

            "owner":
                "Development Team",

            "risk":
                "Outdated dependencies may contain resolved defects or known vulnerabilities."
        }

    except Exception:

        return {
            "recommendation":
                "Review dependency version and determine an appropriate upgrade strategy.",

            "owner":
                "Development Team",

            "risk":
                "Dependency maintenance status could not be assessed."
        }