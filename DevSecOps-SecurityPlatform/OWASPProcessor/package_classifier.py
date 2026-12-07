"""
package_classifier.py

Enterprise Package Classification

Classifies Dependency-Check components as:

    ThirdParty
    Internal

Used to reduce false positives for internally
developed assemblies.
"""
import json
from pathlib import Path

# -------------------------------------------------------
# Internal Namespaces
# -------------------------------------------------------

INTERNAL_PREFIXES = (
    "Saras.",
    "SarasGo.",
    "HDC.",
    "VTCT.",
    "MOE.",
    "Excel.",
    "ExcelAssess.",
    "EnhanzED.",
    "Enabled.",
    "Course",
    "Item",
    "TestPlayer",
)

# -------------------------------------------------------
# Known Internal Vendors
# -------------------------------------------------------

KNOWN_INTERNAL_VENDORS = {
    "saras",
    "sarasgo",
    "excelsoft",
    "excelassess",
    "hdc",
    "vtct",
    "moe",
    "enhanzed",
    "enabled",
}

# -------------------------------------------------------
# Known External Vendors
# -------------------------------------------------------

KNOWN_EXTERNAL_VENDORS = {
    "microsoft",
    "apache",
    "oracle",
    "google",
    "vmware",
    "redhat",
    "eclipse",
    "mozilla",
    "amazon",
    "hashicorp",
    "elastic",
    "jetbrains",
    "github",
    "docker",
    "node",
    "npm",
    "nuget",
}

# -------------------------------------------------------
# Package Managers
# -------------------------------------------------------

KNOWN_PACKAGE_MANAGERS = {
    "nuget",
    "npm",
    "maven",
    "pip",
    "composer",
    "gem",
    "go",
}

# -------------------------------------------------------
# Internal Repository Path Keywords
# -------------------------------------------------------

INTERNAL_PATH_KEYWORDS = (
    "\\dependencies\\saras",
    "\\dependencies\\excelassess",
    "\\dependencies\\enabled",
    "\\dependencies\\enhanzed",
    "\\dependencies\\hdc",
    "\\dependencies\\vtct",
    "\\dependencies\\moe",
)


# -------------------------------------------------------
# Internal Package Configuration
# -------------------------------------------------------

CONFIG_FILE = Path(__file__).parent / "internal_packages.json"

KNOWN_INTERNAL_PACKAGES = set()

try:

    if CONFIG_FILE.exists():

        with open(CONFIG_FILE, "r", encoding="utf-8") as f:

            config = json.load(f)

            KNOWN_INTERNAL_PACKAGES = {
                pkg.strip().lower()
                for pkg in config.get("packages", [])
                if pkg and pkg.strip()
            }

    else:

        print(f"Warning: {CONFIG_FILE} not found.")

except Exception as ex:

    print(f"Unable to load internal_packages.json: {ex}")
    
    
def _is_known_internal_package(name: str) -> bool:

    if not name:
        return False

    return name.lower().strip() in KNOWN_INTERNAL_PACKAGES

# -------------------------------------------------------
# Helpers
# -------------------------------------------------------

def _starts_with_internal_prefix(name: str) -> bool:

    if not name:
        return False

    name = name.strip()

    return any(
        name.startswith(prefix)
        for prefix in INTERNAL_PREFIXES
    )


# -------------------------------------------------------
# Classifier
# -------------------------------------------------------

def classify_package(
    package_name: str,
    package_manager: str = "",
    vendor: str = "",
    product: str = "",
    package_path: str = "",
    purl: str = ""
):
    """
    Returns:

    {
        package_type,
        vendor,
        product,
        is_internal,
        false_positive,
        reason
    }
    """

    package_name = (package_name or "").strip()
    package_manager = (package_manager or "").lower().strip()
    vendor = (vendor or "").lower().strip()
    product = (product or "").strip()
    package_path = (package_path or "").lower()
    purl = (purl or "").lower()
    
    # =====================================================
    # Rule 0 - Known Internal Package
    # =====================================================
    
    if _is_known_internal_package(package_name):
    
        return {
            "package_type": "Internal",
            "vendor": vendor,
            "product": product,
            "is_internal": True,
            "false_positive": True,
            "reason": "Known Internal Package"
        }

    # =====================================================
    # Rule 1 - Internal Vendor
    # =====================================================

    for known_vendor in KNOWN_INTERNAL_VENDORS:

        if known_vendor in vendor:

            return {
                "package_type": "Internal",
                "vendor": vendor,
                "product": product,
                "is_internal": True,
                "false_positive": True,
                "reason": "Internal Vendor"
            }

    # =====================================================
    # Rule 2 - Internal Namespace
    # =====================================================

    if _starts_with_internal_prefix(package_name):

        return {
            "package_type": "Internal",
            "vendor": vendor,
            "product": product,
            "is_internal": True,
            "false_positive": True,
            "reason": "Internal Namespace"
        }

    # =====================================================
    # Rule 3 - Internal Repository Path
    # =====================================================

    if package_path:

        lower_path = package_path.lower()

        for keyword in INTERNAL_PATH_KEYWORDS:

            if keyword in lower_path:

                return {
                    "package_type": "Internal",
                    "vendor": vendor,
                    "product": product,
                    "is_internal": True,
                    "false_positive": True,
                    "reason": "Repository Dependency"
                }

    # =====================================================
    # Rule 4 - Package URL (PURL)
    # =====================================================

    if purl.startswith("pkg:"):

        return {
            "package_type": "ThirdParty",
            "vendor": vendor,
            "product": product,
            "is_internal": False,
            "false_positive": False,
            "reason": "Package URL"
        }

    # =====================================================
    # Rule 5 - Package Manager
    # =====================================================

    if package_manager in KNOWN_PACKAGE_MANAGERS:

        return {
            "package_type": "ThirdParty",
            "vendor": vendor,
            "product": product,
            "is_internal": False,
            "false_positive": False,
            "reason": "Package Manager"
        }

    # =====================================================
    # Rule 6 - External Vendor
    # =====================================================

    for known_vendor in KNOWN_EXTERNAL_VENDORS:

        if known_vendor in vendor:

            return {
                "package_type": "ThirdParty",
                "vendor": vendor,
                "product": product,
                "is_internal": False,
                "false_positive": False,
                "reason": "Vendor"
            }

    # =====================================================
    # Rule 7 - Default
    # =====================================================

    return {
        "package_type": "ThirdParty",
        "vendor": vendor,
        "product": product,
        "is_internal": False,
        "false_positive": False,
        "reason": "Default"
    }