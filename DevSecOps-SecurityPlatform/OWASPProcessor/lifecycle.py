import hashlib

from ai_service import get_ai_analysis
from datetime import datetime

from sqlalchemy import text
from package_classifier import classify_package
from resolvers.version_resolver import VersionResolver
from packaging.version import Version, InvalidVersion
from datetime import datetime

DEBUG_FILE = r".\logs\version_debug.txt"

def debug(msg):
    with open(DEBUG_FILE, "a", encoding="utf-8") as f:
        f.write(msg + "\n")

def validate_cve_cpe(
    package_name,
    vendor,
    product,
    purl,
    dependency,
    vuln
):
    """
    Validate whether the CPE associated with the CVE
    actually matches the detected dependency.

    Dependency-Check may store CPE information in:
      1. dependency.vulnerabilityIds
      2. vulnerability.vulnerableSoftware

    We inspect both sources.

    Returns:
        {
            "valid": bool,
            "reason": str,
            "cpe": str,
            "cpe_vendor": str,
            "cpe_product": str,
            "confidence": str,
            "software": dict
        }
    """

    package_name = (
        package_name or ""
    ).strip().lower()

    vendor = (
        vendor or ""
    ).strip().lower()

    product = (
        product or ""
    ).strip().lower()

    purl = (
        purl or ""
    ).strip().lower()

    # ==========================================
    # Collect all CPE candidates
    # ==========================================

    cpe_candidates = []

    # ------------------------------------------
    # 1. Dependency-level vulnerabilityIds
    # ------------------------------------------

    vulnerability_ids = dependency.get(
        "vulnerabilityIds",
        []
    )

    for item in vulnerability_ids:

        cpe = (
            item.get("id", "")
            or ""
        ).strip()

        if cpe.lower().startswith("cpe:"):

            cpe_candidates.append({
                "cpe": cpe,
                "confidence": (
                    item.get("confidence", "")
                    or ""
                ).upper(),
                "software": None,
                "source": "vulnerabilityIds"
            })

    # ------------------------------------------
    # 2. CVE-level vulnerableSoftware
    # ------------------------------------------

    vulnerable_software = vuln.get(
        "vulnerableSoftware",
        []
    )

    for software_entry in vulnerable_software:

        software = software_entry.get(
            "software",
            {}
        )

        cpe = (
            software.get("cpe23Uri", "")
            or software.get("cpe22Uri", "")
            or ""
        ).strip()

        if cpe:

            cpe_candidates.append({
                "cpe": cpe,
                "confidence": "",
                "software": software,
                "source": "vulnerableSoftware"
            })

    # ==========================================
    # No CPE available
    # ==========================================

    if not cpe_candidates:

        return {
            "valid": False,
            "reason": (
                "No CPE mapping available in "
                "Dependency-Check report"
            ),
            "cpe": "",
            "cpe_vendor": "",
            "cpe_product": "",
            "confidence": "",
            "software": None
        }

    first_cpe = None
    mismatch_details = []

    # ==========================================
    # Evaluate every CPE
    # ==========================================

    for candidate in cpe_candidates:

        cpe = candidate["cpe"]
        confidence = candidate["confidence"]
        software = candidate["software"]

        parts = cpe.lower().split(":")

        if len(parts) < 5:
            continue

        cpe_vendor = parts[3]
        cpe_product = parts[4]

        if first_cpe is None:

            first_cpe = {
                "cpe": cpe,
                "vendor": cpe_vendor,
                "product": cpe_product,
                "confidence": confidence,
                "software": software
            }

        # ======================================
        # Normalize
        # ======================================

        normalized_cpe_vendor = (
            cpe_vendor
            .replace("_", " ")
            .replace("-", " ")
            .replace(".", " ")
            .strip()
        )

        normalized_cpe_product = (
            cpe_product
            .replace("_", " ")
            .replace("-", " ")
            .replace(".", " ")
            .strip()
        )

        normalized_vendor = (
            vendor
            .replace("_", " ")
            .replace("-", " ")
            .replace(".", " ")
            .strip()
        )

        normalized_product = (
            product
            .replace("_", " ")
            .replace("-", " ")
            .replace(".", " ")
            .strip()
        )

        normalized_package = (
            package_name
            .replace("_", " ")
            .replace("-", " ")
            .replace(".", " ")
            .strip()
        )

        # ======================================
        # Vendor match
        # ======================================

        vendor_match = False

        if normalized_vendor and normalized_cpe_vendor:

            vendor_match = (
                normalized_vendor == normalized_cpe_vendor
                or
                normalized_vendor in normalized_cpe_vendor
                or
                normalized_cpe_vendor in normalized_vendor
            )

        # ======================================
        # Product match
        # ======================================

        product_match = False

        if normalized_product and normalized_cpe_product:

            product_match = (
                normalized_product == normalized_cpe_product
                or
                normalized_product in normalized_cpe_product
                or
                normalized_cpe_product in normalized_product
            )

        # ======================================
        # Package match
        # ======================================

        package_match = False

        if normalized_package:

            package_match = (
                normalized_package in
                normalized_cpe_product
                or
                normalized_cpe_product in
                normalized_package
            )

        # ======================================
        # Strong valid match
        # ======================================

        if (
            vendor_match
            and
            (
                product_match
                or
                package_match
            )
        ):

            return {
                "valid": True,
                "reason": (
                    "CPE vendor/product matches "
                    "detected package"
                ),
                "cpe": cpe,
                "cpe_vendor": cpe_vendor,
                "cpe_product": cpe_product,
                "confidence": confidence,
                "software": software
            }

        # ======================================
        # No vendor evidence
        # ======================================

        if (
            not vendor
            and
            (
                product_match
                or
                package_match
            )
        ):

            return {
                "valid": True,
                "reason": (
                    "CPE product matches detected "
                    "package; vendor evidence unavailable"
                ),
                "cpe": cpe,
                "cpe_vendor": cpe_vendor,
                "cpe_product": cpe_product,
                "confidence": confidence,
                "software": software
            }

        # ======================================
        # Mismatch
        # ======================================

        if vendor and not vendor_match:

            mismatch_details.append(
                "CPE vendor mismatch: "
                f"package vendor='{vendor}', "
                f"CPE vendor='{cpe_vendor}', "
                f"confidence='{confidence}'"
            )

        elif vendor_match and not product_match:

            mismatch_details.append(
                "CPE product mismatch: "
                f"package product='{product}', "
                f"CPE product='{cpe_product}', "
                f"confidence='{confidence}'"
            )

    # ==========================================
    # No CPE matched
    # ==========================================

    if first_cpe:

        reason = (
            mismatch_details[0]
            if mismatch_details
            else "No matching CPE found"
        )

        return {
            "valid": False,
            "reason": reason,
            "cpe": first_cpe["cpe"],
            "cpe_vendor": first_cpe["vendor"],
            "cpe_product": first_cpe["product"],
            "confidence": first_cpe["confidence"],
            "software": first_cpe["software"]
        }

    return {
        "valid": False,
        "reason": "CPE entries could not be parsed",
        "cpe": "",
        "cpe_vendor": "",
        "cpe_product": "",
        "confidence": "",
        "software": None
    }
    
def process_dependency_findings(
    db,
    organization,
    repository,
    branch,
    report
):

    current_hashes = set()

    now = datetime.utcnow()
    resolver = VersionResolver()

    dependencies = report.get(
        "dependencies",
        []
    )

    for dependency in dependencies:

        vulnerabilities = dependency.get(
            "vulnerabilities",
            []
        )

        if not vulnerabilities:

            continue

        dependency_name = dependency.get(
            "fileName",
            ""
        )

        package_path = dependency.get(
            "filePath",
            ""
        )

        # ==========================================
        # PACKAGE INFORMATION
        # ==========================================
        
        package_name = dependency_name
        package_version = ""
        vendor = ""
        product = ""
        
        
        package_manager = ""
        purl = ""
        
        packages = dependency.get("packages", [])
        
        if packages:
        
            first_package = packages[0]
        
            # Package URL (PURL)
            purl = first_package.get("id", "")
        
            # Extract package manager from PURL
            # Example:
            # pkg:nuget/Newtonsoft.Json@13.0.3  -> nuget
            # pkg:npm/lodash@4.17.21            -> npm
        
            if purl.startswith("pkg:"):
        
                try:
        
                    package_manager = (
                        purl.split(":", 1)[1]
                            .split("/", 1)[0]
                            .lower()
                    )
        
                except Exception:
        
                    package_manager = ""
                    
        evidence = dependency.get(
            "evidenceCollected",
            {}
        )
        
        vendor_evidence = evidence.get(
            "vendorEvidence",
            []
        )
        
        if vendor_evidence:
            vendor = vendor_evidence[0].get(
                "value",
                ""
            )
        
        product_evidence = evidence.get(
            "productEvidence",
            []
        )
        
        if product_evidence:
            product = product_evidence[0].get(
                "value",
                ""
            )
        
        packages = dependency.get("packages", [])
        
        if packages:
        
            package_id = packages[0].get("id", "")
        
            if package_id:
        
                package_name = package_id

                if "/" in package_name:
                
                    package_name = (
                        package_name.split("/")[-1]
                    )
                
                if "@" in package_name:
                
                    package_name = (
                        package_name.split("@")[0]
                    )
        
                if "@" in package_id:
        
                    package_version = (
                        package_id.split("@")[-1]
                    )
                    #package_version = source_versions.get(
                    #    package_name,
                    #    package_version
                    #)
        
        # Safety fallback
        
        if not package_name or not package_name.strip():
        
            package_name = dependency_name
            
        # Normalize package name
        package_name = package_name.strip()

        if package_name.lower().endswith(".dll"):
            package_name = package_name[:-4]
        
        
        print("=" * 80)
        print(f"Package Name   : {package_name}")
        print(f"Dependency Name: {dependency_name}")
        print(f"Vendor         : {vendor}")
        print(f"Product        : {product}")
        print(f"Package Path   : {package_path}")
        print(f"PURL           : {purl}")
        print("=" * 80)

        classification = classify_package(
            package_name=package_name,
            package_manager=package_manager,
            vendor=vendor,
            product=product,
            package_path=package_path,
            purl=purl
        )
        print(f"Classification : {classification}")
        
        package_type = classification["package_type"]
        package_vendor = classification["vendor"]
        package_product = classification["product"]
        false_positive = classification["false_positive"]
        false_positive_reason = classification["reason"]
        
        
        # ==========================================
        # FALLBACK VERSION EXTRACTION
        # ==========================================

        if not package_version:

            version_evidence = (
                dependency
                .get(
                    "evidenceCollected",
                    {}
                )
                .get(
                    "versionEvidence",
                    []
                )
            )

            if version_evidence:

                package_version = (
                    version_evidence[0]
                    .get(
                        "value",
                        ""
                    )
                )


        # ==========================================
        # PROCESS CVEs
        # ==========================================

        for vuln in vulnerabilities:

            cve = vuln.get(
                "name",
                ""
            )
            
            # ==========================================
            # CVE / CPE VALIDATION
            # ==========================================
            print("=" * 100)
            print(f"CVE: {cve}")
            
            print("DEPENDENCY vulnerabilityIds:")
            
            for item in dependency.get("vulnerabilityIds", []):
            
                print(
                    f"  ID={item.get('id')} "
                    f"CONFIDENCE={item.get('confidence')}"
                )
            
            print("CVE vulnerableSoftware:")
            
            for item in vuln.get("vulnerableSoftware", []):
            
                software = item.get("software", {})
            
                print(
                    f"  CPE23={software.get('cpe23Uri')} "
                    f"END_EXCL={software.get('versionEndExcluding')} "
                    f"END_INCL={software.get('versionEndIncluding')}"
                )
            
            print("=" * 100)

            cpe_validation = validate_cve_cpe(
                package_name=package_name,
                vendor=vendor,
                product=product,
                purl=purl,
                dependency=dependency,
                vuln=vuln
            )

            print("=" * 80)
            print(f"CVE              : {cve}")
            print(f"Package          : {package_name}")
            print(f"CPE              : {cpe_validation['cpe']}")
            print(f"CPE Vendor       : {cpe_validation['cpe_vendor']}")
            print(f"CPE Product      : {cpe_validation['cpe_product']}")
            print(f"CPE Valid        : {cpe_validation['valid']}")
            print(f"CPE Reason       : {cpe_validation['reason']}")
            print("=" * 80)
            
            if not cpe_validation["valid"]:

                false_positive = True

                false_positive_reason = (
                    "Dependency-Check CPE mismatch: "
                    + cpe_validation["reason"]
                )

                status = "CLOSED"
                closed_date = now

                print(
                    f"FALSE POSITIVE: {cve} "
                    f"does not match package {package_name}"
                )

            else:

                false_positive = classification["false_positive"]
                false_positive_reason = classification["reason"]

                status = "OPEN"
                closed_date = None            
            
            

            severity = vuln.get(
                "severity",
                "UNKNOWN"
            )
            
            description = vuln.get(
                "description",
                ""
            )
            
            if cpe_validation["valid"]:
                ai_result = get_ai_analysis(
                    db,
                    cve,
                    severity,
                    description,
                    package_name,
                    package_version
                )
            else:

                ai_result = None
                
            print("================================")
            print(f"CVE: {cve}")
            print("AI RESULT:")
            print(ai_result)
            print("================================")
            
            cvss_score = None
            
            ai_business_impact = None
            ai_technical_risk = None
            ai_upgrade_guidance = None
            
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
            
                ai_upgrade_guidance = (
                    ai_result.get(
                        "upgrade_guidance"
                    )
                )
            

            if vuln.get("cvssv3"):

                cvss_score = (
                    vuln["cvssv3"]
                    .get(
                        "baseScore"
                    )
                )

            # ==========================================
            # FIXED VERSION
            # ==========================================
            
            fixed_version = None
            
            matched_software = (
                cpe_validation.get("software")
            )
            
            if matched_software:
            
                if matched_software.get(
                    "versionEndExcluding"
                ):
            
                    fixed_version = (
                        matched_software[
                            "versionEndExcluding"
                        ]
                    )
            
                elif matched_software.get(
                    "versionEndIncluding"
                ):
            
                    fixed_version = (
                        matched_software[
                            "versionEndIncluding"
                        ]
                    )
            
            print("=" * 80)
            print(f"Package          : {package_name}")
            print(f"Selected Fixed   : {fixed_version}")
            print(
                f"Matched CPE      : "
                f"{cpe_validation.get('cpe')}"
            )
            print("=" * 80)
            
            if (
                    package_type != "Internal"
                    and cpe_validation["valid"]
                ):
                try:
                    
                    print("="*80)
                    print(f"Package Name       : {package_name}")
                    print(f"Dependency Version : {package_version}")
                    print(f"Package Path       : {package_path}")
                    print(f"PURL               : {purl}")
                    print("="*80)


                    version_info = resolver.resolve(
                        package_name=package_name,
                        package_manager=package_manager,
                        installed_version=package_version,
                        dependency_check_version=fixed_version
                    )
                
                    security_fix_version = version_info["security_fix_version"]

                    recommended_version = version_info["recommended_version"]
                    
                    latest_registry_version = version_info["latest_registry_version"]
                    
                    dependency_check_valid = version_info["dependency_check_valid"]
                    
                    upgrade_type = version_info["upgrade_type"]
                    registry_source = version_info["source"]
                    fixed_version = security_fix_version
                    
                except Exception as ex:

                    print(f"Version resolver failed: {package_name} : {ex}")
                
                    security_fix_version = fixed_version
                
                    latest_registry_version = None
                
                    recommended_version = fixed_version
                
                    dependency_check_valid = (
                        security_fix_version is not None
                    )
                
                    upgrade_type = None
                
                    registry_source = (
                        "DependencyCheck"
                        if fixed_version
                        else None
                    )
            
            else:
            
                latest_registry_version = None
                recommended_version = None
                upgrade_type = None
                registry_source = None
                dependency_check_valid = False
                    
            if package_type == "Internal":

                fixed_version = None

                security_fix_version = None
            
                dependency_check_valid = False
            
                recommended_version = None
            
                latest_registry_version = None
            
                upgrade_type = None
            
                registry_source = None
             
            # ---------------------------------------------------------
            # Auto Close if already upgraded
            # ---------------------------------------------------------
            
            if not cpe_validation["valid"]:

                status = "CLOSED"
                closed_date = now

            else:

                status = "OPEN"
                closed_date = None
            
            # -----------------------------------------
            # Version used for vulnerability comparison
            # -----------------------------------------
            
            
            
            # If Dependency Check does not provide a valid
            # security fix version, fall back to the
            # latest registry version.
            comparison_version = (
                security_fix_version
                if dependency_check_valid
                else None
            )
            
            result = should_close_finding(
                package_version,
                comparison_version,
                registry_source
            )
            
            print("=" * 80)
            print("AUTO CLOSE CHECK")
            print(f"Package             : {package_name}")
            print(f"Installed Version   : [{package_version}]")
            print(f"Recommended Version : [{recommended_version}]")
            print(f"Registry Source     : [{registry_source}]")
            print(f"Should Close        : {result}")
            print("=" * 80)
            
            if result:
            
                status = "CLOSED"
                closed_date = datetime.utcnow()
            
                print(f"{package_name} already upgraded. Closing finding.")
                
            # ==========================================
            # REFERENCE URL
            # ==========================================

            reference_url = None

            references = vuln.get(
                "references",
                []
            )

            if references:

                reference_url = references[0].get(
                    "url"
                )

            # ==========================================
            # REMEDIATION
            # ==========================================
            
            remediation = None
            
            if not cpe_validation["valid"]:

                remediation = (
                    "False positive. Dependency-Check associated this CVE "
                    "with a CPE that does not match the detected package. "
                    f"CPE: {cpe_validation['cpe']}. "
                    f"Reason: {cpe_validation['reason']}"
                )
            
            elif ai_result and ai_result.get("remediation"):
            
                remediation = ai_result["remediation"]
            
            if not remediation:
            
                # ==========================================
                # REMEDIATION
                # ==========================================
                
                if package_type == "Internal":
                
                    remediation = (
                        "Internal application assembly detected. "
                        "Review third-party NuGet/npm packages referenced "
                        "by this project. "
                        "No direct upgrade of this DLL is required."
                    )
                
                elif ai_result and ai_result.get("remediation"):
                
                    remediation = ai_result["remediation"]
                
                elif recommended_version:

                    remediation = (
                        f"Upgrade package to version {recommended_version} or later"
                    )
                
                else:
                
                    remediation = (
                        "Review vendor advisory and "
                        "upgrade to latest secure version"
                    )
            
            
 
            # HASH
            # ==========================================

            finding_hash = hashlib.sha256(
                (
                    organization +
                    repository +
                    branch +
                    package_name.lower().strip() +
                    cve
                ).encode()
            ).hexdigest()

            current_hashes.add(
                finding_hash
            )

            existing = db.execute(
                text(
                    """
                    SELECT
                        id,
                        first_seen
                    FROM dependency_findings
                    WHERE finding_hash=:finding_hash
                    """
                ),
                {
                    "finding_hash": finding_hash
                }
            ).fetchone()
            
            
            print("=" * 80)
            print(f"Installed Version      : {package_version}")
            print(f"DependencyCheck Fixed  : {fixed_version}")
            print(f"Registry Latest        : {latest_registry_version}")
            print(f"Recommended            : {recommended_version}")
            print(f"Upgrade Type           : {upgrade_type}")
            print(f"Registry Source        : {registry_source}")
            print("=" * 80)


            print("================================")
            print("VALUES GOING TO DB")
            print(f"CVE: {cve}")
            print(f"Impact: {ai_business_impact}")
            print(f"Risk: {ai_technical_risk}")
            print(f"Guidance: {ai_upgrade_guidance}")
            print("================================")
            
            debug(f"""
            DB UPDATE
            Package : {package_name}
            Installed : {package_version}
            Fixed : {fixed_version}
            Latest Registry : {latest_registry_version}
            Recommended : {recommended_version}
            Registry Source : {registry_source}
            Status : {status}
            ====================================
            """)

            if existing:

                age_days = (
                    now -
                    existing.first_seen
                ).days

                db.execute(
                    text(
                        """
                        UPDATE dependency_findings
                        SET
                            last_seen = :last_seen,
                            age_days = :age_days,
                        
                            package_name=:package_name,
                            package_version=:package_version,
                            package_path = :package_path,
                            package_type=:package_type,
                            package_vendor=:package_vendor,
                            package_product=:package_product,
                            false_positive=:false_positive,
                            false_positive_reason=:false_positive_reason,
                        
                            fixed_version = :fixed_version,
                            latest_registry_version = :latest_registry_version,
                            recommended_version = :recommended_version,
                            upgrade_type = :upgrade_type,
                            registry_source = :registry_source,
                            remediation = :remediation,
                            reference_url = :reference_url,
                        
                            ai_business_impact = :ai_business_impact,
                            ai_technical_risk = :ai_technical_risk,
                            ai_upgrade_guidance = :ai_upgrade_guidance,
                            ai_generated_at = :ai_generated_at,
                        
                            status = :status,
                            closed_date = :closed_date

                        WHERE finding_hash=:finding_hash
                        """
                    ),
                    {
                        "last_seen": now,
                        "age_days": age_days,
                        
                        "package_name": package_name,
                        "package_version": package_version,
                        "package_path": package_path,
                        "package_type": package_type,
                        "package_vendor": package_vendor,
                        "package_product": package_product,
                        "false_positive": false_positive,
                        "false_positive_reason": false_positive_reason,
                    
                        "fixed_version": fixed_version,
                        "latest_registry_version": latest_registry_version,
                        "recommended_version": recommended_version,
                        "upgrade_type": upgrade_type,
                        "registry_source": registry_source,
                        "remediation": remediation,
                        "reference_url": reference_url,
                    
                        "ai_business_impact": ai_business_impact,
                        "ai_technical_risk": ai_technical_risk,
                        "ai_upgrade_guidance": ai_upgrade_guidance,
                        "ai_generated_at": now,
                        "status": status,
                        "closed_date": closed_date,
                    
                        "finding_hash": finding_hash                        
                        
                    }
                )

            else:

                db.execute(
                    text(
                        """
                        INSERT INTO dependency_findings
                        (
                            organization,
                            repository,
                            branch,

                            dependency_name,

                            package_name,
                            package_version,
                            package_path,
                            package_type,
                            package_vendor,
                            package_product,
                            false_positive,
                            false_positive_reason,

                            cve,
                            severity,
                            cvss_score,

                            fixed_version,
                            latest_registry_version,
                            recommended_version,
                            upgrade_type,
                            registry_source,
                            remediation,
                            reference_url,
                            
                            ai_business_impact,
                            ai_technical_risk,
                            ai_upgrade_guidance,
                            ai_generated_at,
                            
                            finding_hash,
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

                            :dependency_name,

                            :package_name,
                            :package_version,
                            :package_path,
                            :package_type,
                            :package_vendor,
                            :package_product,
                            :false_positive,
                            :false_positive_reason,

                            :cve,
                            :severity,
                            :cvss_score,

                            :fixed_version,
                            :latest_registry_version,
                            :recommended_version,
                            :upgrade_type,
                            :registry_source,
                            :remediation,
                            :reference_url,
                            
                            :ai_business_impact,
                            :ai_technical_risk,
                            :ai_upgrade_guidance,
                            :ai_generated_at,
                            
                            :finding_hash,
                            
                            :status,
                            
                            :first_seen,
                            :last_seen,
                            
                            
                            0
                        )
                        """
                    ),
                    {
                        "organization": organization,
                        "repository": repository,
                        "branch": branch,

                        "dependency_name": dependency_name,

                        "package_name": package_name,
                        "package_version": package_version,
                        "package_path": package_path,
                        "package_type": package_type,
                        "package_vendor": package_vendor,
                        "package_product": package_product,
                        "false_positive": false_positive,
                        "false_positive_reason": false_positive_reason,

                        "cve": cve,
                        "severity": severity,
                        "cvss_score": cvss_score,

                        "fixed_version": fixed_version,
                        "latest_registry_version": latest_registry_version,
                        "recommended_version": recommended_version,
                        "upgrade_type": upgrade_type,
                        "registry_source": registry_source,
                        "remediation": remediation,
                        "reference_url": reference_url,
                    
                        "ai_business_impact": ai_business_impact,
                        "ai_technical_risk": ai_technical_risk,
                        "ai_upgrade_guidance": ai_upgrade_guidance,
                        "ai_generated_at": now,
                        
                        "finding_hash": finding_hash,
                        "status": status,
                                               

                        "first_seen": now,
                        "last_seen": now
                    }
                )

    # ==========================================
    # CLOSE OLD FINDINGS
    # ==========================================

    existing_findings = db.execute(
        text(
            """
            SELECT
                id,
                finding_hash
            FROM dependency_findings
            WHERE
                organization=:organization
                AND repository=:repository
                AND branch=:branch
                AND status='OPEN'
            """
        ),
        {
            "organization": organization,
            "repository": repository,
            "branch": branch
        }
    ).fetchall()

    for row in existing_findings:

        if row.finding_hash not in current_hashes:

            db.execute(
                text(
                    """
                    UPDATE dependency_findings
                    SET
                        status='CLOSED',
                        closed_date=:closed_date
                    WHERE id=:id
                    """
                ),
                {
                    "closed_date": now,
                    "id": row.id
                }
            )

    db.commit()
  

def should_close_finding(
    installed_version,
    recommended_version,
    registry_source
):

    print("Inside should_close_finding()")
    print(f"Installed  : [{installed_version}]")
    print(f"Recommended: [{recommended_version}]")
    print(f"Registry   : [{registry_source}]")

    if not installed_version:
        return False

    if not recommended_version:
        return False

    #
    # Only auto-close when the recommendation
    # comes from Dependency Check (security fix).
    #
    if registry_source != "DependencyCheck":
        print("Skipping auto-close (NuGet recommendation only)")
        return False

    try:

        return (
            Version(installed_version.strip())
            >=
            Version(recommended_version.strip())
        )

    except Exception as ex:

        print(ex)

        return False