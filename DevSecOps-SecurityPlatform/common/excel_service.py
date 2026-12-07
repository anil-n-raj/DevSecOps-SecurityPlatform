from openpyxl import Workbook
from sqlalchemy import text
from postgres import SessionLocal
import json
import os

def shorten_package_path(path):

    if not path:
        return ""
    
    marker = "RepositoryCache\\"
    
    if marker in path:
    
        parts = path.split(marker, 1)[1]
    
        segments = parts.split("\\")
    
        if len(segments) > 1:
            return "\\".join(segments[1:])
    
    return path

class ExcelService:

    def generate_report(
        self,
        organization,
        scan_type
    ):

        workbook = Workbook()

        summary_sheet = workbook.active
        summary_sheet.title = "Executive Summary"

        repository_sheet = workbook.create_sheet(
            "Repository Summary"
        )

        details_sheet = workbook.create_sheet(
            "Detailed Findings"
        )
        
        if scan_type.lower() == "owasp":
            
            package_summary_sheet = workbook.create_sheet(
                "Package Summary"
            )

            outdated_sheet = workbook.create_sheet(
                "Outdated Libraries"
            )
            
            eol_sheet = workbook.create_sheet(
                "End Of Life"
            )
            
            closed_sheet = workbook.create_sheet(
                "Closed Outdated Libraries"
            )

        db = SessionLocal()
        
        excluded_repositories = self.get_excluded_repositories(
            organization
        )   
        
        print(f"Organization : {organization}")
        print(f"Excluded Repositories : {excluded_repositories}")

        try:

            # =====================================================
            # SEMGREP
            # =====================================================
            if scan_type.lower() == "semgrep":

                summary_query = """
                    SELECT
                        COUNT(DISTINCT repository),
                        COUNT(*),

                        SUM(
                            CASE
                                WHEN severity='ERROR'
                                THEN 1
                                ELSE 0
                            END
                        ) critical,

                        SUM(
                            CASE
                                WHEN severity='WARNING'
                                THEN 1
                                ELSE 0
                            END
                        ) high,
                        
                        SUM(
                            CASE
                                WHEN approval_status='APPROVED'
                                THEN 1
                                ELSE 0
                            END
                        ) approved,
                    
                        SUM(
                            CASE
                                WHEN bugzilla_id IS NOT NULL
                                THEN 1
                                ELSE 0
                            END
                        ) bugzilla_linked

                    FROM findings

                    WHERE organization=:org
                    AND status IN ('OPEN','NEW','ACTIVE')
                """

                repository_query = """
                    SELECT
                        repository,
                        COUNT(*) total,

                        SUM(
                            CASE
                                WHEN severity='ERROR'
                                THEN 1
                                ELSE 0
                            END
                        ) critical,

                        SUM(
                            CASE
                                WHEN severity='WARNING'
                                THEN 1
                                ELSE 0
                            END
                        ) high

                    FROM findings

                    WHERE organization=:org
                    AND status IN ('OPEN','NEW','ACTIVE')
                    

                    GROUP BY repository

                    ORDER BY total DESC
                """

                details_query = """
                    SELECT
                        repository,
                        branch,
                        rule_id,
                        severity,
                        category,
                        file_path,
                        line_number,
                        status,
                        age_days,
                        bugzilla_id,
                        bugzilla_status,
                        approval_status,
                        ai_business_impact,
                        ai_remediation,
                        ai_secure_example

                    FROM findings

                    WHERE organization=:org
                    AND status IN ('OPEN','NEW','ACTIVE')
                    

                    ORDER BY repository,severity
                """

                details_headers = [
                    "Repository",
                    "Branch",
                    "Rule ID",
                    "Severity",
                    "Category",
                    "File Path",
                    "Line Number",
                    "Status",
                    "Age Days",
                    "Bugzilla ID",
                    "Bugzilla Status",
                    "Approval Status",
                    "Business Impact",
                    "AI Remediation",
                    "Secure Code Example"
                ]

            # =====================================================
            # OWASP
            # =====================================================
            elif scan_type.lower() == "owasp":

                summary_query = """
                    SELECT
                        COUNT(DISTINCT repository),
                        COUNT(*),

                        SUM(
                            CASE
                                WHEN UPPER(severity)='CRITICAL'
                                THEN 1
                                ELSE 0
                            END
                        ) critical,

                        SUM(
                            CASE
                                WHEN UPPER(severity)='HIGH'
                                THEN 1
                                ELSE 0
                            END
                        ) high,

                        SUM(
                            CASE
                                WHEN UPPER(severity)='MEDIUM'
                                THEN 1
                                ELSE 0
                            END
                        ) medium,

                        SUM(
                            CASE
                                WHEN UPPER(severity)='LOW'
                                THEN 1
                                ELSE 0
                            END
                        ) low,
                        
                        SUM(
                            CASE
                                WHEN approval_status='APPROVED'
                                THEN 1
                                ELSE 0
                            END
                        ) approved,
                        
                        SUM(
                            CASE
                                WHEN bugzilla_id IS NOT NULL
                                THEN 1
                                ELSE 0
                            END
                        ) bugzilla_linked

                    FROM dependency_findings

                    WHERE organization=:org
                    AND status IN ('OPEN','NEW','ACTIVE')
                    
                """

                repository_query = """
                    SELECT
                        repository,
                        COUNT(*) total,

                        SUM(
                            CASE
                                WHEN UPPER(severity)='CRITICAL'
                                THEN 1
                                ELSE 0
                            END
                        ) critical,

                        SUM(
                            CASE
                                WHEN UPPER(severity)='HIGH'
                                THEN 1
                                ELSE 0
                            END
                        ) high,
                        
                        SUM(
                            CASE
                                WHEN UPPER(severity)='MEDIUM'
                                THEN 1
                                ELSE 0
                            END
                        ) medium,
                    
                        SUM(
                            CASE
                                WHEN UPPER(severity)='LOW'
                                THEN 1
                                ELSE 0
                            END
                        ) low


                    FROM dependency_findings

                    WHERE organization=:org
                    AND status IN ('OPEN','NEW','ACTIVE')
                    

                    GROUP BY repository

                    ORDER BY total DESC
                """

                details_query = """
                    SELECT
                       repository,
                       branch,
                       package_name,
                       package_type,
                       package_version,
                       package_path,
                       cve,
                       severity,
                       cvss_score,
                       status,
                       age_days,
                   
                       CASE
                           WHEN package_type='Internal'
                           THEN 'Internal Component'
                           ELSE COALESCE(
                                   NULLIF(fixed_version,''),
                                   'Not available from NVD'
                               )
                       END AS dependency_check_version,

                       latest_registry_version,
                       
                       recommended_version,
                       
                       upgrade_type,
                       
                       registry_source,
                   
                       bugzilla_id,
                       bugzilla_status,
                       approval_status,
                       ai_business_impact,
                   
                       CASE
                           WHEN package_type='Internal'
                           THEN 'Review referenced third-party NuGet/npm packages.'
                           ELSE ai_upgrade_guidance
                       END AS ai_upgrade_guidance
                   
                   FROM dependency_findings
                   
                   WHERE organization=:org
                   AND status IN ('OPEN','NEW','ACTIVE')
                   
                   
                   ORDER BY
                       repository,
                       package_name,
                       cvss_score DESC
                """

                details_headers = [
                    "Repository",
                    "Branch",
                    "Package Name",
                    "Package Type",
                    "Package Version",
                    "Detected In",
                    "CVE",
                    "Severity",
                    "CVSS Score",
                    "Status",
                    "Age Days",
                    "Dependency Check Version",
                    "Latest Registry Version",
                    "Recommended Version",
                    "Upgrade Type",
                    "Registry Source",
                    "Bugzilla ID",
                    "Bugzilla Status",
                    "Approval Status",
                    "Business Impact",
                    "Upgrade Guidance"
                ]

            else:
                raise ValueError(
                    f"Unsupported scan type: {scan_type}"
                )

            # =====================================================
            # EXECUTIVE SUMMARY
            # =====================================================

            params = {
                "org": organization
            }
            
            summary_query, params = self.apply_repository_filter(
                summary_query,
                excluded_repositories,
                params
            )
            
            summary_result = db.execute(
                text(summary_query),
                params
            )

            summary = summary_result.fetchone()

            summary_sheet.append(["Metric", "Value"])

            summary_sheet.append(
                ["Repositories Scanned", summary[0] or 0]
            )

            summary_sheet.append(
                ["Total Findings", summary[1] or 0]
            )

            summary_sheet.append(
                ["Critical", summary[2] or 0]
            )

            summary_sheet.append(
                ["High", summary[3] or 0]
            )
            
            if scan_type.lower() == "semgrep":

                summary_sheet.append(
                    ["Approved Findings", summary[4] or 0]
                )
            
                summary_sheet.append(
                    ["Bugzilla Linked Findings", summary[5] or 0]
                )
            
            elif scan_type.lower() == "owasp":
            
                summary_sheet.append(
                    ["Medium", summary[4] or 0]
                )
            
                summary_sheet.append(
                    ["Low", summary[5] or 0]
                )
            
                summary_sheet.append(
                    ["Approved Findings", summary[6] or 0]
                )
            
                summary_sheet.append(
                    ["Bugzilla Linked Findings", summary[7] or 0]
                )
                
                outdated_count_query = """
                SELECT COUNT(*)
                FROM outdated_libraries
                WHERE organization=:org
                AND status='OPEN'
                AND (
                    package_type IS NULL
                    OR package_type <> 'Internal'
                )
                """

                params = {"org": organization}

                outdated_count_query, params = self.apply_repository_filter(
                    outdated_count_query,
                    excluded_repositories,
                    params
                )
                
                outdated_count = db.execute(
                    text(outdated_count_query),
                    params
                ).scalar()
                
                
                eol_count_query = """
                SELECT COUNT(*)
                FROM outdated_libraries
                WHERE organization=:org
                AND support_status='EOL'
                AND status='OPEN'
                AND (
                    package_type IS NULL
                    OR package_type <> 'Internal'
                )
                """
                
                params = {"org": organization}

                eol_count_query, params = self.apply_repository_filter(
                    eol_count_query,
                    excluded_repositories,
                    params
                )
                
                eol_count = db.execute(
                    text(eol_count_query),
                    params
                ).scalar()
                
                summary_sheet.append(
                    ["Outdated Libraries", outdated_count or 0]
                )
                
                summary_sheet.append(
                    ["EOL Components", eol_count or 0]
                )
            
 
            # =====================================================
            # REPOSITORY SUMMARY
            # =====================================================

            repository_sheet.append(
                [
                    "Repository",
                    "Critical",
                    "High",
                    "Total",
                    "Risk"
                ]
            )

            params = {"org": organization}

            repository_query, params = self.apply_repository_filter(
                repository_query,
                excluded_repositories,
                params
            )
            
            print(repository_query)
            print(params)
            
            repository_result = db.execute(
                text(repository_query),
                params
            )

            for row in repository_result.fetchall():

                critical = row[2] or 0
                high = row[3] or 0
                total = row[1] or 0
            
                if critical > 0:
                    risk = "Critical"
                elif high > 0:
                    risk = "High"
                elif total > 0:
                    risk = "Medium"
                else:
                    risk = "Low"
            
                repository_sheet.append([
                    row[0],
                    critical,
                    high,
                    total,
                    risk
                ])


            # =====================================================
            # PACKAGE SUMMARY
            # =====================================================
            
            if scan_type.lower() == "owasp":
            
                package_summary_sheet.append([
                    "Repository",
                    "Package Name",
                    "Package Type",
                    "Package Version",
                    "Detected In",
                    "CVE Count",
                    "Critical",
                    "High",
                    "Risk",
                    "Dependency Check Version",
                    "Latest Registry Version",
                    "Recommended Version",
                    "Upgrade Type",
                    "Registry Source"
                ])
                
                package_summary_query = """
                    SELECT
                            repository,
                            package_name,
                            MAX(package_type) AS package_type,
                            package_version,
                            STRING_AGG(
                                DISTINCT package_path,
                                CHR(10)
                            ) AS detected_in,
                        
                            COUNT(DISTINCT cve) AS cve_count,
                        
                            SUM(
                                CASE
                                    WHEN UPPER(severity)='CRITICAL'
                                    THEN 1
                                    ELSE 0
                                END
                            ) AS critical_count,
                        
                            SUM(
                                CASE
                                    WHEN UPPER(severity)='HIGH'
                                    THEN 1
                                    ELSE 0
                                END
                            ) AS high_count,
                        
                            CASE
                        
                                WHEN SUM(
                                    CASE
                                        WHEN UPPER(severity)='CRITICAL'
                                        THEN 1
                                        ELSE 0
                                    END
                                ) > 0
                                THEN 'Critical'
                        
                                WHEN SUM(
                                    CASE
                                        WHEN UPPER(severity)='HIGH'
                                        THEN 1
                                        ELSE 0
                                    END
                                ) > 0
                                THEN 'High'
                        
                                WHEN SUM(
                                    CASE
                                        WHEN UPPER(severity)='MEDIUM'
                                        THEN 1
                                        ELSE 0
                                    END
                                ) > 0
                                THEN 'Medium'
                        
                                ELSE 'Low'
                        
                            END AS risk,
                        
                            CASE
                                WHEN MAX(package_type) = 'Internal'
                                THEN 'Internal Component'
                        
                                ELSE COALESCE(
                                        NULLIF(MAX(fixed_version), ''),
                                        'Not available from NVD'
                                    )
                            END AS dependency_check_version,

                            MAX(latest_registry_version) AS latest_registry_version,
                            
                            MAX(recommended_version) AS recommended_version,
                            
                            MAX(upgrade_type) AS upgrade_type,
                            
                            MAX(registry_source) AS registry_source
                        FROM dependency_findings
                        
                        WHERE organization=:org
                        AND status IN ('OPEN','NEW','ACTIVE')
                        AND (
                            package_type IS NULL
                            OR package_type <> 'Internal'
                        )
                        
                        GROUP BY
                            repository,
                            package_name,
                            package_version
                        
                        ORDER BY
                            critical_count DESC,
                            high_count DESC,
                            cve_count DESC
                """
                
                params = {"org": organization}

                package_summary_query, params = self.apply_repository_filter(
                    package_summary_query,
                    excluded_repositories,
                    params
                )
                
                package_summary_result = db.execute(
                    text(package_summary_query),
                    params
                )
            
                
            
                for row in package_summary_result.fetchall():
            
                    row_data = list(row)

                    detected_in = row_data[4]
                
                    if detected_in:
                
                        detected_in = "\n".join(
                            shorten_package_path(path)
                            for path in detected_in.split("\n")
                        )
                
                    row_data[4] = detected_in
                
                    package_summary_sheet.append(
                        row_data
                    )
        
            # =====================================================
            # DETAILED FINDINGS
            # =====================================================

            details_sheet.append(details_headers)

            params = {"org": organization}

            details_query, params = self.apply_repository_filter(
                details_query,
                excluded_repositories,
                params
            )
            
            details_result = db.execute(
                text(details_query),
                params
            )

            for row in details_result.fetchall():

                row_data = list(row)
                if scan_type.lower() == "owasp":
                    row_data[5] = shorten_package_path(
                        row_data[5]
                    )
            
                details_sheet.append(
                    row_data
                )
         
            # =====================================================
            # OUTDATED LIBRARIES
            # =====================================================
            
            if scan_type.lower() == "owasp":
            
                outdated_sheet.append([
                    "Repository",
                    "Branch",
                    "Package Name",
                    "Current Version",
                    "Latest Version",
                    "Package Manager",
                    "Support Status",
                    "EOL Date"
                ])
                
                
                outdated_query = """
                SELECT
                            repository,
                            branch,
                            package_name,
                            current_version,
                            latest_version,
                            package_manager,
                            support_status,
                            eol_date
                
                        FROM outdated_libraries
                
                        WHERE organization=:org
                        AND status='OPEN'
                        AND (
                            package_type IS NULL
                            OR package_type <> 'Internal'
                        )
                
                        ORDER BY
                            repository,
                            package_name
                """
                
                params = {"org": organization}

                outdated_query, params = self.apply_repository_filter(
                    outdated_query,
                    excluded_repositories,
                    params
                )
                
                outdated_result = db.execute(
                    text(outdated_query),
                    params
                )
            
                           
                for row in outdated_result.fetchall():
                    outdated_sheet.append(list(row))
            
            # =====================================================
            # END OF LIFE COMPONENTS
            # =====================================================
            
            if scan_type.lower() == "owasp":
            
                eol_sheet.append([
                    "Repository",
                    "Branch",
                    "Package Name",
                    "Detected In",
                    "Current Version",
                    "Latest Version",
                    "Support Status",
                    "EOL Date"
                ])
                
                eol_query = """
                SELECT
                            repository,
                            branch,
                            package_name,
                            package_path,
                            current_version,
                            latest_version,
                            support_status,
                            eol_date
            
                        FROM outdated_libraries
            
                        WHERE organization=:org
                        AND support_status='EOL'
                        AND status='OPEN'
                        AND (
                            package_type IS NULL
                            OR package_type <> 'Internal'
                        )

                        ORDER BY
                            repository,
                            package_name
                """
                
                params = {"org": organization}

                eol_query, params = self.apply_repository_filter(
                    eol_query,
                    excluded_repositories,
                    params
                )
                
                eol_result = db.execute(
                    text(eol_query),
                    params
                )
                            
                       
                for row in eol_result.fetchall():
                    row_data = list(row)
                    row_data[3] = shorten_package_path(row_data[3])
                    eol_sheet.append(row_data)
                    
            # =====================================================
            # Closed OF LIFE COMPONENTS
            # =====================================================
            
            if scan_type.lower() == "owasp":
            
                closed_sheet.append([
                    "Repository",
                    "Branch",
                    "Package Name",
                    "Current Version",
                    "Latest Version",
                    "Package Manager",
                    "Support Status",
                    "First Seen",
                    "Closed Date",
                    "Age (Days)"
                ])
                
                closed_query = """
                SELECT
                            repository,
                            branch,
                            package_name,
                            current_version,
                            latest_version,
                            package_manager,
                            support_status,
                            first_seen,
                            closed_date,
                            age_days
                
                        FROM outdated_libraries
                
                        WHERE organization=:org
                        AND status='CLOSED'
                        AND (
                            package_type IS NULL
                            OR package_type <> 'Internal'
                        )
                
                        ORDER BY
                            repository,
                            package_name
                """
                
                params = {"org": organization}

                closed_query, params = self.apply_repository_filter(
                    closed_query,
                    excluded_repositories,
                    params
                )
                
                closed_result = db.execute(
                    text(closed_query),
                    params
                )
            
                    
                for row in closed_result.fetchall():
                    closed_sheet.append(list(row))

        finally:
            db.close()

        # =====================================================
        # AUTO SIZE COLUMNS
        # =====================================================

        for sheet in workbook.worksheets:

            for column in sheet.columns:

                max_length = 0

                try:
                    column_letter = column[0].column_letter
                except Exception:
                    continue

                for cell in column:

                    try:
                        if cell.value:
                            max_length = max(
                                max_length,
                                len(str(cell.value))
                            )
                    except Exception:
                        pass

                sheet.column_dimensions[
                    column_letter
                ].width = min(max_length + 3, 50)

        output_file = (
            f"{organization}_{scan_type}_report.xlsx"
        )

        workbook.save(output_file)

        return output_file
        
    def get_excluded_repositories(self, organization):
        """
        Load excluded repositories for an organization from organizations.json
        """
        
        config_path = os.path.join(
            os.path.dirname(__file__),
            "organizations.json"
        )
        
        config_path = r"D:\DevSecOps\Config\organizations.json"
        
        print(f"Loading config from: {config_path}")
        
        try:
        
            with open(config_path, "r", encoding="utf-8") as f:
                config = json.load(f)
        
            for org in config.get("organizations", []):
        
                if org["name"].lower() == organization.lower():
                    
                    print(f"JSON Org : {org['name']}")
                    print(f"Input Org : {organization}")
        
                    return org.get(
                        "exclude_repositories",
                        []
                    )
        
        except Exception as ex:
        
            print(f"Unable to load organizations.json : {ex}")
        
        return []


    def apply_repository_filter(self, query, excluded_repositories, params):

        if not excluded_repositories:
            return query, params
        
        placeholders = []
        
        for index, repo in enumerate(excluded_repositories):
            key = f"repo_{index}"
            placeholders.append(f":{key}")
            params[key] = repo
        
        filter_sql = " AND repository NOT IN ({})".format(
            ",".join(placeholders)
        )
        
        upper_query = query.upper()
        
        if "GROUP BY" in upper_query:
            pos = upper_query.index("GROUP BY")
            query = query[:pos] + filter_sql + "\n" + query[pos:]
        
        elif "ORDER BY" in upper_query:
            pos = upper_query.index("ORDER BY")
            query = query[:pos] + filter_sql + "\n" + query[pos:]
        
        else:
            query += filter_sql
        
        return query, params   
       
