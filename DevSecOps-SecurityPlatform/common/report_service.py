from email_service import EmailService
from excel_service import ExcelService
from sqlalchemy import text
from postgres import SessionLocal


class ReportService:
    
    def __init__(self):
        self.excel = ExcelService()

    def get_executive_summary(
        self,
        organization,
        scan_type
    ):

        db = SessionLocal()

        try:

            if scan_type.lower() == "semgrep":

                result = db.execute(
                    text("""
                        SELECT
                            COUNT(DISTINCT repository),
                            COUNT(*),
            
                            SUM(
                                CASE
                                    WHEN severity='ERROR'
                                    THEN 1
                                    ELSE 0
                                END
                            ),
            
                            SUM(
                                CASE
                                    WHEN severity='WARNING'
                                    THEN 1
                                    ELSE 0
                                END
                            )
            
                        FROM findings
            
                        WHERE organization=:org
                        AND status IN ('OPEN','NEW','ACTIVE')
                    """),
                    {"org": organization}
                )
            
            elif scan_type.lower() == "owasp":
                
                
                query = """
                SELECT
                            COUNT(DISTINCT repository),
                            COUNT(*),
            
                            SUM(
                                CASE
                                    WHEN UPPER(severity)='CRITICAL'
                                    THEN 1
                                    ELSE 0
                                END
                            ),
            
                            SUM(
                                CASE
                                    WHEN UPPER(severity)='HIGH'
                                    THEN 1
                                    ELSE 0
                                END
                            )
            
                        FROM dependency_findings
            
                        WHERE organization=:org
                        AND status IN ('OPEN','NEW','ACTIVE')
                """
            
                result = self.execute_filtered_query(
                    db,
                    query,
                    organization
                )
   
          
            else:
                raise ValueError(
                    f"Unsupported scan type: {scan_type}"
                )

            row = result.fetchone()

            return {
                "repositories_scanned": row[0] or 0,
                "total_findings": row[1] or 0,
                "critical": row[2] or 0,
                "high": row[3] or 0
            }

        finally:
            db.close()

    def get_repository_summary(
        self,
        organization,
        scan_type
    ):

        db = SessionLocal()

        try:

            if scan_type.lower() == "semgrep":

                result = db.execute(
                    text("""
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
                    """),
                    {"org": organization}
                )
            
            elif scan_type.lower() == "owasp":
                
                query = """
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
                            ) high
                           
            
                        FROM dependency_findings
            
                        WHERE organization=:org
                        AND status IN ('OPEN','NEW','ACTIVE')
            
                        GROUP BY repository
            
                        ORDER BY total DESC
                """
            
                result = self.execute_filtered_query(
                    db,
                    query,
                    organization
                )

            else:
                raise ValueError(
                    f"Unsupported scan type: {scan_type}"
                )

            repositories = []

            for row in result.fetchall():

                repositories.append({
                    "repository": row[0],
                    "total": row[1],
                    "critical": row[2] or 0,
                    "high": row[3] or 0
                })

            return repositories

        finally:
            db.close()

    def build_html(
        self,
        organization,
        scan_type
    ):
    
        summary = self.get_executive_summary(
            organization,
            scan_type
        )
    
        repositories = self.get_repository_summary(
            organization,
            scan_type
        )
    
        repo_rows = ""
    
        for repo in repositories:
    
            repo_rows += f"""
            <tr>
                <td>{repo['repository']}</td>
                <td>{repo['critical']}</td>
                <td>{repo['high']}</td>
                <td>{repo['total']}</td>
            </tr>
            """
    
        # ==========================================
        # EOL SECTION
        # ==========================================
    
        eol_section = ""
        package_section = ""
    
        if scan_type.lower() == "owasp":
            
            package_summary = self.get_package_summary(
                organization
            )
        
            if package_summary:
            
                package_rows = ""
            
                for item in package_summary:
            
                    package_rows += f"""
                    <tr>
                        <td>{item['repository']}</td>
                        <td>{item['package_name']}</td>
                        <td>{item['package_version']}</td>
                        <td>{item['cve_count']}</td>
                        <td>{item['critical_count']}</td>
                        <td>{item['high_count']}</td>
                        <td>{item['fixed_version']}</td>
                    </tr>
                    """
            
                package_section = f"""
                <br><br>
            
                <h3>Top Vulnerable Packages</h3>
            
                <table border="1" cellpadding="5">
                    <tr>
                        <th>Repository</th>
                        <th>Package</th>
                        <th>Version</th>
                        <th>CVEs</th>
                        <th>Critical</th>
                        <th>High</th>
                        <th>Fixed Version</th>
                    </tr>
            
                    {package_rows}
            
                </table>
            
                <p>
                    Showing top 20 vulnerable packages.
                    Refer to the attached Excel report for complete details.
                </p>
                """
    
            eol_components = self.get_eol_summary(
                organization
            )
    
            if eol_components:
    
                eol_rows = ""
    
                for item in eol_components:
    
                    eol_rows += f"""
                    <tr>
                        <td>{item['repository']}</td>
                        <td>{item['package_name']}</td>
                        <td>{item['version']}</td>
                        <td>{item['eol_date']}</td>
                    </tr>
                    """
    
                eol_section = f"""
                <br><br>
    
                <h3>End Of Life Components</h3>
    
                <table border="1" cellpadding="5">
                    <tr>
                        <th>Repository</th>
                        <th>Package</th>
                        <th>Current Version</th>
                        <th>EOL Date</th>
                    </tr>
    
                    {eol_rows}
    
                </table>
    
                <p>
                    Showing top 20 EOL components.
                    Refer to the attached Excel report for the complete inventory.
                </p>
                """
    
        return f"""
        <html>
        <body>
    
        <h2>{organization} Security Scan Report</h2>
    
        <p>
            Scan Type: {scan_type.upper()}
        </p>
    
        <h3>Executive Summary</h3>
    
        <table border="1" cellpadding="5">
            <tr>
                <th>Repositories</th>
                <th>Total Findings</th>
                <th>Critical</th>
                <th>High</th>
            </tr>
    
            <tr>
                <td>{summary['repositories_scanned']}</td>
                <td>{summary['total_findings']}</td>
                <td>{summary['critical']}</td>
                <td>{summary['high']}</td>
            </tr>
    
        </table>
    
        <br>
    
        <h3>Repository Summary</h3>
    
        <table border="1" cellpadding="5">
            <tr>
                <th>Repository</th>
                <th>Critical</th>
                <th>High</th>
                <th>Total</th>
            </tr>
    
            {repo_rows}
    
        </table>
        
        {package_section}
    
        {eol_section}
    
        </body>
        </html>
        """

    def send_scan_report(
        self,
        organization,
        scan_type,
        mail_to,
        mail_cc
    ):
    
        if not mail_to:
            raise ValueError(
                f"No recipients configured for {organization}"
            )
    
        # Generate HTML Body
        html = self.build_html(
            organization,
            scan_type
        )
    
        # Generate Excel Attachment
        excel_file = ExcelService().generate_report(
            organization,
            scan_type
        )
    
        subject = (
            f"[{scan_type.upper()}] "
            f"{organization} Security Scan Report"
        )
    
        EmailService().send_email(
            to_list=mail_to,
            cc_list=mail_cc,
            subject=subject,
            html_body=html,
            attachment_path=excel_file
        )
    
        return {
            "organization": organization,
            "scan_type": scan_type,
            "attachment": excel_file,
            "status": "SUCCESS"
        }
        
    def get_eol_summary(
        self,
        organization
    ):
    
        db = SessionLocal()
        
        query = """
        SELECT
            repository,
            package_name,
            current_version,
            eol_date
        
        FROM outdated_libraries
        
        WHERE organization=:org
        AND support_status='EOL'
        AND status='OPEN'
        
        ORDER BY repository,
                package_name
        
        LIMIT 20
        """
        try:
            
            result = self.execute_filtered_query(
                db,
                query,
                organization
            )
    
            eol_components = []
    
            for row in result.fetchall():
    
                eol_components.append({
                    "repository": row[0],
                    "package_name": row[1],
                    "version": row[2],
                    "eol_date": row[3]
                })
    
            return eol_components
    
        finally:
            db.close()
            
    def get_package_summary(
        self,
        organization
    ):
    
        db = SessionLocal()
    
        try:
            query = """
            SELECT
                repository,
                package_name,
                package_version,
            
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
            
                COALESCE(
                    NULLIF(MAX(recommended_version), ''),
                    NULLIF(MAX(latest_registry_version), ''),
                    NULLIF(MAX(fixed_version), ''),
                    'Not available from NVD'
                ) AS fixed_version
            
            FROM dependency_findings
            
            WHERE organization=:org
            AND status IN ('OPEN','NEW','ACTIVE')
            
            GROUP BY
                repository,
                package_name,
                package_version
            
            ORDER BY
                critical_count DESC,
                high_count DESC,
                cve_count DESC           
                
            
            LIMIT 20
            """
            result = self.execute_filtered_query(
                db,
                query,
                organization
            )
    

    
            packages = []
    
            for row in result.fetchall():
    
                packages.append({
                    "repository": row[0],
                    "package_name": row[1],
                    "package_version": row[2],
                    "cve_count": row[3],
                    "critical_count": row[4],
                    "high_count": row[5],
                    "fixed_version": row[6]
                })
    
            return packages
    
        finally:
            db.close()
            
    def execute_filtered_query(
        self,
        db,
        query,
        organization
    ):

        params = {"org": organization}

        upper_query = query.upper()

        internal_filter = ""

        if "DEPENDENCY_FINDINGS" in upper_query:

            internal_filter = """
                AND (
                    package_type IS NULL
                    OR package_type <> 'Internal'
                )
            """
    
        upper_query = query.upper()
    
        # Add filter before GROUP BY / ORDER BY / LIMIT
        if "GROUP BY" in upper_query:
            pos = upper_query.index("GROUP BY")
            query = query[:pos] + internal_filter + "\n" + query[pos:]
    
        elif "ORDER BY" in upper_query:
            pos = upper_query.index("ORDER BY")
            query = query[:pos] + internal_filter + "\n" + query[pos:]
    
        elif "LIMIT" in upper_query:
            pos = upper_query.index("LIMIT")
            query = query[:pos] + internal_filter + "\n" + query[pos:]
    
        else:
            query += internal_filter
    
        # =====================================================
        # Exclude Repositories
        # Same logic as ExcelService
        # =====================================================
    
        excluded = self.excel.get_excluded_repositories(
            organization
        )
    
        query, params = self.excel.apply_repository_filter(
            query,
            excluded,
            params
        )
    
        return db.execute(
            text(query),
            params
        )