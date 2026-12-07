def executive_report_template(
    organization,
    summary,
    repositories
):

    return f"""
    <html>
        <body>

        <h2>Security Scan Report</h2>

        <p>
            Organization : {organization}
        </p>

        <table border="1">
            ...
        </table>

        </body>
    </html>
    """