from ai_client import generate_scan_recommendation


def get_ai_recommendation(
    repository,
    project_name,
    scan_status,
    error_text
):

    try:

        result = generate_scan_recommendation(
            repository,
            project_name,
            scan_status,
            error_text
        )

        if result:
            return result

    except Exception as ex:

        print(ex)

    error_text = (error_text or "").lower()

    if "package-lock" in error_text:
        recommendation = (
            "Verify package-lock.json exists and is valid. "
            "Run npm install and rerun the dependency scan."
        )
    
        owner = "Development Team"
    
    elif "yarn.lock" in error_text:
        recommendation = (
            "Verify yarn.lock is committed and synchronized "
            "with package.json."
        )
    
        owner = "Development Team"
    
    elif "nuget" in error_text:
        recommendation = (
            "Run dotnet restore before scanning and verify "
            "NuGet package sources are accessible."
        )
    
        owner = "Development Team"
    
    elif "timeout" in error_text:
        recommendation = (
            "Increase dependency scan timeout and review "
            "agent CPU and memory utilization."
        )
    
        owner = "DevOps Team"
    
    elif "permission" in error_text:
        recommendation = (
            "Review file system permissions and ensure the "
            "scanner account has required access."
        )
    
        owner = "DevOps Team"
    
    else:
        recommendation = (
            "Review dependency scan logs and resolve the "
            "reported configuration issue."
        )
    
        owner = "Development Team"
    
    return {
        "developer_action": recommendation,
        "owner": owner,
        "security_impact":
            "Dependency visibility is reduced until the scan succeeds"
    }
    
    

    
    

    
    
    