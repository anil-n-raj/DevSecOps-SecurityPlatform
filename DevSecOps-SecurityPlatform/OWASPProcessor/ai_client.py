import json
import requests
import traceback

# ==================================================
# LOCAL GPT-OSS CONFIG
# ==================================================

LOCAL_MODEL_ID = "gpt-oss-120b"

LOCAL_ENDPOINT = (
    "http://localhost:8000/v1/responses"
)

LOCAL_HEADERS = {
    "Content-Type": "application/json"
}


# ==================================================
# AI REMEDIATION GENERATOR
# ==================================================

def generate_remediation(
    cve,
    severity,
    description,
    package_name,
    package_version
):

    prompt = f"""
You are a Senior Application Security Architect.

Analyze this dependency vulnerability.

CVE:
{cve}

Severity:
{severity}

Package:
{package_name}

Current Version:
{package_version}

Description:
{description}

Return ONLY valid JSON.

Example:

{{
    "business_impact": "Business impact explanation",
    "technical_risk": "Technical risk explanation",
    "remediation": "Recommended remediation",
    "upgrade_guidance": "Upgrade guidance"
}}
"""

    payload = {
        "model": LOCAL_MODEL_ID,
        "instructions":
            "You are a cybersecurity expert. Return ONLY valid JSON. Do not include markdown. Do not include explanations outside JSON.",
        "input": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "input_text",
                        "text": prompt
                    }
                ]
            }
        ],
        "temperature": 0.2,
        "max_output_tokens": 1000
    }

    try:

        print("")
        print("================================")
        print(f"CALLING GPT FOR {cve}")
        print("================================")

        response = requests.post(
            LOCAL_ENDPOINT,
            headers=LOCAL_HEADERS,
            json=payload,
            timeout=120
        )

        response.raise_for_status()

        result = response.json()

        print("")
        print("================================")
        print("RAW GPT RESPONSE")
        print("================================")
        print(json.dumps(result, indent=2))

        # ==========================================
        # FORMAT 1
        # output_text at root
        # ==========================================

        if "output_text" in result:

            output_text = result["output_text"]

            print("")
            print("FOUND output_text")
            print(output_text)

            try:

                return json.loads(
                    output_text
                )

            except Exception:

                print(
                    "output_text is not valid JSON"
                )

                return {
                    "business_impact": "",
                    "technical_risk": "",
                    "remediation": output_text,
                    "upgrade_guidance": ""
                }

        # ==========================================
        # FORMAT 2
        # output -> message -> output_text
        # ==========================================

        if "output" in result:

            for item in result["output"]:

                if item.get(
                    "type"
                ) == "message":

                    for content in item.get(
                        "content",
                        []
                    ):

                        if (
                            content.get(
                                "type"
                            )
                            == "output_text"
                        ):

                            text_response = (
                                content.get(
                                    "text",
                                    ""
                                )
                            )

                            print("")
                            print("FOUND output.content.text")
                            print(text_response)

                            try:

                                return json.loads(
                                    text_response
                                )

                            except Exception:

                                print(
                                    "content.text is not valid JSON"
                                )

                                return {
                                    "business_impact": "",
                                    "technical_risk": "",
                                    "remediation": text_response,
                                    "upgrade_guidance": ""
                                }

        print("")
        print("NO GPT CONTENT FOUND")

        return None

    except requests.exceptions.RequestException as ex:

        print("")
        print("================================")
        print("GPT CONNECTION ERROR")
        print("================================")
        print(str(ex))

        return None

    except Exception:

        print("")
        print("================================")
        print("GPT PROCESSING ERROR")
        print("================================")

        traceback.print_exc()

        return None
        
def generate_scan_recommendation(
    repository,
    project_name,
    scan_status,
    error_text
):

    prompt = f"""
You are a Senior DevSecOps Architect.

A dependency scanning process failed.

Repository:
{repository}

Project:
{project_name}

Status:
{scan_status}

Error:
{error_text}

Analyze the failure.

Return ONLY valid JSON.

{{
    "root_cause": "Why scan failed",
    "developer_action": "What developer must do",
    "devops_action": "What DevOps must do",
    "security_impact": "Impact on security visibility",
    "owner": "Development Team or DevOps Team"
}}
"""

    payload = {
        "model": LOCAL_MODEL_ID,
        "instructions":
            "Return only valid JSON.",
        "input": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "input_text",
                        "text": prompt
                    }
                ]
            }
        ],
        "temperature": 0.1,
        "max_output_tokens": 1000
    }

    response = requests.post(
        LOCAL_ENDPOINT,
        headers=LOCAL_HEADERS,
        json=payload,
        timeout=120
    )

    response.raise_for_status()

    result = response.json()

    if "output_text" in result:
        return json.loads(result["output_text"])

    return None