import json
import requests
import traceback

LOCAL_MODEL_ID = "gpt-oss-120b"

LOCAL_ENDPOINT = (
    "http://localhost:8000/v1/responses"
)

LOCAL_HEADERS = {
    "Content-Type": "application/json"
}


def generate_semgrep_remediation(
    rule_id,
    severity,
    message
):

    prompt = f"""
You are a Senior Application Security Architect.

Analyze this Semgrep finding.

Rule ID:
{rule_id}

Severity:
{severity}

Finding:
{message}

Return ONLY valid JSON.

{{
    "business_impact": "",
    "technical_risk": "",
    "remediation": "",
    "secure_code_example": ""
}}
"""

    payload = {
        "model": LOCAL_MODEL_ID,
        "instructions":
            "Return JSON only. No markdown. No explanations outside JSON.",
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
        "max_output_tokens": 1200
    }

    try:

        response = requests.post(
            LOCAL_ENDPOINT,
            headers=LOCAL_HEADERS,
            json=payload,
            timeout=120
        )

        response.raise_for_status()

        result = response.json()

        # Format 1
        if "output_text" in result:

            return json.loads(
                result["output_text"]
            )

        # Format 2
        if "output" in result:

            for item in result["output"]:

                if item.get("type") == "message":

                    for content in item.get(
                        "content",
                        []
                    ):

                        if (
                            content.get("type")
                            == "output_text"
                        ):

                            response_text = content.get(
                                "text",
                                "{}"
                            )
                            
                            try:
                                return json.loads(response_text)
                            
                            except Exception:
                            
                                print("=" * 80)
                                print("INVALID GPT JSON")
                                print(response_text)
                                print("=" * 80)
                            
                                return {
                                    "business_impact": None,
                                    "technical_risk": None,
                                    "remediation": response_text[:2000],
                                    "secure_code_example": None
                                }
                            
                            
                            
                            
                            

        return None

    except Exception:

        traceback.print_exc()

        return None