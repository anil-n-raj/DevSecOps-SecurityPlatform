# common/bugzilla_service.py

import requests

BUGZILLA_URL = "https://es-bugzilla.excelindia.com/ES/rest.cgi"

# Replace with NEW API KEY
API_KEY = "vc7NRXBYqH1qAS7tU6amCJ1AHjnr7B0cor8Kh4yy"


def create_ticket(
    summary,
    description,
    component
):
    payload = {
        "product": "DevSecOps Security Findings",
        "component": component,
        "version": "Excelsoft",
        "summary": summary,
        "description": description
    }

    # Your Bugzilla accepts POST authentication using api_key in URL
    url = (
        f"{BUGZILLA_URL}/bug"
        f"?api_key={API_KEY}"
    )

    print("=" * 80)
    print("Creating Bugzilla Ticket")
    print("URL:", url.replace(API_KEY, "***"))
    print("Component:", component)
    print("Summary:", summary)
    print("=" * 80)

    response = requests.post(
        url,
        json=payload,
        timeout=30
    )

    print("Status Code:", response.status_code)
    print("Response:", response.text)

    response.raise_for_status()

    data = response.json()

    bug_id = data.get("id")

    if not bug_id:
        raise Exception(
            f"Bugzilla ticket creation failed: {data}"
        )

    return bug_id


def get_bug(
    bug_id
):
    url = (
        f"{BUGZILLA_URL}/bug/{bug_id}"
        f"?api_key={API_KEY}"
    )

    response = requests.get(
        url,
        timeout=30
    )

    response.raise_for_status()

    return response.json()


def close_bug(
    bug_id,
    comment="Finding fixed automatically by DevSecOps Platform"
):
    url = (
        f"{BUGZILLA_URL}/bug/{bug_id}"
        f"?api_key={API_KEY}"
    )

    payload = {
        "status": "RESOLVED",
        "resolution": "FIXED",
        "comment": {
            "body": comment
        }
    }

    response = requests.put(
        url,
        json=payload,
        timeout=30
    )

    response.raise_for_status()

    return response.json()