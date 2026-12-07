# test_ai.py

from ai_client import generate_remediation

result = generate_remediation(
    "CVE-2024-35255",
    "HIGH",
    "Azure Identity vulnerability",
    "Azure.Identity",
    "1.13.2"
)

print(result)