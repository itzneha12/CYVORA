
from risk_engine import analyze_content

sample = """
URGENT! Your account needs verification.
Click https://example.com/login immediately.
"""

result = analyze_content(sample)

print("\n===== CYVORA RISK REPORT =====")

print("Overall Risk:", result["risk_level"])
print("Risk Score:", result["risk_score"])

print("\nDetected Indicators:")

for item in result["indicators"]:
    print(
        "-", item["source"],
        "|", item["detail"]
    )

print("\nURLs Found:", result["total_urls_found"])

print("\n", result["disclaimer"])
