

from risk_engine import analyze_content
from ai_explainer import generate_explanation

sample = """
URGENT! Your account needs verification.
Click https://example.com/login immediately.
"""

report = analyze_content(sample)
print("DETECTED INDICATORS:", report["indicators"])

explanation = generate_explanation(report)

print("\n===== CYVORA AI EXPLANATION =====")

print("\nRisk:", explanation["risk_level"])
print("Score:", explanation["risk_score"])

print("\nSummary:")
print(explanation["summary"])

print("\nDetected Warnings:")

for item in explanation["detected_warnings"]:
    print("\nWarning:", item["indicator"])
    print("Explanation:", item["explanation"])

print("\nSafety Recommendations:")

for recommendation in explanation["recommendations"]:
    print("-", recommendation)

print("\nLimitations:")
print(explanation["limitations"])

print("AI STATUS:", explanation.get("ai_status"))