
from message_checker import analyze_message

sample = """
URGENT! Your bank account will be blocked.
Verify your password immediately:
https://example.com
"""

result = analyze_message(sample)

print("\n--- CYVORA MESSAGE ANALYSIS ---")
print("Risk:", result["risk_level"])
print("Score:", result["risk_score"])
print("\nDetected indicators:")

for item in result["indicators"]:
    print("-", item["type"], ":", item["detail"])

print("\n", result["disclaimer"])
