
from analyzer import analyze_input

print("\n===== CYVORA UNIFIED ANALYZER =====")

# Test 1: Message
message = """
URGENT! Your account needs verification.
Please check your password at https://example.com/login
"""

result = analyze_input("message", message)

print("\nMESSAGE RESULT:")
print(result)

# Test 2: URL
url_result = analyze_input(
    "url",
    "https://example.com/login"
)

print("\nURL RESULT:")
print(url_result)

# Test 3: QR
qr_result = analyze_input(
    "qr",
    "test_qr.png"
)

print("\nQR RESULT:")
print(qr_result)
