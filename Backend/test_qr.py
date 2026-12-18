
from qr_checker import analyze_qr

image_path = "test_qr.png"

result = analyze_qr(image_path)

print("\n===== CYVORA QR ANALYSIS =====")

for key, value in result.items():
    print(f"{key}: {value}")
