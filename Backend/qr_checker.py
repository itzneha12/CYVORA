
import os
import cv2
from url_checker import analyze_url


def analyze_qr(image_path):

    # 1. Validate image path
    if not isinstance(image_path, str) or not image_path.strip():
        return {
            "status": "Error",
            "message": "Invalid image path."
        }

    if not os.path.isfile(image_path):
        return {
            "status": "Error",
            "message": "QR image file does not exist."
        }

    # 2. Read image safely
    try:
        image = cv2.imread(image_path)

        if image is None:
            return {
                "status": "Error",
                "message": "Could not read the image."
            }

        # 3. Decode QR
        detector = cv2.QRCodeDetector()

        decoded_text, points, _ = detector.detectAndDecode(image)

        if not decoded_text:
            return {
                "status": "Not Found",
                "message": "No readable QR code was found."
            }

        decoded_text = decoded_text.strip()

        # 4. URL analysis
        if decoded_text.lower().startswith(
            ("http://", "https://")
        ):

            url_result = analyze_url(decoded_text)

            return {
                "status": "Success",
                "type": "URL",
                "decoded_content": decoded_text,
                "risk_level": url_result["risk_level"],
                "risk_score": url_result["risk_score"],
                "indicators": url_result["indicators"],
                "indicator_details": url_result.get(
                    "indicator_details", []
                ),
                "message": url_result["message"],
                "disclaimer": (
                    "This is a preliminary analysis. "
                    "The QR destination was not opened."
                )
            }

        # 5. Ordinary text QR
        return {
            "status": "Success",
            "type": "Text",
            "decoded_content": decoded_text,
            "risk_level": "Unknown",
            "risk_score": None,
            "indicators": [],
            "message": (
                "QR text was decoded, but it has not "
                "been verified as safe."
            )
        }

    except Exception:
        return {
            "status": "Error",
            "message": "QR image analysis failed."
        }
