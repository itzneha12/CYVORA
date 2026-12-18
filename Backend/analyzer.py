
from risk_engine import analyze_content
from url_checker import analyze_url
from ai_explainer import generate_explanation
from qr_checker import analyze_qr
from urlhaus_checker import check_urlhaus


def analyze_input(input_type, content):

    if not isinstance(input_type, str):
        return {
            "status": "Error",
            "message": "Invalid input type."
        }

    input_type = input_type.lower().strip()

    if not isinstance(content, str) and input_type != "qr":
        return {
            "status": "Error",
            "message": "Invalid content."
        }

    # ==========================================
    # 1. MESSAGE ANALYSIS
    # ==========================================

    if input_type == "message":

        report = analyze_content(content)

    # ==========================================
    # 2. URL ANALYSIS
    # ==========================================

    elif input_type == "url":

        url_result = analyze_url(content)

        urlhaus_result = check_urlhaus(content)

        url_result["urlhaus"] = urlhaus_result

        indicators = [
            {
                "source": "URL",
                "type": "URL warning",
                "detail": warning["detail"],
                "severity": warning["severity"]
            }
            for warning in url_result.get(
                "indicator_details", []
            )
        ]

        risk_score = url_result["risk_score"]

        risk_level = url_result["risk_level"]

        if urlhaus_result["status"] == "Listed":

            risk_score = max(risk_score, 60)
            risk_level = "High"

            indicators.append({
                "source": "URLhaus",
                "type": "Known malware record",
                "detail": (
                    "This URL is listed in URLhaus malware records."
                ),
                "severity": "high"
            })

        report = {
            "project": "CYVORA",
            "risk_level": risk_level,
            "risk_score": risk_score,
            "total_urls_found": 1,
            "indicators": indicators,
            "url_analysis": [url_result],
            "urlhaus": urlhaus_result,
            "disclaimer": (
                "CYVORA combines local URL checks with URLhaus "
                "threat intelligence. No Record does not guarantee safety."
            )
        }

    # ==========================================
    # 3. QR CODE ANALYSIS
    # ==========================================

    elif input_type == "qr":

        qr_result = analyze_qr(content)

        if qr_result.get("status") != "Success":

            return {
                "input_type": "QR Code",
                "qr_result": qr_result
            }

        if qr_result.get("type") == "URL":

            decoded_url = qr_result["decoded_content"]

            # Reuse the normal URL analysis pipeline
            url_response = analyze_input(
                "url",
                decoded_url
            )

            return {
                "input_type": "QR Code",
                "qr_result": qr_result,
                "analysis": url_response["analysis"],
                "explanation": url_response["explanation"]
            }

        return {
            "input_type": "QR Code",
            "qr_result": qr_result,
            "message": (
                "QR text was decoded, but its safety "
                "has not been verified."
            )
        }

    # ==========================================
    # 4. INVALID INPUT
    # ==========================================

    else:

        return {
            "status": "Error",
            "message": "Unsupported input type."
        }

    # ==========================================
    # 5. AI EXPLANATION
    # ==========================================

    explanation = generate_explanation(report)

    # ==========================================
    # 6. FINAL RESPONSE
    # ==========================================

    return {
        "input_type": input_type.title(),
        "analysis": report,
        "explanation": explanation
    }
