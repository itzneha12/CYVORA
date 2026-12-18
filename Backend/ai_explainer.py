
import os
import json
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.genai import types


# Load .env from the main CYVORA folder
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

API_KEY = os.getenv("GEMINI_API_KEY")
MODEL = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")


# Reuse one Gemini client instead of creating it
# every time an explanation is generated.
client = None

if API_KEY:
    client = genai.Client(
        api_key=API_KEY,
        http_options=types.HttpOptions(
            timeout=15000,
            retry_options=types.HttpRetryOptions(
                attempts=1
            )
        )
    )


def generate_explanation(report):

    risk = report.get("risk_level", "Unknown")
    score = report.get("risk_score", 0)
    indicators = report.get("indicators", [])
    urls_found = report.get("total_urls_found", 0)

    # Always prepare a fallback explanation
    fallback = generate_fallback(
        risk, score, indicators, urls_found
    )

    if not client:
        fallback["ai_status"] = "Fallback"
        return fallback

    try:
        # Send only summarized evidence,
        # not the original content.
        safe_indicators = []

        for item in indicators[:20]:
            safe_indicators.append({
                "source": str(
                    item.get("source", "Unknown")
                )[:50],

                "type": str(
                    item.get("type", "Warning")
                )[:80],

                "detail": str(
                    item.get("detail", "")
                )[:200],

                "severity": str(
                    item.get("severity", "low")
                )[:20]
            })

        prompt = f"""
You are CYVORA, a cybersecurity safety explanation assistant.

Explain the following detection report in simple language.

IMPORTANT RULES:
1. Do not change the supplied risk level or risk score.
2. Do not claim that content is definitely malicious or safe.
3. Explain only the supplied evidence.
4. Do not invent detection results.
5. Give practical, defensive safety recommendations.
6. Keep the language clear and concise.

Detection report:
Risk level: {risk}
Risk score: {score}
URLs found: {urls_found}

Detected evidence:
{json.dumps(safe_indicators)}

Return ONLY valid JSON in this format:

{{
    "summary": "A short explanation of the overall result",
    "warning_explanations": [
        "Explanation for warning 1"
    ],
    "recommendations": [
        "Safety recommendation 1",
        "Safety recommendation 2"
    ]
}}

The warning_explanations array must contain one explanation
for each supplied indicator, in the same order.
"""

        response = client.models.generate_content(
            model=MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.2,
                max_output_tokens=800
            )
        )

        if not response.text:
            raise ValueError("Gemini returned an empty response")

        ai_data = json.loads(response.text)

        summary = ai_data.get("summary")
        warning_texts = ai_data.get("warning_explanations")
        recommendations = ai_data.get("recommendations")

        if (
            not isinstance(summary, str)
            or not summary.strip()
            or not isinstance(warning_texts, list)
            or len(warning_texts) != len(safe_indicators)
            or not all(isinstance(x, str) for x in warning_texts)
            or not isinstance(recommendations, list)
            or not recommendations
            or not all(isinstance(x, str) for x in recommendations)
        ):
            raise ValueError("Invalid Gemini response format")

        explanations = []

        for item, explanation in zip(
            indicators, warning_texts
        ):
            explanations.append({
                "indicator": item.get(
                    "detail", "Unknown indicator"
                ),
                "source": item.get("source", "Unknown"),
                "explanation": explanation
            })

        return {
            "risk_level": risk,
            "risk_score": score,
            "summary": summary,
            "detected_warnings": explanations,
            "urls_found": urls_found,
            "recommendations": recommendations[:6],
            "limitations": (
                "Gemini explains evidence detected by CYVORA. "
                "Its explanation does not independently verify "
                "whether content is malicious."
            ),
            "ai_status": "Gemini"
        }

    except Exception as error:
        print(
            "Gemini explanation unavailable:",
            str(error)
        )

        fallback["ai_status"] = "Fallback"
        return fallback


def generate_fallback(
    risk, score, indicators, urls_found
):

    if risk == "High":
        summary = (
            "Several warning signs were detected. "
            "Be very careful before interacting with this content."
        )

    elif risk == "Medium":
        summary = (
            "Some warning signs were detected. "
            "Review the evidence before trusting this content."
        )

    elif risk == "Low":
        summary = (
            "Only a few or no configured warning signs were detected. "
            "This does not guarantee that the content is safe."
        )

    else:
        summary = (
            "The content could not be assessed reliably."
        )

    explanations = []

    for item in indicators:
        detail = item.get(
            "detail", "Unknown indicator"
        )

        explanations.append({
            "indicator": detail,
            "source": item.get("source", "Unknown"),
            "explanation": explain_indicator(detail)
        })

    recommendations = [
        "Do not share passwords, OTPs or banking information.",
        "Verify unexpected requests through official channels.",
        "Avoid opening links from unknown senders.",
        "Do not download unexpected files.",
        "Use the official website or app when checking an account."
    ]

    return {
        "risk_level": risk,
        "risk_score": score,
        "summary": summary,
        "detected_warnings": explanations,
        "urls_found": urls_found,
        "recommendations": recommendations,
        "limitations": (
            "This explanation is based on configured detection rules. "
            "It does not independently verify whether content is malicious."
        )
    }


def explain_indicator(detail):

    text = detail.lower()

    if "urgency" in text or "pressure" in text:
        return (
            "Urgent language can pressure people into acting "
            "without checking whether a request is genuine."
        )

    if (
        "sensitive" in text
        or "password" in text
        or "otp" in text
    ):
        return (
            "Requests for private account information should "
            "always be verified through official channels."
        )

    if "http" in text or "https" in text:
        return (
            "The connection does not use HTTPS. "
            "This is a warning, but not proof of fraud."
        )

    if "ip address" in text:
        return (
            "The link uses a numerical IP address instead of "
            "a normal domain name. Check its source carefully."
        )

    if "subdomain" in text:
        return (
            "The URL contains several subdomain levels. "
            "Inspect the actual registered domain carefully."
        )

    if "long" in text:
        return (
            "The URL is unusually long. Its destination may be "
            "harder to inspect."
        )

    if "@" in detail:
        return (
            "The URL contains an @ symbol, which can sometimes "
            "make its destination misleading."
        )

    if "external link" in text:
        return (
            "A link was found in the message. Its presence alone "
            "does not mean it is unsafe."
        )

    return (
        "This warning was detected by CYVORA's local analysis rules. "
        "It should be reviewed before making a decision."
    )
