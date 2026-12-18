
import re
from urllib.parse import urlparse


def analyze_message(message):
    indicators = []
    score = 0

    text = message.lower()

    # 1. Detect urgency
    urgency_words = [
        "urgent", "immediately", "act now",
        "limited time", "expires today",
        "within 24 hours"
    ]

    for word in urgency_words:
        if word in text:
            indicators.append({
                "type": "Urgency",
                "detail": f"Pressure language detected: '{word}'",
                "severity": "medium"
            })
            score += 15
            break

    # 2. Detect sensitive information requests
    sensitive_words = [
        "password", "otp", "pin",
        "bank details", "credit card",
        "account number"
    ]

    for word in sensitive_words:
        if word in text:
            indicators.append({
                "type": "Sensitive information",
                "detail": f"Possible request involving '{word}'",
                "severity": "high"
            })
            score += 30
            break

    # 3. Detect suspicious promises or rewards
    reward_words = [
        "you won", "free prize", "claim reward",
        "lottery winner", "cash prize"
    ]

    for word in reward_words:
        if word in text:
            indicators.append({
                "type": "Suspicious offer",
                "detail": f"Unusual reward language detected: '{word}'",
                "severity": "medium"
            })
            score += 20
            break

    # 4. Extract URLs without opening them
    urls = re.findall(r'https?://[^\s<>"\']+', message)

    for url in urls:
        domain = urlparse(url).hostname or "Unknown"

        indicators.append({
            "type": "External link",
            "detail": f"Link found: {domain}",
            "severity": "medium"
        })
        score += 15

    # 5. Calculate preliminary risk
    score = min(score, 100)

    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "risk_level": risk,
        "risk_score": score,
        "indicators": indicators,
        "message": "Potential warning signs found."
        if indicators else
        "No configured warning signs detected.",
        "disclaimer": (
            "This is a preliminary heuristic assessment, "
            "not proof that a message is safe or fraudulent."
        )
    }
