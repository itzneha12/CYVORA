
from message_checker import analyze_message
from url_checker import analyze_url
from urlhaus_checker import check_urlhaus
import re


def analyze_content(content):

    message_result = analyze_message(content)

    urls = re.findall(
        r'https?://[^\s<>"\']+',
        content,
        re.IGNORECASE
    )

    url_results = []

    for url in urls:

        # Local URL analysis
        result = analyze_url(url)

        # Threat intelligence lookup
        urlhaus_result = check_urlhaus(url)

        result["urlhaus"] = urlhaus_result

        url_results.append({
            "url": url,
            "risk_level": result["risk_level"],
            "risk_score": result["risk_score"],
            "indicators": result["indicators"],
            "indicator_details": result.get(
                "indicator_details", []
            ),
            "urlhaus": urlhaus_result
        })

    evidence = []

    # Message evidence
    for item in message_result["indicators"]:

        evidence.append({
            "source": "Message",
            "type": item["type"],
            "detail": item["detail"],
            "severity": item["severity"]
        })

    # URL evidence
    for item in url_results:

        details = item.get("indicator_details", [])

        for warning in details:

            evidence.append({
                "source": "URL",
                "type": "URL warning",
                "detail": warning["detail"],
                "severity": warning["severity"]
            })

        # Known malware record
        if item["urlhaus"]["status"] == "Listed":

            evidence.append({
                "source": "URLhaus",
                "type": "Known malware record",
                "detail": (
                    "URL is listed in URLhaus malware records."
                ),
                "severity": "high"
            })

    # Severity-weighted unique evidence
    weights = {
        "high": 30,
        "medium": 15,
        "low": 5
    }

    score = 0
    seen = set()

    for item in evidence:

        key = (
            item["source"],
            item["type"],
            item["detail"].lower()
        )

        if key in seen:
            continue

        seen.add(key)

        score += weights.get(
            item["severity"].lower(), 5
        )

    score = min(score, 100)

    # URLhaus confirmed listing
    known_malware_found = any(
        item["urlhaus"]["status"] == "Listed"
        for item in url_results
    )

    if known_malware_found:
        score = max(score, 60)

    # Final risk classification
    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "project": "CYVORA",
        "risk_level": risk,
        "risk_score": score,
        "message_analysis": message_result,
        "url_analysis": url_results,
        "total_urls_found": len(url_results),
        "indicators": evidence,
        "scoring_method": "Severity-weighted unique evidence",
        "disclaimer": (
            "This is a preliminary assessment combining local "
            "heuristics and URLhaus records. No Record does not "
            "guarantee that a URL is safe."
        )
    }
