
from urllib.parse import urlsplit, unquote
import ipaddress
import re


def analyze_url(url):

    indicators = []
    indicator_details = []
    score = 0

    def result(risk, points, warnings, message, details=None):
        return {
            "risk_level": risk,
            "risk_score": points,
            "indicators": warnings,
            "indicator_details": details or [],
            "message": message,
            "disclaimer": (
                "This is a preliminary heuristic assessment. "
                "It cannot confirm whether a URL is malicious."
            )
        }

    def add_warning(detail, points):
        nonlocal score

        score += points
        indicators.append(detail)

        if points >= 25:
            severity = "high"
        elif points >= 10:
            severity = "medium"
        else:
            severity = "low"

        indicator_details.append({
            "detail": detail,
            "points": points,
            "severity": severity
        })

    # 1. Validate input
    if not isinstance(url, str) or not url.strip():
        return result(
            "Unknown", 0,
            ["Empty or invalid URL"],
            "Please provide a valid URL."
        )

    url = url.strip()

    if len(url) > 2048:
        return result(
            "Unknown", 0,
            ["URL exceeds maximum supported length"],
            "The URL is too long to analyze."
        )

    if re.search(r"\s", url):
        return result(
            "Unknown", 0,
            ["URL contains whitespace"],
            "The URL format is invalid."
        )

    # 2. Add HTTPS if no scheme is supplied
    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname

        if parsed.scheme.lower() not in ("http", "https"):
            return result(
                "Unknown", 0,
                ["Unsupported URL scheme"],
                "Only HTTP and HTTPS URLs can be analyzed."
            )

        if not hostname:
            return result(
                "Unknown", 0,
                ["Invalid hostname"],
                "The URL could not be parsed."
            )

        hostname = hostname.lower().rstrip(".")

        # Validate port
        try:
            parsed.port
        except ValueError:
            return result(
                "Unknown", 0,
                ["Invalid port number"],
                "The URL contains an invalid port."
            )

        # 3. HTTP check
        if parsed.scheme.lower() == "http":
            add_warning(
                "URL does not use HTTPS",
                5
            )

        # 4. IP address check
        try:
            ipaddress.ip_address(hostname)

            add_warning(
                "URL uses an IP address instead of a domain name",
                25
            )

        except ValueError:
            pass

        # 5. Embedded username/password
        if parsed.username is not None or parsed.password is not None:
            add_warning(
                "URL contains embedded user information",
                25
            )

        # 6. Punycode hostname
        if "xn--" in hostname:
            add_warning(
                "Hostname contains an internationalized domain label",
                10
            )

        # 7. Long hostname
        if len(hostname) > 100:
            add_warning(
                "Unusually long hostname",
                10
            )

        # 8. Many subdomains
        if hostname.count(".") >= 4:
            add_warning(
                "Unusually many subdomains",
                10
            )

        # 9. Long URL
        if len(url) > 200:
            add_warning(
                "Unusually long URL",
                5
            )

        # 10. Suspiciously complex URL path
        decoded_path = unquote(parsed.path).lower()

        if re.search(
            r"(%[0-9a-f]{2}){3,}",
            parsed.path,
            re.IGNORECASE
        ):
            add_warning(
                "URL path contains repeated encoded characters",
                5
            )

        # 11. Multiple @ symbols in the original URL
        if url.count("@") > 1:
            add_warning(
                "URL contains multiple @ symbols",
                10
            )

        # 12. Final score
        score = min(score, 100)

        if score >= 60:
            risk = "High"
        elif score >= 30:
            risk = "Medium"
        else:
            risk = "Low"

        message = (
            "Potential warning signs detected."
            if indicators
            else "No configured warning signs detected."
        )

        return result(
            risk,
            score,
            indicators,
            message,
            indicator_details
        )

    except Exception:
        return result(
            "Unknown", 0,
            ["URL analysis failed"],
            "Unable to analyze this URL."
        )
