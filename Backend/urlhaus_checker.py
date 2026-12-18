
import os
import requests
from dotenv import load_dotenv

load_dotenv()

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"

def check_urlhaus(url):

    api_key = os.getenv("URLHAUS_AUTH_KEY")

    if not api_key:
        return {
            "status": "Unavailable",
            "message": "URLhaus API key is not configured."
        }

    try:
        response = requests.post(
            URLHAUS_API,
            data={"url": url},
            headers={"Auth-Key": api_key},
            timeout=10
        )

        response.raise_for_status()
        data = response.json()

        if data.get("query_status") == "ok":
            return {
                "status": "Listed",
                "message": "This URL appears in URLhaus malware records.",
                "threat": data.get("threat"),
                "date_added": data.get("date_added"),
                "url_status": data.get("url_status"),
                "tags": data.get("tags") or []
            }

        if data.get("query_status") == "no_results":
            return {
                "status": "No Record",
                "message": "No matching URLhaus record was found."
            }

        return {
            "status": "Unavailable",
            "message": "URLhaus returned an unexpected response."
        }

    except requests.Timeout:
        return {
            "status": "Unavailable",
            "message": "URLhaus request timed out."
        }

    except requests.RequestException:
        return {
            "status": "Unavailable",
            "message": "Could not connect to URLhaus."
        }

    except ValueError:
        return {
            "status": "Unavailable",
            "message": "URLhaus returned an invalid response."
        }
