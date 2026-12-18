
from url_checker import analyze_url

test_urls = [
    "https://www.google.com",
    "http://example.com/login",
    "http://192.168.1.1/verify",
    "https://example.com"
]

for url in test_urls:
    result = analyze_url(url)

    print("\nURL:", url)
    print("Risk:", result["risk_level"])
    print("Score:", result["risk_score"])
    print("Indicators:", result["indicators"])
