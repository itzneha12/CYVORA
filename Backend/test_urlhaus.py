
from urlhaus_checker import check_urlhaus

test_url = "https://example.com"

result = check_urlhaus(test_url)

print("\nCYVORA URLhaus API Test")
print("-----------------------")
print("URL:", test_url)
print("Status:", result["status"])
print("Message:", result["message"])
print("Full result:", result)
