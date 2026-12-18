
"""Offline tests for CYVORA's local analysis and Flask request validation."""

import unittest
from io import BytesIO
from unittest.mock import patch, MagicMock

from app import app
from message_checker import analyze_message
from url_checker import analyze_url


# ==========================================
# MESSAGE CHECKER TESTS
# ==========================================

class MessageCheckerTests(unittest.TestCase):

    def test_normal_message_has_no_configured_warnings(self):
        result = analyze_message("The school annual day is on Friday.")
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["indicators"], [])

    def test_urgent_otp_message_is_flagged(self):
        result = analyze_message("Urgent: share your OTP immediately")
        self.assertGreaterEqual(result["risk_score"], 30)
        self.assertTrue(result["indicators"])


# ==========================================
# URL CHECKER TESTS
# ==========================================

class URLCheckerTests(unittest.TestCase):

    def test_https_domain_has_no_configured_warnings(self):
        result = analyze_url("https://example.com")
        self.assertEqual(result["risk_level"], "Low")
        self.assertEqual(result["risk_score"], 0)

    def test_http_ip_address_is_flagged(self):
        result = analyze_url("http://192.0.2.10/login")
        self.assertEqual(result["risk_level"], "Medium")
        self.assertGreaterEqual(result["risk_score"], 30)

    def test_unsupported_scheme_is_unknown(self):
        result = analyze_url("ftp://example.com/file")
        self.assertEqual(result["risk_level"], "Unknown")

    def test_whitespace_is_rejected(self):
        result = analyze_url("https://example.com/path with space")
        self.assertEqual(result["risk_level"], "Unknown")

    def test_empty_url_is_rejected(self):
        result = analyze_url("")
        self.assertEqual(result["risk_level"], "Unknown")

    def test_url_without_scheme_is_accepted(self):
        result = analyze_url("example.com")
        self.assertEqual(result["risk_level"], "Low")

    def test_embedded_credentials_are_flagged(self):
        result = analyze_url("https://user:pass@example.com")
        self.assertTrue(result["indicators"])

    def test_punycode_hostname_is_flagged(self):
        result = analyze_url("https://xn--example-ova.com")
        self.assertTrue(result["indicators"])

    def test_long_url_is_analyzed(self):
        result = analyze_url(
            "https://example.com/" + "a" * 220
        )
        self.assertGreater(result["risk_score"], 0)


# ==========================================
# URLHAUS TESTS
# ==========================================

class URLhausTests(unittest.TestCase):

    @patch("urlhaus_checker.os.getenv", return_value=None)
    def test_missing_api_key_returns_unavailable(self, mock_env):
        from urlhaus_checker import check_urlhaus

        result = check_urlhaus("https://example.com")

        self.assertEqual(result["status"], "Unavailable")

    @patch("urlhaus_checker.requests.post")
    @patch("urlhaus_checker.os.getenv", return_value="test-key")
    def test_listed_url_is_detected(self, mock_env, mock_post):
        from urlhaus_checker import check_urlhaus

        response = MagicMock()
        response.json.return_value = {
            "query_status": "ok",
            "threat": "malware_download",
            "date_added": "2026-01-01",
            "url_status": "online",
            "tags": ["test"]
        }

        mock_post.return_value = response

        result = check_urlhaus("https://example.com/test")

        self.assertEqual(result["status"], "Listed")

    @patch("urlhaus_checker.requests.post")
    @patch("urlhaus_checker.os.getenv", return_value="test-key")
    def test_no_record_is_reported(self, mock_env, mock_post):
        from urlhaus_checker import check_urlhaus

        response = MagicMock()
        response.json.return_value = {
            "query_status": "no_results"
        }

        mock_post.return_value = response

        result = check_urlhaus("https://example.com")

        self.assertEqual(result["status"], "No Record")


# ==========================================
# QR CHECKER TESTS
# ==========================================

class QRCheckerTests(unittest.TestCase):

    @patch("qr_checker.os.path.isfile", return_value=False)
    def test_missing_image_returns_error(self, mock_file):
        from qr_checker import analyze_qr

        result = analyze_qr("missing.png")

        self.assertEqual(result["status"], "Error")

    @patch("qr_checker.os.path.isfile", return_value=True)
    @patch("qr_checker.cv2.imread", return_value=None)
    def test_unreadable_image_returns_error(self, mock_read, mock_file):
        from qr_checker import analyze_qr

        result = analyze_qr("sample.png")

        self.assertEqual(result["status"], "Error")

    @patch("qr_checker.os.path.isfile", return_value=True)
    @patch("qr_checker.cv2.imread", return_value=object())
    @patch("qr_checker.cv2.QRCodeDetector")
    def test_image_without_qr_returns_not_found(
        self, mock_detector, mock_read, mock_file
    ):
        from qr_checker import analyze_qr

        detector = MagicMock()
        detector.detectAndDecode.return_value = ("", None, None)
        mock_detector.return_value = detector

        result = analyze_qr("sample.png")

        self.assertEqual(result["status"], "Not Found")

    @patch("qr_checker.os.path.isfile", return_value=True)
    @patch("qr_checker.cv2.imread", return_value=object())
    @patch("qr_checker.cv2.QRCodeDetector")
    def test_url_qr_is_decoded_and_analyzed(
        self, mock_detector, mock_read, mock_file
    ):
        from qr_checker import analyze_qr

        detector = MagicMock()
        detector.detectAndDecode.return_value = (
            "https://example.com",
            None,
            None
        )
        mock_detector.return_value = detector

        result = analyze_qr("sample.png")

        self.assertEqual(result["status"], "Success")
        self.assertEqual(result["type"], "URL")
        self.assertEqual(
            result["decoded_content"],
            "https://example.com"
        )


# ==========================================
# RISK ENGINE TESTS
# ==========================================

class RiskEngineTests(unittest.TestCase):

    @patch("risk_engine.check_urlhaus")
    @patch("risk_engine.analyze_url")
    @patch("risk_engine.analyze_message")
    def test_message_without_url_is_analyzed(
        self, mock_message, mock_url, mock_urlhaus
    ):
        from risk_engine import analyze_content

        mock_message.return_value = {"indicators": []}

        result = analyze_content("Hello, have a nice day.")

        self.assertEqual(result["total_urls_found"], 0)
        self.assertEqual(result["risk_level"], "Low")
        mock_url.assert_not_called()
        mock_urlhaus.assert_not_called()

    @patch("risk_engine.check_urlhaus")
    @patch("risk_engine.analyze_url")
    @patch("risk_engine.analyze_message")
    def test_listed_url_produces_high_risk(
        self, mock_message, mock_url, mock_urlhaus
    ):
        from risk_engine import analyze_content

        mock_message.return_value = {"indicators": []}

        mock_url.return_value = {
            "risk_level": "Low",
            "risk_score": 0,
            "indicators": [],
            "indicator_details": []
        }

        mock_urlhaus.return_value = {
            "status": "Listed",
            "message": "Test record"
        }

        result = analyze_content(
            "Please check https://example.com/test"
        )

        self.assertEqual(result["risk_level"], "High")
        self.assertGreaterEqual(result["risk_score"], 60)
        self.assertEqual(result["total_urls_found"], 1)


# ==========================================
# FLASK API VALIDATION TESTS
# ==========================================

class APIValidationTests(unittest.TestCase):

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_health_route(self):
       response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["project"], "CYVORA")

    def test_missing_content_is_rejected(self):
        response = self.client.post(
            "/analyze",
            data={"type": "message"}
        )
        self.assertEqual(response.status_code, 400)

    def test_invalid_type_is_rejected(self):
        response = self.client.post(
            "/analyze",
            data={"type": "unknown", "content": "hello"}
        )
        self.assertEqual(response.status_code, 400)

    def test_unsupported_qr_extension_is_rejected(self):
        response = self.client.post(
            "/analyze",
            data={
                "type": "qr",
                "file": (BytesIO(b"not an image"), "sample.gif")
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)

    @patch("app.analyze_input")
    def test_message_request_reaches_analyzer(self, mock_analyze):
        mock_analyze.return_value = {
            "input_type": "Message",
            "analysis": {}
        }

        response = self.client.post(
            "/analyze",
            data={
                "type": "message",
                "content": "Hello there"
            }
        )

        self.assertEqual(response.status_code, 200)
        mock_analyze.assert_called_once_with(
            "message",
            "Hello there"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
