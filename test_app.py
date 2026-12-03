import unittest
from app import app
import database as db

class PhishGuardTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_health(self):
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_empty_url_rejected(self):
        self.assertEqual(self.client.post("/api/scan/url", json={"url":""}).status_code, 400)

    def test_empty_email_rejected(self):
        self.assertEqual(self.client.post("/api/scan/email", json={"text":""}).status_code, 400)

    def test_url_scan_and_persistence(self):
        response = self.client.post("/api/scan/url", json={"url":"http://paypal-security-update.xyz/login.php"})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertIn("risk_score", body)
        self.assertIn("scan_id", body)
        self.assertIsNotNone(db.get_scan(body["scan_id"]))

    def test_email_scan_and_persistence(self):
        response = self.client.post("/api/scan/email", json={"text":"URGENT! Verify your account password immediately using this link http://example.test"})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertGreaterEqual(body["risk_score"], 35)
        self.assertIsNotNone(db.get_scan(body["scan_id"]))

    def test_password_expiry_phishing_sample(self):
        sample = ("From: it-helpdesk@uet-edu-support.test\n"
                  "Subject: Password expires today - action required\n\n"
                  "Your university email password expires today. Click here to keep\n"
                  "your current password:\n\n"
                  "http://uet-portal-login.test/reset\n\n"
                  "Do not ignore this message.")
        response = self.client.post("/api/scan/email", json={"text": sample})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertGreaterEqual(body["risk_score"], 65)
        self.assertIn(body["risk_level"], ["High Risk", "Suspicious"])
        rules = {flag["rule"] for flag in body["flags"]}
        self.assertIn("Request for credentials or sensitive data", rules)
        self.assertIn("Credential request paired with link", rules)
        self.assertIn("Reserved .test domain", rules)

    def test_benign_password_mention_is_not_automatically_high_risk(self):
        sample = "Hi team, I changed my password during the normal account maintenance window. No action is needed."
        response = self.client.post("/api/scan/email", json={"text": sample})
        self.assertEqual(response.status_code, 200)
        self.assertLess(response.get_json()["risk_score"], 35)

    def test_shortened_link_is_flagged(self):
        sample = "Please review this unexpected document: https://bit.ly/secure-doc"
        response = self.client.post("/api/scan/email", json={"text": sample})
        self.assertEqual(response.status_code, 200)
        rules = {flag["rule"] for flag in response.get_json()["flags"]}
        self.assertIn("URL shortener detected", rules)

    def test_stats_and_history(self):
        self.assertEqual(self.client.get("/api/stats").status_code, 200)
        self.assertIn("scans", self.client.get("/api/history").get_json())

if __name__ == "__main__":
    unittest.main()


def test_email_ml_model_predictions():
    """Smoke-test the separately trained email text model."""
    from email_ml import predict_email
    phishing = "Urgent: your mailbox password expires today. Verify your login at http://account-secure-login.test/reset within 24 hours."
    legitimate = "Your monthly statement is ready in the official app. We will never ask you to share your password or verification code."
    phish_result = predict_email(phishing)
    safe_result = predict_email(legitimate)
    assert phish_result["available"] is True
    assert safe_result["available"] is True
    assert phish_result["phishing_probability"] > safe_result["phishing_probability"]
