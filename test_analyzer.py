import unittest

from phishguard import EmailAnalyzer, UrlAnalyzer


class UrlAnalyzerTests(unittest.TestCase):
    def test_suspicious_url_scores_medium_or_high(self):
        report = UrlAnalyzer().analyze("http://secure-login-paypal.example.com/verify?account=limited")

        self.assertGreaterEqual(report.score, 40)
        self.assertIn(report.severity, {"MEDIUM", "HIGH"})
        self.assertTrue(any(finding.category == "content" for finding in report.findings))

    def test_benign_url_scores_low(self):
        report = UrlAnalyzer().analyze("https://www.microsoft.com/security")

        self.assertLess(report.score, 20)


class EmailAnalyzerTests(unittest.TestCase):
    def test_email_auth_failure_and_bad_link_scores_high(self):
        raw_email = """From: Example <security@example.com>
Reply-To: Help <help@temporary-login.xyz>
Subject: Urgent account suspended
Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail
Content-Type: text/plain; charset=utf-8

Verify now: http://secure-login-paypal.example.com/verify?account=limited
"""
        report = EmailAnalyzer().analyze(raw_email)

        self.assertGreaterEqual(report.score, 70)
        self.assertEqual(report.severity, "HIGH")
        self.assertTrue(any(finding.category == "authentication" for finding in report.findings))


if __name__ == "__main__":
    unittest.main()
