import re
from email import policy
from email.parser import Parser
from html import unescape
from urllib.parse import parse_qs, unquote, urlparse

from .models import Finding, Report


BRAND_KEYWORDS = {
    "amazon",
    "apple",
    "bank",
    "chase",
    "facebook",
    "google",
    "instagram",
    "microsoft",
    "netflix",
    "office365",
    "paypal",
    "wellsfargo",
}

CREDENTIAL_KEYWORDS = {
    "account",
    "billing",
    "confirm",
    "login",
    "password",
    "recover",
    "secure",
    "signin",
    "update",
    "verify",
}

RISKY_TLDS = {"click", "country", "download", "gq", "info", "link", "tk", "top", "work", "xyz", "zip"}
URL_RE = re.compile(r"https?://[^\s<>\"]+", re.IGNORECASE)


def severity_for(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 15:
        return "LOW"
    return "INFO"


def clamp_score(points: int) -> int:
    return max(0, min(100, points))


class UrlAnalyzer:
    def analyze(self, raw_url: str) -> Report:
        url = raw_url.strip()
        parsed = urlparse(url)
        findings: list[Finding] = []

        if not parsed.scheme or not parsed.netloc:
            findings.append(Finding("format", "URL is missing scheme or host", 25, url))
            return self._report(url, findings)

        host = parsed.hostname or ""
        decoded_path = unquote(parsed.path + "?" + parsed.query).lower()
        host_labels = [label for label in host.lower().split(".") if label]
        registered_domain = ".".join(host_labels[-2:]) if len(host_labels) >= 2 else host.lower()

        if parsed.scheme != "https":
            findings.append(Finding("transport", "URL does not use HTTPS", 12, parsed.scheme))

        if self._host_is_ip(host):
            findings.append(Finding("host", "URL uses an IP address instead of a domain", 18, host))

        if "@" in parsed.netloc:
            findings.append(Finding("obfuscation", "URL contains @ in authority section", 18, parsed.netloc))

        if "-" in registered_domain:
            findings.append(Finding("domain", "Registered domain contains hyphenation", 7, registered_domain))

        tld = host_labels[-1] if host_labels else ""
        if tld in RISKY_TLDS:
            findings.append(Finding("domain", "Domain uses a commonly abused top-level domain", 10, tld))

        subdomain_depth = max(0, len(host_labels) - 2)
        if subdomain_depth >= 3:
            findings.append(
                Finding(
                    "domain",
                    "Suspicious subdomain depth",
                    10,
                    f"{subdomain_depth} labels before registered domain",
                )
            )

        for brand in sorted(BRAND_KEYWORDS):
            if brand in host.lower() and brand not in registered_domain:
                findings.append(Finding("impersonation", "Brand keyword found outside registered domain", 20, brand))
                break

        for keyword in sorted(CREDENTIAL_KEYWORDS):
            if keyword in decoded_path:
                findings.append(Finding("content", "Credential harvesting keyword in path/query", 12, keyword))
                break

        if len(url) > 120:
            findings.append(Finding("obfuscation", "URL is unusually long", 8, f"{len(url)} characters"))

        params = parse_qs(parsed.query)
        if any(key.lower() in {"redirect", "return", "returnurl", "url", "next"} for key in params):
            findings.append(Finding("redirect", "URL contains redirect-style query parameter", 10, parsed.query))

        encoded_count = url.count("%")
        if encoded_count >= 3:
            findings.append(Finding("obfuscation", "URL contains heavy percent encoding", 8, f"{encoded_count} encoded bytes"))

        return self._report(url, findings)

    def _report(self, target: str, findings: list[Finding]) -> Report:
        score = clamp_score(sum(finding.points for finding in findings))
        return Report(target=target, score=score, severity=severity_for(score), findings=findings)

    @staticmethod
    def _host_is_ip(host: str) -> bool:
        parts = host.split(".")
        return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


class EmailAnalyzer:
    def __init__(self) -> None:
        self.url_analyzer = UrlAnalyzer()

    def analyze(self, raw_email: str) -> Report:
        message = Parser(policy=policy.default).parsestr(raw_email)
        sender = message.get("From", "")
        reply_to = message.get("Reply-To", "")
        subject = message.get("Subject", "")
        auth_results = message.get("Authentication-Results", "")
        body = self._extract_body(message)
        findings: list[Finding] = []

        target = subject or sender or "email message"

        if reply_to and self._domain_from_header(sender) != self._domain_from_header(reply_to):
            findings.append(Finding("headers", "Reply-To domain differs from From domain", 18, f"{sender} -> {reply_to}"))

        auth_lower = auth_results.lower()
        if "spf=fail" in auth_lower or "dkim=fail" in auth_lower or "dmarc=fail" in auth_lower:
            findings.append(Finding("authentication", "Email authentication failure detected", 24, auth_results))
        elif not auth_results:
            findings.append(Finding("authentication", "Authentication-Results header is missing", 8))

        urgent_terms = ["urgent", "immediately", "suspended", "locked", "limited", "final notice"]
        body_subject = f"{subject}\n{body}".lower()
        for term in urgent_terms:
            if term in body_subject:
                findings.append(Finding("social-engineering", "Urgency or account-threat language detected", 10, term))
                break

        links = URL_RE.findall(unescape(body))
        if not links:
            findings.append(Finding("content", "Email contains no visible links to inspect", 2))

        for link in links[:5]:
            url_report = self.url_analyzer.analyze(link)
            if url_report.score >= 40:
                findings.append(
                    Finding(
                        "links",
                        "Embedded URL has phishing indicators",
                        min(35, url_report.score // 2),
                        f"{link} scored {url_report.score}",
                    )
                )
                break

        if len(links) > 5:
            findings.append(Finding("links", "Email contains many links", 6, f"{len(links)} links"))

        score = clamp_score(sum(finding.points for finding in findings))
        return Report(target=target, score=score, severity=severity_for(score), findings=findings)

    @staticmethod
    def _extract_body(message) -> str:
        if message.is_multipart():
            parts = []
            for part in message.walk():
                if part.get_content_type() in {"text/plain", "text/html"}:
                    parts.append(part.get_content())
            return "\n".join(parts)
        return message.get_content()

    @staticmethod
    def _domain_from_header(header: str) -> str:
        match = re.search(r"@([A-Za-z0-9.-]+)", header)
        return match.group(1).lower() if match else ""
