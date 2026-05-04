# PhishGuard - Explainable Phishing Risk Analyzer

PhishGuard is a cybersecurity portfolio project that analyzes URLs and raw email
messages for phishing indicators. It produces a risk score, severity label, and
human-readable evidence so the result is useful for analysts, not just a black
box prediction.

## Why This Project Looks Good On A Resume

- Built a Python-based phishing detection tool that performs URL, domain, and
  email-header analysis with explainable risk scoring.
- Implemented indicators for suspicious domains, credential-harvesting terms,
  URL obfuscation, risky redirects, SPF/DKIM/DMARC authentication failures, and
  mismatched sender/reply-to headers.
- Designed a CLI workflow that supports single URLs, batch URL files, and raw
  `.eml` email samples with JSON reporting for SOC-style triage.
- Added automated unit tests and sample phishing/benign inputs to demonstrate
  repeatable validation.

## Features

- URL risk scoring with clear analyst-friendly findings.
- Email phishing analysis for headers, links, authentication results, and body
  language.
- Batch scanning from a text file.
- JSON output for integration with dashboards or SIEM pipelines.
- No external dependencies required.

## Quick Start

Install Python 3.11 or newer. On Windows, use `py` if your `python` command
points to the Microsoft Store alias.

```powershell
python -m phishguard --url "http://login.secure.paypal.verify.example.xyz/verify?account=limited&redirect=https%3A%2F%2Fpaypal.com"
python -m phishguard --url-file samples/urls.txt --json
python -m phishguard --email samples/suspicious.eml
```

Windows launcher alternative:

```powershell
py -m phishguard --url "http://login.secure.paypal.verify.example.xyz/verify?account=limited&redirect=https%3A%2F%2Fpaypal.com"
```

Run tests:

```powershell
python -m unittest discover -s tests
```

## Example Output

```text
Target: http://login.secure.paypal.verify.example.xyz/verify?account=limited&redirect=https%3A%2F%2Fpaypal.com
Risk: 82/100 HIGH

Findings:
- URL does not use HTTPS (+12) [http]
- Domain uses a commonly abused top-level domain (+10) [xyz]
- Suspicious subdomain depth (+10) [4 labels before registered domain]
- Brand keyword found outside registered domain (+20) [paypal]
- Credential harvesting keyword in path/query (+12) [account]
- URL contains redirect-style query parameter (+10) [account=limited&redirect=https%3A%2F%2Fpaypal.com]
- URL contains heavy percent encoding (+8) [3 encoded bytes]
```

## Project Structure

```text
phishguard/
  __main__.py        CLI entry point
  analyzer.py        URL and email scoring logic
  models.py          Report and finding dataclasses
samples/
  suspicious.eml     Example phishing-style email
  benign.eml         Example legitimate-style email
  urls.txt           Batch URL sample
tests/
  test_analyzer.py   Unit tests
```

## Resume Line

**PhishGuard - Explainable Phishing Risk Analyzer:** Built a Python CLI tool to
detect phishing risk in URLs and emails using domain, header, authentication,
and content-based indicators; generated analyst-friendly JSON reports and added
unit tests for validation.

## Interview Talking Points

- Explainable scoring is useful in security operations because analysts need to
  understand why something is risky before taking action.
- The project avoids external dependencies, which makes it easy to run in
  restricted environments.
- The scoring model can be extended with threat-intelligence feeds, WHOIS/domain
  age checks, sandbox detonation, or a machine-learning classifier.
