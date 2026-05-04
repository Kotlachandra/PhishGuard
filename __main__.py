import argparse
import json
from pathlib import Path

from .analyzer import EmailAnalyzer, UrlAnalyzer
from .models import Report


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze URLs and emails for phishing risk.")
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument("--url", help="Single URL to analyze")
    input_group.add_argument("--url-file", help="Text file containing one URL per line")
    input_group.add_argument("--email", help="Path to a raw .eml email file")
    parser.add_argument("--json", action="store_true", help="Print reports as JSON")
    args = parser.parse_args()

    reports = collect_reports(args)
    if args.json:
        print(json.dumps([report.to_dict() for report in reports], indent=2))
    else:
        for index, report in enumerate(reports):
            if index:
                print()
            print_report(report)
    return 0


def collect_reports(args) -> list[Report]:
    if args.url:
        return [UrlAnalyzer().analyze(args.url)]

    if args.url_file:
        path = Path(args.url_file)
        urls = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
        return [UrlAnalyzer().analyze(url) for url in urls if url and not url.startswith("#")]

    email_path = Path(args.email)
    return [EmailAnalyzer().analyze(email_path.read_text(encoding="utf-8"))]


def print_report(report: Report) -> None:
    print(f"Target: {report.target}")
    print(f"Risk: {report.score}/100 {report.severity}")
    if not report.findings:
        print("Findings: No notable phishing indicators found.")
        return

    print("Findings:")
    for finding in report.findings:
        evidence = f" [{finding.evidence}]" if finding.evidence else ""
        print(f"- {finding.message} (+{finding.points}){evidence}")


if __name__ == "__main__":
    raise SystemExit(main())
