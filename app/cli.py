"""
Command-line entry point for the deliverability checker.

Same checker.run_full_check core as the web app. This just formats
the result for a terminal instead of a browser, and supports checking
a batch of domains from a file for real campaign-infrastructure audits.

Usage:
    python -m app.cli example.com
    python -m app.cli example.com --selector google
    python -m app.cli --file domains.txt
"""

from __future__ import annotations

import argparse
import logging
import sys

from app.checker import DomainReport, run_full_check

logger = logging.getLogger(__name__)

CHECK_LABELS = [
    ("spf", "SPF"),
    ("dmarc", "DMARC"),
    ("dkim", "DKIM"),
    ("mx", "MX"),
    ("blacklist", "Blacklist"),
]


def format_report(report: DomainReport) -> str:
    lines = [f"\n{report.domain}  -  score {report.score}/100 (grade {report.grade})"]
    for attr, label in CHECK_LABELS:
        result = getattr(report, attr)
        mark = "PASS" if result.passed else "FAIL"
        lines.append(f"  [{mark}] {label:<10} {result.detail}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Cold email domain deliverability checker")
    parser.add_argument("domain", nargs="?", help="single domain to check, e.g. example.com")
    parser.add_argument("--selector", help="DKIM selector to check, if known")
    parser.add_argument("--file", help="path to a text file with one domain per line")
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="show debug logs, including every DNS lookup that found no record",
    )
    args = parser.parse_args()

    # Logs go to stderr so they never mix with the report on stdout.
    # Default is WARNING: normal runs only show lookups that actually failed.
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    if not args.domain and not args.file:
        parser.error("provide a domain or --file")

    domains: list[str] = []
    if args.domain:
        domains.append(args.domain)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as f:
                domains.extend(line.strip() for line in f if line.strip())
        except OSError as e:
            logger.error("Could not read domain file %s: %s", args.file, e)
            return 2

    exit_code = 0
    for domain in domains:
        try:
            report = run_full_check(domain, dkim_selector=args.selector)
        except Exception:
            # One bad domain shouldn't abort a whole batch audit.
            logger.exception("Check failed for %s, skipping", domain)
            exit_code = 1
            continue
        print(format_report(report))
        if report.score < 60:
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
