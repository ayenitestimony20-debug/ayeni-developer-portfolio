from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .detectors import run_detections
from .parsers import parse_files
from .reporting import build_report, write_csv, write_html, write_json


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tracelens", description="Local-first security event triage for supported log exports.")
    parser.add_argument("--version", action="version", version=f"TraceLens {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Parse local log files and generate an investigation report")
    scan.add_argument("files", nargs="+", type=Path, help="Linux auth.log, Windows Security JSON/JSONL export, or Nginx combined access log")
    scan.add_argument("--out", type=Path, default=Path("tracelens-report"), help="Output directory (default: ./tracelens-report)")
    scan.add_argument("--year", type=int, default=None, help="Year to apply to RFC3164 syslog timestamps that omit the year (default: current UTC year)")
    scan.add_argument("--fail-on-parse-issues", action="store_true", help="Return exit code 2 when any non-empty line could not be parsed")
    scan.add_argument("--strict", action="store_true", help="Return exit code 3 when no events were parsed")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = make_parser().parse_args(argv)
    if args.command == "scan":
        args.out.mkdir(parents=True, exist_ok=True)
        events, issues = parse_files(args.files, default_year=args.year)
        alerts = run_detections(events)
        report = build_report(events, alerts, issues)
        write_json(args.out / "report.json", report)
        write_html(args.out / "report.html", report)
        write_csv(args.out / "alerts.csv", alerts)
        print(json.dumps({"events_parsed": len(events), "alerts_generated": len(alerts), "parse_issues": len(issues),
                          "report_html": str(args.out / "report.html"), "report_json": str(args.out / "report.json"),
                          "alerts_csv": str(args.out / "alerts.csv")}, indent=2))
        if args.strict and not events:
            return 3
        if args.fail_on_parse_issues and issues:
            return 2
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
