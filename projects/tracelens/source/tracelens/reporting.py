from __future__ import annotations

import csv
import html
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .models import Alert, Event, ParseIssue

SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:password|passwd|token|api[_-]?key|client[_-]?secret)\s*[=:]\s*)[^\s,;]+"), r"\1[REDACTED]"),
]


def redact(value: str) -> str:
    result = value
    for pattern, replacement in SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def build_report(events: list[Event], alerts: list[Alert], issues: list[ParseIssue]) -> dict[str, Any]:
    by_source = Counter(event.source_type for event in events)
    return {
        "product": "TraceLens",
        "report_version": 1,
        "scope": "Local log files supplied by the analyst. This report does not represent live monitoring.",
        "summary": {
            "events_parsed": len(events),
            "alerts_generated": len(alerts),
            "parse_issues": len(issues),
            "events_by_source": dict(sorted(by_source.items())),
            "alerts_by_severity": dict(sorted(Counter(alert.severity for alert in alerts).items())),
        },
        "events": [
            {**event.to_dict(), "raw": redact(event.raw), "details": redact(event.details)}
            for event in events
        ],
        "alerts": [
            {
                **alert.to_dict(),
                "evidence": [
                    {**event.to_dict(), "raw": redact(event.raw), "details": redact(event.details)}
                    for event in alert.evidence
                ],
            }
            for alert in alerts
        ],
        "parse_issues": [issue.to_dict() for issue in issues],
        "analyst_note": "Detection output is a lead for human review, not a verdict that an incident occurred.",
    }


def write_json(path: Path, report: dict[str, Any]) -> None:
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_csv(path: Path, alerts: list[Alert]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["rule_id", "title", "severity", "confidence", "source_ip", "username", "first_seen", "last_seen", "mitre_technique", "summary", "evidence_count"])
        writer.writeheader()
        for alert in alerts:
            writer.writerow({"rule_id": alert.rule_id, "title": alert.title, "severity": alert.severity,
                "confidence": alert.confidence, "source_ip": alert.source_ip or "", "username": alert.username or "",
                "first_seen": alert.first_seen.isoformat(), "last_seen": alert.last_seen.isoformat(),
                "mitre_technique": alert.mitre_technique, "summary": alert.summary,
                "evidence_count": len(alert.evidence)})


def render_html(report: dict[str, Any]) -> str:
    summary = report["summary"]
    cards = []
    for alert in report["alerts"]:
        evidence = "".join(
            "<tr><td>" + html.escape(item["timestamp"]) + "</td><td>" + html.escape(item["source_file"]) +
            ":" + str(item["line_number"]) + "</td><td>" + html.escape(redact(item["details"])) +
            "</td><td><code>" + html.escape(redact(item["raw"])) + "</code></td></tr>"
            for item in alert["evidence"]
        )
        checks = "".join("<li>" + html.escape(check) + "</li>" for check in alert["recommended_checks"])
        cards.append(f"""
        <article class="alert">
          <div class="alert-head"><span class="severity {html.escape(alert['severity'].lower())}">{html.escape(alert['severity'])}</span><span class="rule">{html.escape(alert['rule_id'])}</span><span class="confidence">Confidence: {html.escape(alert['confidence'])}</span></div>
          <h2>{html.escape(alert['title'])}</h2><p>{html.escape(alert['summary'])}</p>
          <dl><div><dt>Source IP</dt><dd>{html.escape(alert['source_ip'] or 'Not available')}</dd></div><div><dt>Account</dt><dd>{html.escape(alert['username'] or 'Not resolved')}</dd></div><div><dt>MITRE ATT&CK</dt><dd>{html.escape(alert['mitre_technique'])}</dd></div><div><dt>Analyst disposition</dt><dd>Needs analyst review</dd></div></dl>
          <h3>Recommended verification</h3><ol>{checks}</ol>
          <details><summary>Evidence ({len(alert['evidence'])} events)</summary><div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Source line</th><th>Parsed detail</th><th>Redacted raw evidence</th></tr></thead><tbody>{evidence}</tbody></table></div></details>
        </article>""")
    if not cards:
        cards.append('<p class="empty">No configured detections matched this input. This does not prove the logs are clean; review parser coverage and the source scope.</p>')
    issue_rows = "".join("<li>" + html.escape(i["source_file"]) + ":" + str(i["line_number"]) + " — " + html.escape(i["reason"]) + "</li>" for i in report["parse_issues"])
    severity = " · ".join(f"{html.escape(k)} {v}" for k, v in summary["alerts_by_severity"].items()) or "None"
    sources = " · ".join(f"{html.escape(k)} {v}" for k, v in summary["events_by_source"].items()) or "None"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>TraceLens investigation report</title>
<style>
:root{{font-family:Inter,Segoe UI,Arial,sans-serif;color:#172033;background:#f3f6fa}}*{{box-sizing:border-box}}body{{margin:0}}header{{background:#101d33;color:#fff;padding:30px max(22px,calc((100vw - 1060px)/2))}}header p{{color:#b7c5d9;max-width:760px;line-height:1.55}}main{{max-width:1060px;margin:26px auto;padding:0 18px}}.stats{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}}.stat,.alert,.issues{{background:#fff;border:1px solid #dfe6ef;border-radius:13px;padding:18px;box-shadow:0 5px 20px #14213b08}}.stat strong{{display:block;font-size:26px}}.stat span,dt,.muted{{color:#63728a;font-size:12px}}.alert{{margin-top:16px}}.alert h2{{margin:12px 0 8px;font-size:20px}}.alert p{{line-height:1.55;color:#43516a}}.alert-head{{display:flex;gap:12px;align-items:center;flex-wrap:wrap}}.severity{{font-size:11px;font-weight:800;letter-spacing:.06em;padding:5px 8px;border-radius:20px;background:#e7eef7}}.severity.high{{background:#ffe7e5;color:#a12920}}.severity.medium{{background:#fff1d4;color:#875300}}.rule,.confidence{{font-size:12px;color:#61708a}}dl{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;border-block:1px solid #e7edf4;padding:12px 0}}dt{{margin-bottom:4px}}dd{{margin:0;font-size:13px;overflow-wrap:anywhere}}li{{margin:6px 0;line-height:1.5}}details{{margin-top:14px}}summary{{cursor:pointer;font-weight:650}}.table-wrap{{overflow:auto;margin-top:10px}}table{{border-collapse:collapse;min-width:760px;width:100%;font-size:12px}}th,td{{border:1px solid #e3eaf2;padding:8px;text-align:left;vertical-align:top}}th{{background:#f1f5fa}}code{{white-space:pre-wrap;overflow-wrap:anywhere}}.issues{{margin-top:16px}}.empty{{padding:22px;background:white;border-radius:12px}}footer{{max-width:1060px;margin:26px auto 50px;padding:0 18px;color:#63728a;font-size:12px}}@media(max-width:650px){{.stats{{grid-template-columns:repeat(2,minmax(0,1fr))}}dl{{grid-template-columns:repeat(2,minmax(0,1fr))}}header{{padding:24px 20px}}}}
</style></head><body><header><p>LOCAL SECURITY INVESTIGATION · TRACELENS</p><h1>Security event triage report</h1><p>{html.escape(report['scope'])}</p><p>Detection output is a lead for human review, not a verdict that an incident occurred.</p></header><main>
<section class="stats"><div class="stat"><strong>{summary['events_parsed']}</strong><span>Events parsed</span></div><div class="stat"><strong>{summary['alerts_generated']}</strong><span>Alerts generated</span></div><div class="stat"><strong>{summary['parse_issues']}</strong><span>Parse issues</span></div><div class="stat"><strong>{len(report['alerts'])}</strong><span>Items needing review</span></div></section>
<p class="muted">Sources: {sources} · Alert severity: {severity}</p>{''.join(cards)}
<section class="issues"><h2>Parsed event timeline ({len(report['events'])} events)</h2><p>All normalized events are shown, including events that did not trigger a rule. Raw log fields are redacted for common secret patterns.</p><details><summary>Open event timeline</summary><div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Source</th><th>Event</th><th>Outcome</th><th>User</th><th>Source IP</th><th>Evidence</th></tr></thead><tbody>{''.join('<tr><td>' + html.escape(e['timestamp']) + '</td><td>' + html.escape(e['source_type']) + '</td><td>' + html.escape(e['event_type']) + '</td><td>' + html.escape(e['outcome']) + '</td><td>' + html.escape(e['username'] or '') + '</td><td>' + html.escape(e['source_ip'] or '') + '</td><td><code>' + html.escape(redact(e['raw'])) + '</code></td></tr>' for e in report['events'])}</tbody></table></div></details></section>
<section class="issues"><h2>Parser coverage and limitations</h2><p>Unrecognised or malformed non-empty lines are listed below. A parser issue is a visibility gap, not a harmless event.</p>{'<ul>' + issue_rows + '</ul>' if issue_rows else '<p>No parse issues.</p>'}</section>
</main><footer>Generated locally by TraceLens. Input files are not uploaded or transmitted by this tool. Confirm host time zones, log completeness, asset criticality and approved change activity before closing an alert.</footer></body></html>"""


def write_html(path: Path, report: dict[str, Any]) -> None:
    path.write_text(render_html(report), encoding="utf-8")
