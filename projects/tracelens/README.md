# TraceLens — Security Event Triage Lab

TraceLens is a lightweight, local-first security log investigation workbench for junior SOC and blue-team practice. It parses selected Linux authentication logs, Windows Security JSON/JSONL exports and Nginx access logs; normalizes records; correlates transparent rules; and writes HTML, JSON and CSV evidence reports.

## What it demonstrates

- Python log parsing and normalization for three common source families.
- Seven transparent detection rules covering SSH failures, possible password spraying, a success after repeated failures, Windows account creation, security-group membership change, repeated Windows logon failures and sensitive web-path probing.
- Time-window correlation and evidence-linked alerts with severity, confidence, source line, timestamp, account and source IP.
- Human-readable investigation output, machine-readable JSON and alert CSV.
- Best-effort secret redaction and safe HTML escaping.
- Unit tests for parsers, correlation boundaries, low-volume false positives, report safety and CLI behavior.

## Quick start

Requirements: Python 3.11+. No third-party runtime dependency is required.

The complete local source and test bundle is supplied separately with the candidate's application materials; it is not yet committed as source files in this public repository. To reproduce the verification, extract that bundle and run:

```bash
python -m unittest discover -s tests -v
python -m compileall -q tracelens tests
python -m tracelens scan fixtures/linux_auth.log fixtures/windows_security.jsonl fixtures/nginx_access.log --out reports/demo
```

Open `reports/demo/report.html` in a browser. The included fixtures are synthetic and use documentation-reserved IP ranges.

## Verified local result (28 December 2026)

- 27 unit tests passed.
- Python compile check passed.
- End-to-end sample scan parsed 26 events: 12 Linux authentication, 8 Windows Security and 6 Nginx.
- The sample generated 7 alerts (5 HIGH, 2 MEDIUM) and 0 parser issues.
- The standalone `TraceLens.py` CLI smoke test returned the same sample counts.

These results were verified locally. No hosted CI result is claimed for TraceLens at this time; the code archive has not yet been published in this repository.

## Important boundaries

TraceLens is a learning and portfolio tool, **not** a production SIEM, EDR, live monitor or incident-response service. It does not connect to remote hosts, ingest live streams, execute commands, block IPs, disable accounts or perform containment. Its Windows parser accepts selected JSON/JSONL exports, not raw EVTX. It has not been tested against a real enterprise log corpus or live incident, and has not had an independent security assessment.

An alert is a lead for human review, not proof of compromise. Confidence means confidence that the detection pattern matched—not probability that an incident is malicious. A successful scan with zero alerts does not prove an environment is safe. Secret redaction is best-effort; protect original logs and inspect reports before sharing them.

The complete parser, detector, report-generator, test and fixture package is available as a separate source archive. It should be attached or shared when requested; do not present this documentation-only GitHub folder as the complete public source repository.
