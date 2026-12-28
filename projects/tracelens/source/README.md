# TraceLens — Security Event Triage Lab

TraceLens is a lightweight, local-first log investigation workbench for junior SOC and blue-team practice. It parses selected Linux authentication logs, Windows Security JSON/JSONL exports and Nginx combined access logs, normalizes events, applies transparent detection rules, and writes HTML, JSON and CSV investigation reports.

## What it demonstrates

- Python log parsing and event normalization across three source families.
- Seven documented detection rules with time-window correlation.
- Evidence-linked alerts with severity, pattern-match confidence, line number and next-step checks.
- Analyst-oriented reporting, JSON output and CSV alert summaries.
- Best-effort redaction of common secret patterns and escaped HTML report output.
- Unit tests for parsing, thresholds, false positives, reporting and CLI behavior.

## Quick start

Requirements: Python 3.11 or newer. The runtime has no third-party dependencies.

From this directory:

```bash
python -m unittest discover -s tests -v
python -m compileall -q tracelens tests
python -m tracelens scan fixtures/linux_auth.log fixtures/windows_security.jsonl fixtures/nginx_access.log --out reports/demo
```

Open `reports/demo/report.html` in a browser. The sample input uses fabricated data and documentation-reserved IP ranges.

To install an optional local command:

```bash
python -m pip install .
tracelens scan fixtures/linux_auth.log fixtures/windows_security.jsonl fixtures/nginx_access.log --out reports/demo
```

## Local verification record

Verified locally on 28 December 2026 using Python 3.13.5:

- 27 unit tests passed.
- Python compilation passed.
- The three synthetic sources produced 26 normalized events, 7 alerts (5 HIGH, 2 MEDIUM) and 0 parser issues.
- HTML, JSON and CSV reports were generated.
- The report tests covered HTML escaping and best-effort redaction of the tested token/password patterns.

The parent portfolio CI workflow also runs these tests and checks the synthetic sample counts. A passing test suite does not establish production readiness or completeness of detections.

## Detection rules

See [RULEBOOK](docs/RULEBOOK.md) for exact conditions and limitations, [TRIAGE_PLAYBOOK](docs/TRIAGE_PLAYBOOK.md) for investigation steps, and [CASE_STUDIES](docs/CASE_STUDIES.md) for fictional practice cases.

## Important boundaries

TraceLens is a training and portfolio project, **not** a production SIEM, EDR, managed detection service or live incident-response system. It does not ingest live streams, connect to remote hosts, perform active scanning, execute log-derived commands, block IP addresses, disable accounts or carry out containment. Windows input supports selected JSON/JSONL event exports, not raw EVTX files.

The fixtures are synthetic. The tool has not been validated against a real enterprise log corpus, a live incident or an independent security assessment. A rule match is a lead for human review, not proof of compromise. "Confidence" means confidence that a pattern matched, not probability that an event is malicious. An empty alert list does not prove that a system is safe. Secret redaction is best-effort; protect original logs and inspect reports before sharing them.

Read [THREAT_MODEL](docs/THREAT_MODEL.md) and [LIMITATIONS](docs/LIMITATIONS.md) before using real log data. Analyse only logs you are authorized to access.
