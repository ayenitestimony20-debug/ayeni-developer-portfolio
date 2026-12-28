# Known limitations and non-goals

- TraceLens is a local training utility, not a production SIEM or EDR.
- No live log collection, agent deployment, streaming, alert routing, case management or SOC shift handover system is implemented.
- Windows EVTX binary files are not parsed directly; the supported input is a JSON/JSONL export with expected fields.
- Windows parsing covers Event IDs 4624, 4625, 4672, 4720 and 4728 only.
- Linux parsing covers common SSH success/failure lines and sudo command records only; journald JSON and arbitrary Linux auditd formats are not implemented.
- Nginx parsing covers combined access logs, not arbitrary reverse-proxy formats.
- No threat-intelligence feed, ASN lookup, geolocation, asset inventory, user directory, identity-provider API or endpoint telemetry enrichment is implemented.
- No automated blocking, account disabling, process termination, file deletion or remediation occurs.
- Detection rules use fixed training thresholds and require analyst review. A match is not a maliciousness verdict.
- The password-spray rule cannot see a password value; it detects source IPs targeting many accounts and reports a candidate mapping.
- The web path-probe rule cannot establish successful exploitation and treats path scanning as a candidate classification.
- Raw evidence redaction catches common token/password patterns only; it may miss secrets in unusual formats.
- Inputs are read into memory for correlation. Very large logs should be filtered or split in an authorized workflow before running this local tool.
- No real enterprise telemetry corpus, live incident, performance benchmark, formal compliance assessment or independent penetration test has been used.
