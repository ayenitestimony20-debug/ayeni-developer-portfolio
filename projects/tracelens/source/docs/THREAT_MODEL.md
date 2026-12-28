# Threat model and privacy notes

## System purpose

TraceLens is an offline-first command-line parser and report generator for log files an analyst is authorized to examine. It has no listening network service and no external network client.

## Assets

- Original log files supplied by the analyst.
- Parsed usernames, source IPs, timestamps and event descriptions.
- Generated JSON, HTML and CSV reports.

## Trust boundaries

- Input log files are untrusted data. They may contain malformed content, hostile strings, HTML fragments or secret values.
- Output reports may expose sensitive operational details and should be stored with the same care as the original case data.
- The terminal output only presents summary counts and output paths; it does not execute log content.

## Controls implemented

- The parser accepts only documented record shapes and reports non-empty lines it cannot parse.
- The HTML report escapes input-derived strings before rendering them.
- Common bearer-token, password and API-key patterns are redacted from raw evidence in HTML and JSON output.
- Query strings are excluded from Nginx path summaries.
- The application reads files and writes reports locally; it does not upload logs or transmit data.
- The tool does not execute commands from log entries or perform active network operations.

## Residual risks

- Secret redaction is best-effort and pattern-based. Unknown credential formats may remain. Inspect outputs before sharing them.
- HTML escaping prevents ordinary markup injection in rendered values, but does not replace a full browser security assessment.
- Local filesystem permissions, backups and device compromise are outside TraceLens control.
- Large log input can consume memory because events are held for correlation.
- Parser omissions can create false negatives. Parse issue counts and supported-format limits must be reviewed.

## Safe handling

Only analyse logs you are authorized to access. Do not put real customer logs, personal data, credentials, production IPs or confidential incident details in a public repository or issue. Use synthetic samples for public demonstrations. Protect input and output folders with appropriate local access controls and remove them according to the organization's evidence-retention policy.
