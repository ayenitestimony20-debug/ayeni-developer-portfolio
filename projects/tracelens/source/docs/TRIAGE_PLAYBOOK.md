# Analyst triage playbook

Use this checklist for each TraceLens alert. It is a learning aid, not an approved incident-response policy for a real employer.

## 1. Validate the alert

- Confirm that the source file and line numbers exist in the original evidence.
- Check the time range and the machine's timezone. RFC3164 syslog timestamps omit the year/timezone; set the correct year and confirm the actual timezone before correlating.
- Check parser issues. Missing or malformed records may materially change the timeline.
- Recalculate whether the threshold is met using the underlying events.

## 2. Establish context

- Identify the affected host, system owner, environment and business criticality.
- Determine whether the source is a known VPN, NAT gateway, vulnerability scanner, monitoring agent or authorized test range.
- Identify the account owner, account type, expected logon pattern and privilege level.
- Look for a corresponding maintenance, onboarding or access-change request.

## 3. Build a timeline

- Put authentication failures, successful logons, privilege changes and web requests in timestamp order.
- Correlate source IP, username, host, event ID, request ID and session context where available.
- Look beyond the alert window for earlier reconnaissance and later actions.
- Preserve original files read-only and record their cryptographic hashes when the case requires formal evidence handling.

## 4. Choose a disposition

Record one of:

- **Benign / expected:** supported by a valid owner, change request or approved test record.
- **Suspicious — investigate:** pattern is concerning but evidence is incomplete.
- **Confirmed incident:** supported by additional evidence and the organization's incident criteria.
- **False positive:** rule matched but context establishes that the behavior is expected.
- **Inconclusive:** evidence is incomplete, contradictory or outside parser coverage.

TraceLens does not save case decisions or contain hosts. Record the reason, evidence and reviewer in the organization's approved ticketing system.

## 5. Escalate safely

Follow the organization's playbook and escalation chain. Do not block IPs, disable accounts, kill processes, delete files or contact a suspected actor based only on this lab's alert. For a real environment, use only actions within explicit authority and the incident-response process.

## 6. Write the case note

A useful note states:

- What was observed (facts, timestamps and affected asset/account).
- Why it matters (rule and potential impact).
- What was checked (log sources, change records, account owner, endpoint/network evidence).
- What remains unknown.
- Disposition, confidence, severity, next owner and escalation time.
