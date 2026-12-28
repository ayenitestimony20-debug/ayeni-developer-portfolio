# TraceLens synthetic demonstration

**Evidence type:** synthetic fixture run, generated locally on 28 December 2026. This is not a real incident, real organisation or real compromise.

| Measurement | Result |
|---|---:|
| Linux authentication events | 12 |
| Windows Security JSONL events | 8 |
| Nginx access events | 6 |
| Total normalized events | 26 |
| Detection alerts | 7 |
| High severity | 5 |
| Medium severity | 2 |
| Parser issues | 0 |

## Alert patterns exercised

- Successful login after repeated failures (same account/source correlation).
- Repeated SSH authentication failures.
- Possible password spraying (candidate pattern only; a common password is not proven).
- Repeated Windows logon failures.
- Windows security-enabled global group membership change.
- Windows account creation observation.
- Repeated requests to sensitive web paths.

The sample uses reserved documentation IP addresses (203.0.113.0/24, 198.51.100.0/24 and 192.0.2.0/24). Account names and event content are fabricated. Rule thresholds are training defaults, not universal production thresholds.

## How an analyst should use the result

1. Validate the time range, host timezone and parser coverage.
2. Confirm whether the source host, account and change were expected.
3. Check surrounding authentication, endpoint, network and identity-provider records.
4. Review change tickets and approved testing activity.
5. Record a disposition (benign, suspicious, confirmed incident or inconclusive) with rationale and next steps.

Do not treat the synthetic alert list as a confirmed incident or the absence of alerts as proof of safety.
