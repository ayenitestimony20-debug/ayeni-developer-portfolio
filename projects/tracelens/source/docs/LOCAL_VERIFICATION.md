# Local verification record

Verification performed on 28 December 2026 in the local project environment.

## Environment

- Python: 3.13.5
- Runtime third-party dependencies: none
- Platform: Linux verification container

## Checks performed

| Check | Result |
|---|---|
| `python -m unittest discover -s tests -v` | 27 passed |
| `python -m compileall -q tracelens tests` | Passed |
| Synthetic three-source CLI scan | 26 events parsed, 7 alerts generated, 0 parser issues |
| HTML report generation | Passed; 28 KB self-contained HTML report created |
| JSON and CSV generation | Passed |
| HTML output escaping test | Passed |
| Common secret-pattern redaction tests | Passed for the tested patterns |
| Source line evidence checks | Passed in detector tests |
| Low-volume failure false-positive check | Passed; below-threshold sample did not alert |
| Same-account/source correlation check | Passed |

## Detection results from the included synthetic fixtures

- `TL-SSH-001`: repeated SSH failures against one account.
- `TL-AUTH-003`: successful login after repeated failures for the same account/source.
- `TL-AUTH-002`: failures against multiple distinct usernames from one source; candidate password-spray pattern only.
- `TL-WIN-007`: repeated Windows Event ID 4625 failures for one account/source.
- `TL-WIN-005`: security group membership change (Event ID 4728).
- `TL-WIN-004`: account creation observed (Event ID 4720).
- `TL-WEB-006`: repeated denied/missing requests to sensitive paths.

The generated HTML, JSON and CSV files are stored under `reports/demo/` as a reproducible example. All fixtures are synthetic and no real user, host or incident is represented.

## Not performed

No Wazuh/Splunk/Sentinel deployment, live log collection, real enterprise corpus test, live incident response, endpoint isolation, automated containment, external penetration test, load/performance benchmark or compliance assessment was performed. CodeQL and Gitleaks have not yet run for this local project. A local unit-test result does not establish that a tool is production-ready or that its detections are complete.
