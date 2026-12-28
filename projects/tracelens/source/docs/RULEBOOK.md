# TraceLens rulebook

This file documents what each rule observes and what it does not establish.

## TL-SSH-001 — Repeated SSH authentication failures

- Source: Linux SSH authentication logs.
- Trigger: 5 or more failed authentications for the same username and source IP within 10 minutes.
- Why it matters: repeated failures may indicate password guessing or a misconfigured automation account.
- Does not establish: that the source is malicious, that the guessed password was correct, or that the account is compromised.
- Analyst checks: allowlisted scanners, maintenance windows, account lockout state, MFA/key policy, and any later successful authentication.

## TL-AUTH-002 — Possible password spraying

- Source: supported Linux and Windows authentication failure events.
- Trigger: failures from the same source against at least 5 distinct usernames in 10 minutes.
- Why it matters: broad account targeting can be consistent with password spraying.
- Important uncertainty: authentication logs usually do not reveal the password value, so this rule cannot prove that a common password was tried. The ATT&CK sub-technique mapping is a candidate for analyst review, not a confirmed classification.
- Analyst checks: valid versus invalid accounts, identity-provider context, source ownership, MFA, success events and lockout telemetry.

## TL-AUTH-003 — Successful login after failures

- Source: supported Linux and Windows authentication events.
- Trigger: success for the same username and source IP after at least 3 failures within the preceding 15 minutes.
- Why it matters: a successful login after repeated failures merits timely investigation.
- Does not establish: credential compromise; the activity could be a user correcting a password or an approved test.
- Analyst checks: account-owner verification through a trusted channel, MFA result, device and VPN context, session activity and endpoint telemetry.

## TL-WIN-004 — Account creation observed

- Source: Windows Security Event ID 4720.
- Trigger: any parsed account-creation event.
- Severity/confidence: Medium / Low. Creation is a notable change, not inherently malicious.
- Mapping: parent technique T1136 only. The tool does not infer local, domain or cloud account subtype.
- Analyst checks: actor, target account, onboarding/change ticket, intended expiry, group membership and first logon.

## TL-WIN-005 — Security group membership change

- Source: Windows Security Event ID 4728.
- Trigger: a member was added to a security-enabled global group.
- Severity/confidence: High / Medium because group membership can affect access, while the log event alone cannot determine whether the change was approved.
- Mapping: T1098.007, Additional Local or Domain Groups.
- Analyst checks: actual group privileges, actor, approval, affected identity and subsequent activity.

## TL-WIN-007 — Repeated Windows logon failures

- Source: Windows Security Event ID 4625.
- Trigger: 5 or more failures for the same target account and source IP within 10 minutes.
- Analyst checks: source workstation, logon type, service-account health, lockout policy, VPN/identity-provider telemetry and adjacent Event ID 4624 success.

## TL-WEB-006 — Repeated requests to sensitive paths

- Source: Nginx combined access logs.
- Trigger: 5 or more 401/403/404 requests from one IP in 5 minutes targeting configured sensitive paths such as repository metadata, environment files, common backup paths or admin interfaces.
- Why it matters: repeated path enumeration may be consistent with wordlist scanning.
- Does not establish: successful access or exploitation. A 404/403 is not proof a resource was disclosed.
- Mapping: T1595.003 is a candidate mapping; confirm the request sequence and context.
- Analyst checks: any 200/3xx response, upstream application logs, WAF results, request IDs, route configuration and whether the path is intentionally public.

## Detection design principles

1. Keep thresholds and evidence visible.
2. Distinguish event severity from confidence in the pattern match.
3. Keep benign administration and scanner activity in the false-positive workflow.
4. Preserve line-level evidence; do not invent missing attribution.
5. Never auto-block or disable anything based on a rule match.
