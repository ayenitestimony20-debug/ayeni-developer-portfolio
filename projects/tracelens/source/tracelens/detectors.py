from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from .models import Alert, Event


def _alert(rule_id: str, title: str, severity: str, confidence: str, events: list[Event],
           summary: str, technique: str, checks: tuple[str, ...],
           source_ip: str | None = None, username: str | None = None) -> Alert:
    ordered = sorted(events, key=lambda item: item.timestamp)
    return Alert(rule_id, title, severity, confidence, source_ip, username,
                 ordered[0].timestamp, ordered[-1].timestamp, technique, summary,
                 tuple(ordered), checks)


def _windows(events: list[Event], seconds: int, minimum: int):
    ordered = sorted(events, key=lambda item: item.timestamp)
    left = 0
    for right, event in enumerate(ordered):
        while ordered[left].timestamp < event.timestamp - timedelta(seconds=seconds):
            left += 1
        window = ordered[left:right + 1]
        if len(window) >= minimum:
            yield window


def detect_ssh_brute_force(events: list[Event], threshold: int = 5, window_seconds: int = 600) -> list[Alert]:
    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.source_type == "linux_auth" and event.event_type == "ssh_authentication" and event.outcome == "failure" and event.source_ip and event.username:
            groups[(event.source_ip, event.username)].append(event)
    alerts = []
    for (ip, username), items in groups.items():
        seen: set[tuple[str, str]] = set()
        for window in _windows(items, window_seconds, threshold):
            key = (window[0].timestamp.isoformat(), window[-1].timestamp.isoformat())
            if key in seen:
                continue
            seen.add(key)
            alerts.append(_alert("TL-SSH-001", "Repeated SSH authentication failures", "HIGH", "HIGH", window,
                f"{len(window)} failed SSH authentication events against {username} from {ip} occurred within {window_seconds // 60} minutes.",
                "T1110.001", ("Confirm whether the source IP belongs to an approved scanner or administrator.",
                "Check the targeted account and whether MFA or key-based authentication is enforced.",
                "Review adjacent success events before deciding whether account or network containment is warranted."), ip, username))
    return alerts


def detect_password_spray(events: list[Event], threshold_users: int = 5, window_seconds: int = 600) -> list[Alert]:
    failures = [e for e in events if e.event_type in {"ssh_authentication", "authentication"} and e.outcome == "failure" and e.source_ip]
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in failures:
        groups[event.source_ip or ""].append(event)
    alerts: list[Alert] = []
    for ip, items in groups.items():
        emitted: set[tuple[str, str]] = set()
        for window in _windows(items, window_seconds, threshold_users):
            names = tuple(sorted({e.username for e in window if e.username}))
            window_key = (window[0].timestamp.isoformat(), window[-1].timestamp.isoformat())
            if len(names) >= threshold_users and window_key not in emitted:
                emitted.add(window_key)
                alerts.append(_alert("TL-AUTH-002", "Possible password spraying", "HIGH", "MEDIUM", window,
                    f"The same source attempted authentication against {len(names)} distinct usernames within {window_seconds // 60} minutes.",
                    "T1110.003", ("Check whether attempts target valid employee accounts; this log pattern cannot prove the same password was used.",
                    "Compare the source against VPN, identity-provider and approved testing records.",
                    "Review successful logons from the same source and time range."), ip))
    return alerts


def detect_success_after_failures(events: list[Event], threshold: int = 3, window_seconds: int = 900) -> list[Alert]:
    alerts: list[Alert] = []
    successes = [e for e in events if e.event_type in {"ssh_authentication", "authentication"} and e.outcome == "success" and e.source_ip]
    for success in successes:
        prior = [e for e in events if e.event_type in {"ssh_authentication", "authentication"} and e.outcome == "failure"
                 and e.source_ip == success.source_ip and e.username == success.username
                 and timedelta(0) <= success.timestamp - e.timestamp <= timedelta(seconds=window_seconds)]
        if len(prior) >= threshold:
            evidence = prior + [success]
            alerts.append(_alert("TL-AUTH-003", "Successful login after repeated failures", "HIGH", "HIGH", evidence,
                f"A successful authentication for {success.username} followed {len(prior)} failures from the same source within {window_seconds // 60} minutes.",
                "T1110", ("Validate the login with the account owner through a trusted channel.",
                "Review MFA outcome, device context and activity after the successful login.",
                "Preserve the relevant identity-provider and endpoint logs."), success.source_ip, success.username))
    return alerts


def detect_windows_brute_force(events: list[Event], threshold: int = 5, window_seconds: int = 600) -> list[Alert]:
    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.source_type == "windows_security" and event.event_id == 4625 and event.source_ip and event.username:
            groups[(event.source_ip, event.username)].append(event)
    alerts: list[Alert] = []
    for (ip, username), items in groups.items():
        for window in _windows(items, window_seconds, threshold):
            alerts.append(_alert("TL-WIN-007", "Repeated Windows logon failures", "HIGH", "HIGH", window,
                f"{len(window)} Windows logon failures for {username} from {ip} occurred within {window_seconds // 60} minutes.",
                "T1110.001", ("Confirm the source workstation and whether this is an approved service or administrative task.",
                "Check account lockout, MFA, VPN and adjacent successful 4624 events.",
                "Correlate with endpoint and identity-provider logs before containment."), ip, username))
            break
    return alerts


def detect_windows_account_changes(events: list[Event]) -> list[Alert]:
    alerts: list[Alert] = []
    for event in events:
        if event.event_id == 4720:
            alerts.append(_alert("TL-WIN-004", "Windows account creation observed", "MEDIUM", "LOW", [event],
                "A Windows user-account creation event was recorded. This is not proof of compromise; verify the requester, change ticket and account purpose.",
                "T1136", ("Identify the actor and confirm an approved change or onboarding request.",
                "Check group memberships, logon activity and whether the account is still required."), event.source_ip, event.username))
        elif event.event_id == 4728:
            alerts.append(_alert("TL-WIN-005", "Windows security-group membership change", "HIGH", "MEDIUM", [event],
                "A member was added to a security-enabled global group. Confirm the group, actor and business approval before treating the change as malicious.",
                "T1098.007", ("Identify the group and determine whether it grants elevated access.",
                "Validate the actor and approval record; inspect subsequent logons by the affected account."), event.source_ip, event.username))
    return alerts


def detect_web_path_probing(events: list[Event], threshold: int = 5, window_seconds: int = 300) -> list[Alert]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source_type != "nginx_access" or not event.source_ip or event.status_code not in {401, 403, 404}:
            continue
        path = event.details.split(" ", 2)[1].lower() if " " in event.details else ""
        if any(path == prefix or path.startswith(prefix + "/") or path.startswith(prefix + ".") for prefix in ("/.env", "/.git", "/wp-config", "/phpmyadmin", "/actuator", "/server-status", "/admin", "/backup")):
            groups[event.source_ip].append(event)
    alerts: list[Alert] = []
    for ip, items in groups.items():
        for window in _windows(items, window_seconds, threshold):
            unique = {(e.timestamp, e.line_number) for e in window}
            if len(unique) >= threshold:
                alerts.append(_alert("TL-WEB-006", "Repeated requests to sensitive web paths", "MEDIUM", "MEDIUM", window,
                    f"{len(window)} denied or missing-resource requests from {ip} targeted paths commonly associated with configuration, administration or repository files.",
                    "T1595.003", ("Confirm the reverse-proxy route and whether the paths should be publicly reachable.",
                    "Check WAF/proxy logs for related requests and review whether any request returned HTTP 200.",
                    "Preserve request IDs and upstream application logs for correlation."), ip))
                break
    return alerts


def run_detections(events: list[Event]) -> list[Alert]:
    alerts = (detect_ssh_brute_force(events) + detect_password_spray(events) +
              detect_success_after_failures(events) + detect_windows_brute_force(events) +
              detect_windows_account_changes(events) + detect_web_path_probing(events))
    return sorted(alerts, key=lambda alert: ( {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}[alert.severity], alert.first_seen, alert.rule_id))
