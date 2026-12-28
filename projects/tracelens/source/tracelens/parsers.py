from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from .models import Event, ParseIssue

ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
SSH_FAIL_RE = re.compile(r"Failed password for (?:(?:invalid user) )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)", re.I)
SSH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)", re.I)
SSH_SUCCESS_RE = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)", re.I)
SUDO_RE = re.compile(r"sudo:\s*(?P<user>[^: ]+)\s*:.*?COMMAND=(?P<command>.*)$", re.I)
NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[0-9.]+)?"\s+(?P<status>\d{3})\s+\S+',
    re.I,
)


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing timestamp")
    raw = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        parsed = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _valid_ip(value: str | None) -> str | None:
    if not value or value in {"-", "::1", "127.0.0.1"}:
        return value if value in {"::1", "127.0.0.1"} else None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _event_data(payload: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = dict(payload)
    nested = payload.get("EventData") or payload.get("event_data") or payload.get("Properties")
    if isinstance(nested, dict):
        result.update(nested)
    elif isinstance(nested, list):
        for item in nested:
            if isinstance(item, dict):
                key = item.get("Name") or item.get("name") or item.get("Key")
                value = item.get("Value") if "Value" in item else item.get("value")
                if key:
                    result[str(key)] = value
    system = payload.get("System")
    if isinstance(system, dict):
        event_id = system.get("EventID") or system.get("EventId")
        if event_id is not None:
            result.setdefault("EventID", event_id)
        time_created = system.get("TimeCreated")
        if isinstance(time_created, dict):
            result.setdefault("TimeCreated", time_created.get("SystemTime"))
    return result


def parse_windows_json(raw: str, line_number: int, source_file: str) -> Event:
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("Windows JSON record must be an object")
    data = _event_data(payload)
    event_id = int(data.get("EventID") or data.get("EventId") or data.get("event_id"))
    timestamp = _parse_timestamp(data.get("TimeCreated") or data.get("timestamp") or data.get("time"))
    username = data.get("TargetUserName") or data.get("AccountName") or data.get("SubjectUserName")
    src_ip = _valid_ip(str(data.get("IpAddress") or data.get("SourceIp") or ""))
    mapping = {
        4624: ("authentication", "success", "Windows logon succeeded"),
        4625: ("authentication", "failure", "Windows logon failed"),
        4672: ("privileged_logon", "observed", "Special privileges assigned to a new logon"),
        4720: ("account_created", "observed", "A user account was created"),
        4728: ("privileged_group_change", "observed", "A member was added to a security-enabled global group"),
    }
    if event_id not in mapping:
        raise ValueError(f"unsupported Windows Event ID {event_id}")
    event_type, outcome, label = mapping[event_id]
    detail_values = []
    for key in ("WorkstationName", "LogonType", "TargetSid", "SubjectUserName", "TargetDomainName", "MemberName", "GroupName", "IpAddress"):
        if data.get(key) not in (None, "", "-"):
            detail_values.append(f"{key}={data[key]}")
    return Event(timestamp, "windows_security", event_type, outcome, str(username) if username else None,
                 src_ip, line_number, source_file, label + ("; " + "; ".join(detail_values) if detail_values else ""),
                 raw, event_id=event_id)


def parse_linux_auth(raw: str, line_number: int, source_file: str, default_year: int | None = None) -> Event:
    timestamp_match = ISO_RE.search(raw)
    if timestamp_match:
        timestamp = _parse_timestamp(timestamp_match.group(0))
    else:
        # Traditional syslog timestamps omit the year and timezone. Keep the assumption explicit in docs.
        syslog = re.match(r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2})", raw)
        if not syslog:
            raise ValueError("Linux auth line has no supported timestamp")
        year = default_year or datetime.now(timezone.utc).year
        parsed = datetime.strptime(f"{year} {syslog['month']} {int(syslog['day']):02d} {syslog['clock']}", "%Y %b %d %H:%M:%S")
        timestamp = parsed.replace(tzinfo=timezone.utc)

    failed = SSH_FAIL_RE.search(raw)
    invalid = SSH_INVALID_RE.search(raw) if not failed else None
    success = SSH_SUCCESS_RE.search(raw)
    sudo = SUDO_RE.search(raw)
    if failed or invalid:
        match = failed or invalid
        event_type, outcome, detail = "ssh_authentication", "failure", "SSH password authentication failed"
    elif success:
        match = success
        event_type, outcome, detail = "ssh_authentication", "success", "SSH authentication succeeded"
    elif sudo:
        match = sudo
        event_type, outcome, detail = "sudo_command", "observed", f"Sudo command: {sudo['command']}"
    else:
        raise ValueError("unrecognised Linux authentication event")
    username = match.group("user")
    src_ip = _valid_ip(match.group("ip")) if "ip" in match.groupdict() else None
    return Event(timestamp, "linux_auth", event_type, outcome, username, src_ip, line_number,
                 source_file, detail, raw)


def parse_nginx_access(raw: str, line_number: int, source_file: str) -> Event:
    match = NGINX_RE.match(raw)
    if not match:
        raise ValueError("unrecognised Nginx combined access log line")
    timestamp = _parse_timestamp(match.group("time"))
    status = int(match.group("status"))
    path = match.group("path").split("?", 1)[0]
    outcome = "failure" if status in (401, 403, 404) else "success" if status < 400 else "error"
    return Event(timestamp, "nginx_access", "http_request", outcome, None, _valid_ip(match.group("ip")),
                 line_number, source_file, f"{match.group('method')} {path} returned HTTP {status}", raw,
                 status_code=status)


def parse_line(raw: str, line_number: int, source_file: str, default_year: int | None = None) -> Event:
    stripped = raw.strip()
    if not stripped:
        raise ValueError("blank line")
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and any(k in payload for k in ("EventID", "EventId", "event_id", "System")):
            return parse_windows_json(stripped, line_number, source_file)
    if NGINX_RE.match(stripped):
        return parse_nginx_access(stripped, line_number, source_file)
    return parse_linux_auth(stripped, line_number, source_file, default_year)


def parse_files(paths: list[Path], default_year: int | None = None) -> tuple[list[Event], list[ParseIssue]]:
    events: list[Event] = []
    issues: list[ParseIssue] = []
    for path in paths:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line_number, raw in enumerate(handle, start=1):
                    try:
                        events.append(parse_line(raw.rstrip("\r\n"), line_number, str(path), default_year))
                    except ValueError as exc:
                        if raw.strip():
                            issues.append(ParseIssue(str(path), line_number, str(exc)))
        except OSError as exc:
            issues.append(ParseIssue(str(path), 0, f"Could not read file: {exc}"))
    events.sort(key=lambda event: (event.timestamp, event.source_file, event.line_number))
    return events, issues
