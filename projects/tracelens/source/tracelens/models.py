from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class Event:
    timestamp: datetime
    source_type: str
    event_type: str
    outcome: str
    username: str | None
    source_ip: str | None
    line_number: int
    source_file: str
    details: str
    raw: str
    status_code: int | None = None
    event_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["timestamp"] = self.timestamp.isoformat()
        return value


@dataclass(frozen=True, slots=True)
class Alert:
    rule_id: str
    title: str
    severity: str
    confidence: str
    source_ip: str | None
    username: str | None
    first_seen: datetime
    last_seen: datetime
    mitre_technique: str
    summary: str
    evidence: tuple[Event, ...]
    recommended_checks: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "source_ip": self.source_ip,
            "username": self.username,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "mitre_technique": self.mitre_technique,
            "summary": self.summary,
            "evidence": [event.to_dict() for event in self.evidence],
            "recommended_checks": list(self.recommended_checks),
            "disposition": "Needs analyst review",
        }


@dataclass(frozen=True, slots=True)
class ParseIssue:
    source_file: str
    line_number: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
