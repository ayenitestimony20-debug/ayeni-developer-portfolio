import unittest
from pathlib import Path

from tracelens.detectors import run_detections
from tracelens.parsers import parse_files, parse_line

ROOT = Path(__file__).resolve().parents[1]


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, cls.issues = parse_files([
            ROOT / "fixtures/linux_auth.log",
            ROOT / "fixtures/windows_security.jsonl",
            ROOT / "fixtures/nginx_access.log",
        ])
        cls.alerts = run_detections(cls.events)

    def test_fixture_files_parse_without_issues(self):
        self.assertEqual(self.issues, [])
        self.assertEqual(len(self.events), 26)

    def test_ssh_brute_force_detected(self):
        alert = next(a for a in self.alerts if a.rule_id == "TL-SSH-001")
        self.assertEqual(alert.source_ip, "203.0.113.44")
        self.assertEqual(alert.username, "root")
        self.assertEqual(alert.severity, "HIGH")
        self.assertEqual(alert.mitre_technique, "T1110.001")
        self.assertEqual(len(alert.evidence), 5)

    def test_password_spray_detected(self):
        alert = next(a for a in self.alerts if a.rule_id == "TL-AUTH-002")
        self.assertEqual(alert.source_ip, "198.51.100.18")
        self.assertEqual(alert.mitre_technique, "T1110.003")

    def test_success_after_failed_attempts_detected(self):
        alert = next(a for a in self.alerts if a.rule_id == "TL-AUTH-003")
        self.assertEqual(alert.username, "root")
        self.assertEqual(len(alert.evidence), 6)

    def test_windows_account_creation_is_medium_not_high(self):
        alert = next(a for a in self.alerts if a.rule_id == "TL-WIN-004")
        self.assertEqual(alert.severity, "MEDIUM")
        self.assertEqual(alert.confidence, "LOW")

    def test_windows_privileged_group_change_detected(self):
        alert = next(a for a in self.alerts if a.rule_id == "TL-WIN-005")
        self.assertEqual(alert.severity, "HIGH")
        self.assertEqual(alert.mitre_technique, "T1098.007")

    def test_windows_repeated_logon_failures_detected(self):
        alert = next(a for a in self.alerts if a.rule_id == "TL-WIN-007")
        self.assertEqual(alert.source_ip, "192.0.2.77")
        self.assertEqual(alert.username, "svc-backup")
        self.assertEqual(alert.severity, "HIGH")

    def test_sensitive_web_path_probing_detected(self):
        alert = next(a for a in self.alerts if a.rule_id == "TL-WEB-006")
        self.assertEqual(alert.source_ip, "203.0.113.91")
        self.assertGreaterEqual(len(alert.evidence), 5)

    def test_low_volume_failure_does_not_trigger_brute_force(self):
        events = [parse_line(f"2026-12-28T08:00:0{i}Z h sshd[1]: Failed password for alice from 198.51.100.4 port 5000 ssh2", i, "auth.log") for i in range(1, 4)]
        self.assertFalse(any(a.rule_id == "TL-SSH-001" for a in run_detections(events)))

    def test_unrelated_http_200_does_not_trigger_path_probe(self):
        event = parse_line('198.51.100.88 - - [28/Dec/2026:10:02:01 +0000] "GET / HTTP/1.1" 200 432 "-" "Mozilla/5.0"', 1, "access.log")
        self.assertFalse(any(a.rule_id == "TL-WEB-006" for a in run_detections([event])))

    def test_success_after_failures_requires_same_account_and_source(self):
        events = [
            parse_line("2026-12-28T08:00:00Z h sshd[1]: Failed password for alice from 203.0.113.1 port 5000 ssh2", 1, "auth.log"),
            parse_line("2026-12-28T08:00:01Z h sshd[1]: Failed password for bob from 203.0.113.1 port 5000 ssh2", 2, "auth.log"),
            parse_line("2026-12-28T08:00:02Z h sshd[1]: Failed password for carol from 203.0.113.1 port 5000 ssh2", 3, "auth.log"),
            parse_line("2026-12-28T08:00:03Z h sshd[1]: Accepted publickey for dave from 203.0.113.1 port 5000 ssh2", 4, "auth.log"),
        ]
        self.assertFalse(any(a.rule_id == "TL-AUTH-003" for a in run_detections(events)))


if __name__ == "__main__":
    unittest.main()
