import json
import tempfile
import unittest
from pathlib import Path

from tracelens.cli import main
from tracelens.models import Alert, Event
from tracelens.reporting import build_report, redact, render_html
from datetime import datetime, timezone


class ReportingTests(unittest.TestCase):
    def test_secret_redaction(self):
        value = "Authorization: Bearer " + "abc.def.ghi" + " password=" + "demo-only-value" + " api_key=" + "example-placeholder"
        safe = redact(value)
        self.assertNotIn("abc.def.ghi", safe)
        self.assertNotIn("demo-only-value", safe)
        self.assertNotIn("example-placeholder", safe)
        self.assertIn("[REDACTED]", safe)

    def test_report_contains_clear_scope_boundary(self):
        report = build_report([], [], [])
        self.assertIn("does not represent live monitoring", report["scope"])
        self.assertEqual(report["summary"]["events_parsed"], 0)

    def test_json_report_redacts_raw_evidence(self):
        event = Event(datetime.now(timezone.utc), "linux_auth", "ssh_authentication", "failure", "alice", "203.0.113.3", 1, "x.log", "failed", "password=hunter2")
        alert = Alert("TL-X", "Test", "LOW", "LOW", "203.0.113.3", "alice", event.timestamp, event.timestamp, "T1110", "test", (event,), ("Review",))
        report = build_report([event], [alert], [])
        self.assertNotIn("hunter2", json.dumps(report))
        self.assertIn("[REDACTED]", json.dumps(report))

    def test_html_escapes_untrusted_raw_log_content(self):
        event = Event(datetime.now(timezone.utc), "linux_auth", "ssh_authentication", "failure", "attacker", "203.0.113.3", 1, "x.log", "bad <script>", "<script>alert(1)</script>")
        alert = Alert("TL-X", "Testing <script>", "LOW", "LOW", "203.0.113.3", "attacker", event.timestamp, event.timestamp,
                      "T1110", "Untrusted text <img src=x>", (event,), ("Review <script>",))
        report = build_report([event], [alert], [])
        page = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_cli_writes_json_html_csv(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "report"
            code = main(["scan", str(root / "fixtures" / "linux_auth.log"), "--out", str(out)])
            self.assertEqual(code, 0)
            for name in ("report.json", "report.html", "alerts.csv"):
                self.assertTrue((out / name).is_file())
            payload = json.loads((out / "report.json").read_text())
            self.assertGreater(payload["summary"]["alerts_generated"], 0)


if __name__ == "__main__":
    unittest.main()
