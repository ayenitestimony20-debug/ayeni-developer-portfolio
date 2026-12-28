import unittest

from tracelens.parsers import parse_line


class ParserTests(unittest.TestCase):
    def test_linux_failed_ssh_authentication(self):
        event = parse_line("2026-12-28T08:00:01Z host sshd[1]: Failed password for invalid user admin from 203.0.113.44 port 5000 ssh2", 1, "auth.log")
        self.assertEqual(event.source_type, "linux_auth")
        self.assertEqual(event.event_type, "ssh_authentication")
        self.assertEqual(event.outcome, "failure")
        self.assertEqual(event.username, "admin")
        self.assertEqual(event.source_ip, "203.0.113.44")

    def test_linux_successful_ssh_key_authentication(self):
        event = parse_line("2026-12-28T08:00:01Z host sshd[1]: Accepted publickey for deploy from 203.0.113.44 port 5000 ssh2", 2, "auth.log")
        self.assertEqual(event.outcome, "success")
        self.assertEqual(event.username, "deploy")

    def test_sudo_event_is_observation_not_alert(self):
        event = parse_line("2026-12-28T08:00:01Z host sudo: operator : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/systemctl status api", 3, "auth.log")
        self.assertEqual(event.event_type, "sudo_command")
        self.assertEqual(event.outcome, "observed")

    def test_syslog_year_can_be_supplied(self):
        event = parse_line("Dec 28 08:00:01 host sshd[1]: Failed password for root from 203.0.113.44 port 5000 ssh2", 1, "auth.log", default_year=2025)
        self.assertEqual(event.timestamp.year, 2025)

    def test_windows_4625_event(self):
        line = '{"timestamp":"2026-12-28T09:10:00Z","EventID":4625,"TargetUserName":"alice","IpAddress":"192.0.2.77"}'
        event = parse_line(line, 1, "windows.jsonl")
        self.assertEqual(event.source_type, "windows_security")
        self.assertEqual(event.event_id, 4625)
        self.assertEqual(event.outcome, "failure")
        self.assertEqual(event.username, "alice")

    def test_windows_nested_event_data_export(self):
        line = '{"System":{"EventID":4720,"TimeCreated":{"SystemTime":"2026-12-28T09:10:00Z"}},"EventData":{"TargetUserName":"temp.user","SubjectUserName":"admin"}}'
        event = parse_line(line, 1, "windows.jsonl")
        self.assertEqual(event.event_id, 4720)
        self.assertIn("SubjectUserName=admin", event.details)

    def test_unsupported_windows_event_is_reported(self):
        with self.assertRaisesRegex(ValueError, "unsupported Windows Event ID"):
            parse_line('{"timestamp":"2026-12-28T09:10:00Z","EventID":9999}', 1, "windows.jsonl")

    def test_nginx_path_and_status(self):
        line = '203.0.113.91 - - [28/Dec/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 154 "-" "curl/8.1"'
        event = parse_line(line, 1, "access.log")
        self.assertEqual(event.event_type, "http_request")
        self.assertEqual(event.source_ip, "203.0.113.91")
        self.assertEqual(event.status_code, 404)
        self.assertIn("/.env", event.details)

    def test_query_string_is_not_in_parsed_path(self):
        line = '203.0.113.91 - - [28/Dec/2026:10:00:01 +0000] "GET /admin?token=secret HTTP/1.1" 403 154 "-" "curl/8.1"'
        event = parse_line(line, 1, "access.log")
        self.assertNotIn("secret", event.details)

    def test_invalid_timestamp_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_line("host sshd[1]: Failed password for root from 203.0.113.44 port 5000 ssh2", 1, "auth.log")

    def test_bad_json_is_not_guessed(self):
        with self.assertRaises(ValueError):
            parse_line('{"EventID": 4625', 1, "windows.jsonl")


if __name__ == "__main__":
    unittest.main()
