import unittest
from types import SimpleNamespace

from fastapi import HTTPException

from backend.main import app, health, require_authenticated_user
from backend.detection_rules import detect_horizontal_sweeps


class HorizontalSweepDetectionTests(unittest.TestCase):
    def test_detects_same_port_probe_across_ten_hosts(self):
        targets = {("192.0.2.10", 443): {f"198.51.100.{n}" for n in range(1, 11)}}
        findings = detect_horizontal_sweeps(targets)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "NET-HOST-SWEEP-001")
        self.assertEqual(findings[0]["evidence"]["destination_host_count"], 10)
        self.assertEqual(findings[0]["mitre_technique"], "T1046")

    def test_does_not_alert_below_threshold(self):
        targets = {("192.0.2.10", 443): {f"198.51.100.{n}" for n in range(1, 10)}}
        self.assertEqual(detect_horizontal_sweeps(targets), [])

    def test_deduplicates_repeated_syn_targets(self):
        targets = {("192.0.2.10", 443): ["198.51.100.1"] * 20}
        self.assertEqual(detect_horizontal_sweeps(targets), [])


class HealthTests(unittest.TestCase):
    def test_health_reports_service_status(self):
        result = health()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["service"], "netforensix-analysis")


class AuthenticationTests(unittest.TestCase):
    def test_missing_bearer_token_is_rejected(self):
        request = SimpleNamespace(headers={})
        with self.assertRaises(HTTPException) as raised:
            require_authenticated_user(request)
        self.assertEqual(raised.exception.status_code, 401)

    def test_non_bearer_authorization_is_rejected(self):
        request = SimpleNamespace(headers={"authorization": "Basic abc"})
        with self.assertRaises(HTTPException) as raised:
            require_authenticated_user(request)
        self.assertEqual(raised.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
