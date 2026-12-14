import unittest
from types import SimpleNamespace

from fastapi import HTTPException

from backend.main import app, health, require_authenticated_user, enforce_analysis_rate_limit, _rate_events, _rate_lock
from backend.detection_rules import detect_dns_tunneling, detect_horizontal_sweeps, shannon_entropy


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


class DnsTunnelingDetectionTests(unittest.TestCase):
    def test_detects_cluster_of_high_entropy_labels(self):
        labels = ["a8f3k9m2q7x4v6b1n5p0", "b7d2m8q4x9k1v5c3n6p0", "c9x4m1q7v2k8b5n3p6d0", "d3k8v1m6q9x2b5n7p4c0", "e6q2x9m4k7v1b8n5p3d0"]
        findings = detect_dns_tunneling([f"{label}.example.net" for label in labels])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "NET-DNS-TUNNEL-001")
        self.assertEqual(findings[0]["evidence"]["matching_name_count"], 5)

    def test_ignores_low_entropy_labels(self):
        self.assertEqual(detect_dns_tunneling([f"{'a'*20}{i}.example.net" for i in range(5)]), [])

    def test_repeated_character_entropy_is_zero(self):
        self.assertEqual(shannon_entropy("aaaaaaaa"), 0.0)


class RateLimitTests(unittest.TestCase):
    def setUp(self):
        with _rate_lock:
            _rate_events.clear()

    def test_allows_requests_under_limit(self):
        enforce_analysis_rate_limit('user-a:127.0.0.1', now=100)
        enforce_analysis_rate_limit('user-a:127.0.0.1', now=101)

    def test_rejects_request_over_limit(self):
        with self.assertRaises(HTTPException) as raised:
            for tick in range(13):
                enforce_analysis_rate_limit('user-b:127.0.0.1', now=100 + tick)
        self.assertEqual(raised.exception.status_code, 429)

    def test_window_expires_old_events(self):
        for tick in range(12):
            enforce_analysis_rate_limit('user-c:127.0.0.1', now=100 + tick)
        enforce_analysis_rate_limit('user-c:127.0.0.1', now=161)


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
