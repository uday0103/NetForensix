import unittest
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException

from backend.main import app, health, require_authenticated_user, require_role, enforce_analysis_rate_limit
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
        self.url_patch = patch('backend.main.SUPABASE_URL', 'https://test-project.supabase.co')
        self.key_patch = patch('backend.main.SUPABASE_KEY', 'test-publishable-key')
        self.url_patch.start()
        self.key_patch.start()
        self.addCleanup(self.url_patch.stop)
        self.addCleanup(self.key_patch.stop)

    @patch("backend.main.urllib.request.urlopen")
    def test_allows_when_shared_limit_rpc_returns_true(self, mocked_urlopen):
        mocked_urlopen.return_value.__enter__.return_value.read.return_value = b"true"
        enforce_analysis_rate_limit("127.0.0.1", "valid-access-token")
        request = mocked_urlopen.call_args.args[0]
        self.assertTrue(request.full_url.endswith("/rest/v1/rpc/consume_analysis_rate_limit"))
        self.assertEqual(request.get_method(), "POST")

    @patch("backend.main.urllib.request.urlopen")
    def test_rejects_when_shared_limit_rpc_returns_false(self, mocked_urlopen):
        mocked_urlopen.return_value.__enter__.return_value.read.return_value = b"false"
        with self.assertRaises(HTTPException) as raised:
            enforce_analysis_rate_limit("127.0.0.1", "valid-access-token")
        self.assertEqual(raised.exception.status_code, 429)

    @patch("backend.main.urllib.request.urlopen", side_effect=TimeoutError("timeout"))
    def test_fails_closed_when_shared_limit_is_unavailable(self, mocked_urlopen):
        with self.assertRaises(HTTPException) as raised:
            enforce_analysis_rate_limit("127.0.0.1", "valid-access-token")
        self.assertEqual(raised.exception.status_code, 503)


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

    def test_user_editable_metadata_cannot_grant_admin_role(self):
        user = {"user_metadata": {"role": "admin"}, "app_metadata": {"role": "analyst"}}
        with self.assertRaises(HTTPException) as raised:
            require_role(user, {"admin"})
        self.assertEqual(raised.exception.status_code, 403)

    def test_admin_role_must_come_from_app_metadata(self):
        user = {"app_metadata": {"role": "admin"}}
        self.assertEqual(require_role(user, {"admin"}), "admin")

    def test_missing_role_defaults_to_analyst(self):
        self.assertEqual(require_role({}, {"analyst"}), "analyst")


if __name__ == "__main__":
    unittest.main()
