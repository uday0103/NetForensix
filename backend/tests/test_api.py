import unittest
from types import SimpleNamespace

from fastapi import HTTPException

from backend.main import app, health, require_authenticated_user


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
