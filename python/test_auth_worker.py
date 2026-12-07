"""Unit tests for auth_worker.capture_web_session follow() status matrix.

QA round-2 (D1): non-200/non-4xx relay outcomes (429, 5xx, captcha walls)
must NOT be mis-classified as interaction_required, because the JS side
treats interaction_required as a credential rejection and deletes the
still-valid rotated session cookie.  These tests pin the exact failure
tags without ever touching the network.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

PY_DIR = Path(__file__).resolve().parent
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

import auth_worker


class FakeCookieJar:
    """Minimal cookie jar compatible with _chatgpt_cookie_string."""

    def __init__(self):
        self._cookies = []

    def set(self, name, value, domain=""):
        self._cookies.append(type("C", (), {"name": name, "value": value, "domain": domain})())

    def list(self):
        return list(self._cookies)


class FakeResponse:
    def __init__(self, status_code, url):
        self.status_code = status_code
        self.url = url
        self.text = ""


class FakeSession:
    """Scripted session: each queued step is (status, url, cookies_to_add)."""

    def __init__(self, steps):
        self._steps = list(steps)
        self.cookies = FakeCookieJar()

    def get(self, url, headers=None, allow_redirects=True, timeout=30):
        if not self._steps:
            raise AssertionError("no scripted step left")
        status, final_url, adds = self._steps.pop(0)
        for name, value, domain in adds:
            self.cookies.set(name, value, domain=domain)
        return FakeResponse(status, final_url)


AUTH_LOGIN = "https://auth.openai.com/log-in"
CHATGPT_HOME = "https://chatgpt.com/"


def make_session(status, final_url, with_session_cookie=False):
    adds = []
    if with_session_cookie:
        adds.append(("session-token", "tok123", "chatgpt.com"))
    return FakeSession([(status, final_url, adds)])


def capture(session):
    return auth_worker.capture_web_session(session, device_id="dev-test")


class FollowStatusMatrixTests(unittest.TestCase):
    """follow() must classify relay outcomes into precise failure tags."""

    def test_ok_when_relayed_to_chatgpt_with_session_cookie(self):
        result = capture(make_session(200, CHATGPT_HOME, with_session_cookie=True))
        self.assertTrue(result["status"].startswith("ok"), result["status"])
        self.assertIn("session-token=tok123", result["cookie"])

    def test_200_on_auth_login_page_is_interaction_required(self):
        # No password supplied -> no replay fallback -> failed:interaction_required.
        result = capture(make_session(200, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:interaction_required")

    def test_401_is_credential_class(self):
        result = capture(make_session(401, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:http_401")

    def test_403_is_credential_class(self):
        result = capture(make_session(403, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:http_403")

    def test_429_is_rate_limited_not_interaction_required(self):
        result = capture(make_session(429, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:rate_limited")

    def test_500_is_server_error_not_interaction_required(self):
        result = capture(make_session(500, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:server_error_500")

    def test_502_is_server_error_not_interaction_required(self):
        result = capture(make_session(502, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:server_error_502")

    def test_503_is_server_error(self):
        result = capture(make_session(503, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:server_error_503")

    def test_unexpected_status_is_transient_not_interaction_required(self):
        # e.g. a captcha wall answering with an odd status: fail-safe transient.
        result = capture(make_session(418, AUTH_LOGIN))
        self.assertEqual(result["status"], "failed:unexpected_418")

    def test_network_exception_is_transient(self):
        class BoomSession(FakeSession):
            def get(self, url, headers=None, allow_redirects=True, timeout=30):
                raise ConnectionError("boom")

        result = capture(BoomSession([]))
        self.assertEqual(result["status"], "failed:network")

    def test_200_chatgpt_without_session_cookie_is_unexpected(self):
        # Landed on chatgpt.com but the cookie jar has no session token —
        # not a credential rejection, must not trigger cookie deletion.
        result = capture(make_session(200, CHATGPT_HOME, with_session_cookie=False))
        self.assertNotEqual(result["status"], "failed:interaction_required")
        self.assertTrue(result["status"].startswith("failed:unexpected"), result["status"])


if __name__ == "__main__":
    unittest.main()
