"""Unit tests for auth_worker.capture_web_session — offline, scripted chain.

The capture path is chatgpt.com's real next-auth handshake (csrf → signin →
server-issued authorize URL + login_hint), confirmed live 2026-12-07.  These
tests pin the chain contract and the failure-classification matrix without
ever touching the network:

- interaction_required is reserved for genuine credential rejections — the
  JS side deletes the stored cookie on that tag, so 429/5xx/captcha walls
  must classify as rate_limited/server_error/unexpected instead.
- Sharded session cookies (``…session-token.0``/``.1``, next-auth's
  oversize-cookie chunking) count as a captured session.
"""
from __future__ import annotations

import json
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
        # curl_cffi Cookies exposes .jar (iterable of cookie objects); the
        # collector iterates that directly.
        self.jar = self

    def set(self, name, value, domain=""):
        self._cookies.append(type("C", (), {"name": name, "value": value, "domain": domain})())

    def __iter__(self):
        return iter(list(self._cookies))


class FakeResponse:
    def __init__(self, status_code, url="", body=None):
        self.status_code = status_code
        self.url = url
        self._body = body
        self.text = json.dumps(body) if body is not None else ""

    def json(self):
        return self._body


class FakeSession:
    """Scripted session.

    csrf_step / signin_step: (status, body) tuples for the handshake.
    authz_step: (status, final_url, [(name, value, domain), ...]) for the
    authorize redirect chain.
    """

    def __init__(self, csrf_step=None, signin_step=None, authz_step=None):
        self.cookies = FakeCookieJar()
        self._csrf = csrf_step or (200, {"csrfToken": "csrf-test"})
        self._signin = signin_step or (200, {"url": "https://auth.openai.com/oauth/authorize?client_id=x&state=y"})
        self._authz = authz_step or (200, "https://chatgpt.com/", [])
        self.seen_urls = []

    def get(self, url, headers=None, allow_redirects=True, timeout=30):
        self.seen_urls.append(url)
        if url.endswith("/api/auth/csrf"):
            status, body = self._csrf
            return FakeResponse(status, url, body)
        # Any other GET is the authorize chain (or its redirect target).
        status, final_url, adds = self._authz
        for name, value, domain in adds:
            self.cookies.set(name, value, domain=domain)
        return FakeResponse(status, final_url)

    def post(self, url, headers=None, data=None, json=None, timeout=30):
        self.seen_urls.append(url)
        if "signin/openai" in url:
            status, body = self._signin
            return FakeResponse(status, url, body)
        raise AssertionError(f"unscripted POST {url}")


AUTH_LOGIN = "https://auth.openai.com/log-in"
CHOOSE_ACCOUNT = "https://auth.openai.com/choose-an-account"
CHATGPT_HOME = "https://chatgpt.com/"
SHARDED = [
    ("__Secure-next-auth.session-token.0", "part0", "chatgpt.com"),
    ("__Secure-next-auth.session-token.1", "part1", "chatgpt.com"),
]


def session_for(authz_step, csrf_step=None, signin_step=None):
    return FakeSession(csrf_step=csrf_step, signin_step=signin_step, authz_step=authz_step)


def capture(session, **kwargs):
    return auth_worker.capture_web_session(session, device_id="dev-test", **kwargs)


class CaptureChainTests(unittest.TestCase):
    """The happy path must run csrf → signin → authorize(+login_hint)."""

    def test_ok_when_relayed_to_chatgpt_with_session_cookie(self):
        adds = [("__Secure-authjs.session-token", "tok123", "chatgpt.com")]
        result = capture(session_for((200, CHATGPT_HOME, adds)))
        self.assertTrue(result["status"].startswith("ok"), result["status"])
        self.assertIn("__Secure-authjs.session-token=tok123", result["cookie"])

    def test_ok_with_sharded_session_token_cookies(self):
        # Measured live: next-auth chunks the oversized session cookie.
        result = capture(session_for((200, CHATGPT_HOME, SHARDED)))
        self.assertTrue(result["status"].startswith("ok"), result["status"])
        self.assertIn("__Secure-next-auth.session-token.0=part0", result["cookie"])
        self.assertIn("__Secure-next-auth.session-token.1=part1", result["cookie"])

    def test_login_hint_is_appended_to_authorize_url(self):
        adds = [("__Secure-authjs.session-token", "tok", "chatgpt.com")]
        session = session_for((200, CHATGPT_HOME, adds))
        capture(session, email="user@example.com")
        authz = [u for u in session.seen_urls if "auth.openai.com" in u]
        self.assertTrue(authz, "authorize url never requested")
        self.assertIn("login_hint=user%40example.com", authz[-1])

    def test_handshake_order_csrf_before_signin_before_authorize(self):
        adds = [("__Secure-authjs.session-token", "tok", "chatgpt.com")]
        session = session_for((200, CHATGPT_HOME, adds))
        capture(session, email="user@example.com")
        kinds = []
        for url in session.seen_urls:
            if url.endswith("/api/auth/csrf"):
                kinds.append("csrf")
            elif "signin/openai" in url:
                kinds.append("signin")
            elif "auth.openai.com" in url:
                kinds.append("authorize")
        self.assertEqual(kinds, ["csrf", "signin", "authorize"])

    def test_csrf_500_is_server_error(self):
        result = capture(session_for((200, CHATGPT_HOME, []), csrf_step=(500, None)))
        self.assertEqual(result["status"], "failed:server_error_500")

    def test_csrf_non200_is_transient(self):
        result = capture(session_for((200, CHATGPT_HOME, []), csrf_step=(418, None)))
        self.assertEqual(result["status"], "failed:csrf_418")

    def test_csrf_missing_token_fails(self):
        result = capture(session_for((200, CHATGPT_HOME, []), csrf_step=(200, {})))
        self.assertEqual(result["status"], "failed:csrf_missing")

    def test_signin_without_url_fails(self):
        result = capture(session_for((200, CHATGPT_HOME, []), signin_step=(200, {})))
        self.assertEqual(result["status"], "failed:signin_no_url")

    def test_signin_url_off_auth_host_never_followed(self):
        session = session_for(
            (200, CHATGPT_HOME, []),
            signin_step=(200, {"url": "https://evil.example.com/x"}),
        )
        result = capture(session)
        self.assertEqual(result["status"], "failed:signin_url_unexpected")
        self.assertFalse(any("evil.example.com" in u for u in session.seen_urls))


class FollowStatusMatrixTests(unittest.TestCase):
    """The authorize-chain outcomes must classify into precise failure tags."""

    def capture_with(self, status, final_url, adds=None):
        return capture(session_for((status, final_url, adds or [])))

    def test_200_on_auth_login_page_is_interaction_required(self):
        result = self.capture_with(200, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:interaction_required")

    def test_200_on_choose_account_is_interaction_required(self):
        # SSO did not accept the hint-less flow — same credential class.
        result = self.capture_with(200, CHOOSE_ACCOUNT)
        self.assertEqual(result["status"], "failed:interaction_required")

    def test_401_is_credential_class(self):
        result = self.capture_with(401, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:http_401")

    def test_403_is_credential_class(self):
        result = self.capture_with(403, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:http_403")

    def test_429_is_rate_limited_not_interaction_required(self):
        result = self.capture_with(429, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:rate_limited")

    def test_429_during_csrf_is_rate_limited(self):
        result = capture(session_for((200, CHATGPT_HOME, []), csrf_step=(429, None)))
        self.assertEqual(result["status"], "failed:rate_limited")

    def test_500_is_server_error_not_interaction_required(self):
        result = self.capture_with(500, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:server_error_500")

    def test_502_is_server_error_not_interaction_required(self):
        result = self.capture_with(502, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:server_error_502")

    def test_503_is_server_error(self):
        result = self.capture_with(503, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:server_error_503")

    def test_unexpected_status_is_transient_not_interaction_required(self):
        # e.g. a captcha wall answering with an odd status: fail-safe transient.
        result = self.capture_with(418, AUTH_LOGIN)
        self.assertEqual(result["status"], "failed:unexpected_418")

    def test_network_exception_is_transient(self):
        class BoomSession(FakeSession):
            def get(self, url, headers=None, allow_redirects=True, timeout=30):
                raise ConnectionError("boom")

        result = capture(BoomSession())
        self.assertEqual(result["status"], "failed:network")

    def test_200_chatgpt_without_session_cookie_is_unexpected(self):
        # Landed on chatgpt.com but the jar carries no session token — not a
        # credential rejection, must not trigger downstream cookie deletion.
        result = self.capture_with(200, CHATGPT_HOME)
        self.assertNotEqual(result["status"], "failed:interaction_required")
        self.assertTrue(result["status"].startswith("failed:unexpected"), result["status"])


class TestTerminalErrorExtraction(unittest.TestCase):
    """Terminal account-death codes must reach the JS side machine-readably.

    Only true account-state rejections classify as terminal; password/TOTP
    mistakes, captcha walls and HTML never do.
    """

    def test_nested_error_code_extracted(self):
        detail = json.dumps({"error": {"code": "account_deactivated", "message": "This account has been deactivated"}})
        self.assertEqual(auth_worker.extract_upstream_error_code(detail), "account_deactivated")

    def test_flat_error_string_extracted(self):
        detail = json.dumps({"error": "user_not_found"})
        self.assertEqual(auth_worker.extract_upstream_error_code(detail), "user_not_found")

    def test_dict_detail_extracted(self):
        self.assertEqual(
            auth_worker.extract_upstream_error_code({"error": {"code": "user_deactivated"}}),
            "user_deactivated",
        )

    def test_free_text_message_never_classifies(self):
        # Messages are natural language, not snake_case tokens: no extraction.
        detail = json.dumps({"error": {"message": "Incorrect password"}})
        self.assertEqual(auth_worker.extract_upstream_error_code(detail), "")

    def test_html_body_never_classifies(self):
        self.assertEqual(auth_worker.extract_upstream_error_code("<html><body>cf</body></html>"), "")

    def test_terminal_set_membership(self):
        for code in ("account_deactivated", "user_deactivated", "account_not_found", "user_not_found"):
            self.assertIn(code, auth_worker.TERMINAL_ERROR_CODES)
        # Transient credential / wall states must NOT be terminal.
        for code in ("wrong_password", "invalid_totp", "incorrect_totp", "captcha_required"):
            self.assertNotIn(code, auth_worker.TERMINAL_ERROR_CODES)

    def test_mark_terminal_annotates_terminal_only(self):
        dead = auth_worker.mark_terminal({
            "ok": False, "error": "mfa_verify_failed_400",
            "detail": json.dumps({"error": {"code": "account_deactivated"}}),
        })
        self.assertEqual(dead.get("error_kind"), "terminal")
        self.assertEqual(dead.get("error_code"), "account_deactivated")

        transient = auth_worker.mark_terminal({
            "ok": False, "error": "mfa_verify_failed_400",
            "detail": json.dumps({"error": {"code": "incorrect_totp"}}),
        })
        # Code surfaces for diagnostics but the terminal kind does not.
        self.assertEqual(transient.get("error_code"), "incorrect_totp")
        self.assertNotIn("error_kind", transient)

        unknown = auth_worker.mark_terminal({"ok": False, "error": "network", "detail": "boom"})
        self.assertNotIn("error_code", unknown)
        self.assertNotIn("error_kind", unknown)


if __name__ == "__main__":
    unittest.main()
