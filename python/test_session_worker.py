"""Unit tests for session_worker.py — fully offline, no real network.

The worker module's curl_cffi Session is replaced with a scripted fake, so
these tests pin the contract (cookie parsing, rotation merge, error kinds)
without ever touching chatgpt.com.
"""
from __future__ import annotations

import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

PY_DIR = Path(__file__).resolve().parent
if str(PY_DIR) not in sys.path:
    sys.path.insert(0, str(PY_DIR))

import session_worker


class FakeHeaders:
    def __init__(self, pairs):
        self._pairs = list(pairs)

    def multi_items(self):
        return list(self._pairs)

    def get(self, key, default=None):
        for k, v in self._pairs:
            if k.lower() == key.lower():
                return v
        return default


class FakeResponse:
    def __init__(self, status, body, content_type="application/json", set_cookies=()):
        self.status_code = status
        self.text = body
        pairs = [("content-type", content_type)]
        pairs += [("set-cookie", sc) for sc in set_cookies]
        self.headers = FakeHeaders(pairs)

    def json(self):
        return json.loads(self.text)


class FakeCookie:
    def __init__(self, name, value, domain):
        self.name = name
        self.value = value
        self.domain = domain


class FakeCookieJar:
    def __init__(self):
        self._cookies = {}
        # curl_cffi Cookies exposes .jar (iterable of cookie objects).
        self.jar = self

    def set(self, name, value, domain="", path="/"):
        self._cookies[name] = FakeCookie(name, value, domain or ".chatgpt.com")

    def __iter__(self):
        return iter(list(self._cookies.values()))


class FakeSession:
    """Scripted stand-in for curl_cffi.requests.Session."""

    def __init__(self, response=None, error=None):
        self.cookies = FakeCookieJar()
        self._response = response
        self._error = error
        self.requests = []

    def get(self, url, headers=None, timeout=0, **kwargs):
        self.requests.append((url, dict(headers or {})))
        if self._error:
            raise self._error
        return self._response


def make_session_factory(response=None, error=None):
    holder = {}

    def factory(**kwargs):
        session = FakeSession(response=response, error=error)
        holder["session"] = session
        holder["kwargs"] = kwargs
        return session

    return factory, holder


class CookieParsingTest(unittest.TestCase):
    def test_parse_cookie_header(self):
        pairs = session_worker.parse_cookie_header(
            "__Secure-authjs.session-token=abc123; cf_clearance=xyz ; empty; novalue="
        )
        self.assertEqual(pairs["__Secure-authjs.session-token"], "abc123")
        self.assertEqual(pairs["cf_clearance"], "xyz")
        self.assertEqual(pairs["novalue"], "")
        self.assertNotIn("empty", pairs)

    def test_serialize_prefers_secure_names_first(self):
        out = session_worker.serialize_cookie({"b": "2", "__Secure-authjs.session-token": "1"})
        self.assertTrue(out.startswith("__Secure-authjs.session-token=1"))
        self.assertIn("b=2", out)

    def test_apply_set_cookies_rotates_and_deletes(self):
        base = {"a": "1", "gone": "x"}
        headers = FakeHeaders([
            ("set-cookie", "a=rotated; Path=/; HttpOnly"),
            ("set-cookie", "gone=; Path=/; Max-Age=0"),
        ])
        merged, rotated = session_worker.apply_set_cookies(base, headers)
        self.assertTrue(rotated)
        self.assertEqual(merged["a"], "rotated")
        self.assertNotIn("gone", merged)

    def test_apply_set_cookies_negative_max_age_deletes(self):
        # RFC 6265: any Max-Age <= 0 is a deletion directive — negative
        # values (e.g. Max-Age=-1) are the standard delete idiom.
        base = {"keep": "1", "neg": "x", "negzero": "y"}
        headers = FakeHeaders([
            ("set-cookie", "neg=whatever; Path=/; Max-Age=-1"),
            ("set-cookie", "negzero=whatever; Path=/; Max-Age=-0"),
        ])
        merged, rotated = session_worker.apply_set_cookies(base, headers)
        self.assertTrue(rotated)
        self.assertNotIn("neg", merged)
        self.assertNotIn("negzero", merged)
        self.assertEqual(merged["keep"], "1")

    def test_apply_set_cookies_positive_max_age_does_not_delete(self):
        base = {"a": "1"}
        headers = FakeHeaders([
            ("set-cookie", "a=rotated; Path=/; Max-Age=3600"),
        ])
        merged, rotated = session_worker.apply_set_cookies(base, headers)
        self.assertEqual(merged["a"], "rotated")
        self.assertTrue(rotated)

    def test_apply_set_cookies_past_expires_deletes(self):
        base = {"stale": "x"}
        headers = FakeHeaders([
            ("set-cookie", "stale=whatever; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
        ])
        merged, rotated = session_worker.apply_set_cookies(base, headers)
        self.assertTrue(rotated)
        self.assertNotIn("stale", merged)

    def test_apply_set_cookies_future_expires_keeps(self):
        base = {"a": "1"}
        headers = FakeHeaders([
            ("set-cookie", "a=rotated; Path=/; Expires=Fri, 01 Jan 2100 00:00:00 GMT"),
        ])
        merged, _ = session_worker.apply_set_cookies(base, headers)
        self.assertEqual(merged["a"], "rotated")

    def test_apply_set_cookies_non_numeric_max_age_ignored(self):
        base = {"a": "1"}
        headers = FakeHeaders([
            ("set-cookie", "a=rotated; Path=/; Max-Age=abc"),
        ])
        merged, _ = session_worker.apply_set_cookies(base, headers)
        self.assertEqual(merged["a"], "rotated")

    def test_shard_family_rotation_drops_stale_shards(self):
        # next-auth chunks the oversized session token as name.0/name.1 —
        # measured live 2026-12-07.  When a rotation arrives with FEWER
        # shards, the stale higher shards must be dropped or the server-side
        # reassembly concatenates garbage.
        base = {
            "__Secure-authjs.session-token.0": "old0",
            "__Secure-authjs.session-token.1": "old1",
            "__Secure-authjs.session-token.2": "old2",
            "other": "keep",
        }
        headers = FakeHeaders([
            ("set-cookie", "__Secure-authjs.session-token.0=new0; Path=/"),
            ("set-cookie", "__Secure-authjs.session-token.1=new1; Path=/"),
        ])
        merged, rotated = session_worker.apply_set_cookies(base, headers)
        self.assertTrue(rotated)
        self.assertEqual(merged["__Secure-authjs.session-token.0"], "new0")
        self.assertEqual(merged["__Secure-authjs.session-token.1"], "new1")
        self.assertNotIn("__Secure-authjs.session-token.2", merged)
        self.assertEqual(merged["other"], "keep")

    def test_shard_family_rotation_growth_is_fine(self):
        base = {"__Secure-authjs.session-token.0": "old0"}
        headers = FakeHeaders([
            ("set-cookie", "__Secure-authjs.session-token.0=new0; Path=/"),
            ("set-cookie", "__Secure-authjs.session-token.1=new1; Path=/"),
            ("set-cookie", "__Secure-authjs.session-token.2=new2; Path=/"),
        ])
        merged, rotated = session_worker.apply_set_cookies(base, headers)
        self.assertTrue(rotated)
        self.assertEqual(merged["__Secure-authjs.session-token.2"], "new2")

    def test_bare_name_replacing_shards_drops_them(self):
        # Server un-chunks on rotation (shorter token): bare name arrives
        # while the snapshot holds shards — the shards must go.
        base = {
            "__Secure-authjs.session-token.0": "old0",
            "__Secure-authjs.session-token.1": "old1",
        }
        headers = FakeHeaders([
            ("set-cookie", "__Secure-authjs.session-token=whole; Path=/"),
        ])
        merged, rotated = session_worker.apply_set_cookies(base, headers)
        self.assertTrue(rotated)
        self.assertEqual(merged["__Secure-authjs.session-token"], "whole")
        self.assertNotIn("__Secure-authjs.session-token.0", merged)
        self.assertNotIn("__Secure-authjs.session-token.1", merged)

    def test_unrelated_dotted_cookie_names_untouched(self):
        # Only families the SERVER shard-writes get wholesale replacement;
        # unrelated dotted names keep single-name merge semantics.
        base = {"a.b.1": "keepme", "a.b": "base"}
        headers = FakeHeaders([
            ("set-cookie", "x.y.0=shard; Path=/"),
        ])
        merged, _ = session_worker.apply_set_cookies(base, headers)
        self.assertEqual(merged["a.b.1"], "keepme")
        self.assertEqual(merged["a.b"], "base")
        self.assertEqual(merged["x.y.0"], "shard")


class RefreshSessionTest(unittest.TestCase):
    def _run(self, response=None, error=None, cookie="__Secure-authjs.session-token=tok123", proxy=""):
        factory, holder = make_session_factory(response=response, error=error)
        fake_requests = mock.Mock()
        fake_requests.Session = factory
        with mock.patch.object(session_worker, "requests", fake_requests):
            result = session_worker.refresh_session(cookie, proxy=proxy)
        return result, holder

    def test_success_returns_token_and_rotated_cookie(self):
        body = json.dumps({"accessToken": "newtoken", "expires": "2999-01-01T00:00:00.000Z"})
        resp = FakeResponse(200, body, set_cookies=["__Secure-authjs.session-token=rotated; Path=/"])
        result, holder = self._run(response=resp)
        self.assertTrue(result["ok"])
        self.assertEqual(result["access_token"], "newtoken")
        self.assertIn("__Secure-authjs.session-token=rotated", result["rotated_cookie"])
        self.assertGreater(result["expires_in"], 0)

    def test_empty_session_object_is_unauthorized(self):
        resp = FakeResponse(200, "{}")
        result, _ = self._run(response=resp)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_kind"], "unauthorized")

    def test_401_is_unauthorized(self):
        resp = FakeResponse(401, "{}")
        result, _ = self._run(response=resp)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_kind"], "unauthorized")

    def test_html_403_is_cf_challenge(self):
        resp = FakeResponse(403, "<html>challenge</html>", content_type="text/html")
        result, _ = self._run(response=resp)
        self.assertEqual(result["error_kind"], "cf_challenge")

    def test_json_403_is_unauthorized(self):
        resp = FakeResponse(403, '{"error":"nope"}', content_type="application/json")
        result, _ = self._run(response=resp)
        self.assertEqual(result["error_kind"], "unauthorized")

    def test_network_error_kind(self):
        result, _ = self._run(error=ConnectionError("boom"))
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_kind"], "network")

    def test_proxy_is_explicit_and_forwarded(self):
        resp = FakeResponse(200, json.dumps({"accessToken": "t"}))
        result, holder = self._run(response=resp, proxy="http://127.0.0.1:7890")
        self.assertTrue(result["ok"])
        self.assertEqual(holder["kwargs"].get("proxy"), "http://127.0.0.1:7890")

    def test_no_proxy_means_no_proxy_key(self):
        resp = FakeResponse(200, json.dumps({"accessToken": "t"}))
        result, holder = self._run(response=resp, proxy="")
        self.assertNotIn("proxy", holder["kwargs"])

    def test_error_output_never_echoes_cookie(self):
        secret = "supersecretcookiematerial"
        result, _ = self._run(error=ConnectionError("boom"), cookie=f"__Secure-authjs.session-token={secret}")
        self.assertNotIn(secret, json.dumps(result))

    def test_unrotated_cookie_is_reused_verbatim(self):
        # No Set-Cookie in the response: the input cookie must survive
        # unchanged — that is the renewal contract.
        secret = "supersecretcookiematerial"
        body = json.dumps({"accessToken": "t"})
        resp = FakeResponse(200, body)
        result, _ = self._run(response=resp, cookie=f"__Secure-authjs.session-token={secret}")
        self.assertIn(secret, result["rotated_cookie"])
        self.assertFalse(result["cookie_rotated"])

    def test_bad_cookie_input_is_invalid(self):
        result, _ = self._run(cookie=";;;")
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_kind"], "invalid")


class MainContractTest(unittest.TestCase):
    def test_invalid_action_rejected(self):
        fake_stdin = io.StringIO(json.dumps({"action": "bogus"}))
        out = io.StringIO()
        with mock.patch("sys.stdin", fake_stdin), mock.patch("sys.stdout", out):
            session_worker.main()
        parsed = json.loads(out.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["error"], "invalid_action")


if __name__ == "__main__":
    unittest.main()
