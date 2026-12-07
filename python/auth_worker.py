"""Standalone DSH-style Platform HTTP auth worker for Magpie GPTFree.

Adapted from yang0/chatgpt2api-dsh/scripts/auth-worker.py (user-requested).
Uses the original HTTP authorization/password/TOTP/token flow, not Playwright
or Codex CLI. The login protocol is OpenAI Platform OAuth, not Codex OAuth.

The bundled utils/sentinel.py and utils/pkce.py are MIT-licensed code from
basketikun/chatgpt2api; source and copyright are recorded in THIRD_PARTY.md.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

# Resolve only the helpers bundled with GPTFree. No DSH installation,
# service directory, or environment is consulted.
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

try:
    from curl_cffi import requests
except ImportError:
    requests = None

try:
    from utils.pkce import generate_pkce
except ImportError:
    generate_pkce = None

try:
    from utils.sentinel import build_sentinel_token
except ImportError:
    build_sentinel_token = None

# One identity for the whole web pipeline: the UA, the client hints and the
# TLS profile curl_cffi presents (utils/browser_profile.py).  The login flow
# and the workers that later use the token must look like the same browser.
from utils.browser_profile import (
    IMPERSONATE,
    SEC_CH_UA,
    SEC_CH_UA_MOBILE,
    SEC_CH_UA_PLATFORM,
    USER_AGENT,
)




def parse_jwt_payload(t: str) -> dict:
    """Safely decode JWT payload JSON without signature verification."""
    try:
        parts = str(t or "").split(".")
        if len(parts) != 3:
            return {}
        padded = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except Exception:
        return {}


def get_totp(secret: str) -> str:
    """Calculate current 6-digit TOTP code from Base32 secret."""
    secret = secret.replace(" ", "").upper()
    secret += "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret)
    counter = int(time.time() // 30)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[19] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def resolve_proxy(custom_proxy: str = "") -> str:
    """Resolve proxy like the DSH worker: explicit value then environment/system."""
    if custom_proxy and str(custom_proxy).strip():
        return str(custom_proxy).strip()
    for env_key in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    # Check if common local proxy ports are listening
    import socket
    for port in (7890, 7897, 10809, 10808):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return f"http://127.0.0.1:{port}"
        except OSError:
            continue
    return ""


# Upstream error codes that mean the ACCOUNT itself is terminal — it is
# deactivated or does not exist, so no amount of retrying the password/TOTP
# flow will ever produce a token.  Credential mistakes (wrong_password,
# invalid_totp, incorrect_totp), captcha/CF walls and any 5xx/network shape
# are deliberately NOT in this set: they are transient and must never
# poison-mark an account as dead.
TERMINAL_ERROR_CODES = frozenset({
    "account_deactivated",
    "user_deactivated",
    "account_not_found",
    "user_not_found",
    "account_disabled",
    "user_disabled",
    "account_banned",
    "user_banned",
    "account_suspended",
    "user_suspended",
})


def extract_upstream_error_code(detail) -> str:
    """Pull OpenAI's machine error code out of a failed auth response body.

    The password/verify and mfa/verify endpoints answer failures with JSON
    like ``{"error": {"code": "account_deactivated", ...}}`` or occasionally
    a flat ``{"error": "account_deactivated"}``.  Only snake_case-ish machine
    tokens are accepted — free-text messages and HTML never classify, so a
    captcha page can never masquerade as a terminal account state.
    """
    candidates = []
    if isinstance(detail, dict):
        err = detail.get("error")
        if isinstance(err, dict):
            candidates.append(err.get("code"))
            candidates.append(err.get("error"))
        elif isinstance(err, str):
            candidates.append(err)
        for key in ("code", "error_code"):
            if key in detail:
                candidates.append(detail.get(key))
        # One level of nesting for shapes like {"detail": {"error": ...}}.
        inner = detail.get("detail")
        if isinstance(inner, dict):
            nested_err = inner.get("error")
            if isinstance(nested_err, dict):
                candidates.append(nested_err.get("code"))
            elif isinstance(nested_err, str):
                candidates.append(nested_err)
    elif isinstance(detail, str):
        try:
            parsed = json.loads(detail)
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            return extract_upstream_error_code(parsed)
    import re as _code_re
    for cand in candidates:
        if isinstance(cand, str) and _code_re.fullmatch(r"[a-z][a-z0-9_]{2,63}", cand.strip()):
            return cand.strip()
    return ""


def mark_terminal(result: dict) -> dict:
    """Annotate a failure dict with error_code / error_kind when terminal."""
    code = extract_upstream_error_code(result.get("detail"))
    if code:
        result["error_code"] = code
        if code in TERMINAL_ERROR_CODES:
            result["error_kind"] = "terminal"
    return result


def login_with_password_and_totp(email: str, password: str, totp_secret: str = "", proxy: str = "") -> dict:
    """
    Log in to OpenAI Platform OAuth via email, password, and optional TOTP 2FA.
    Returns token dict on success or error dict on failure.
    """
    if not requests or not generate_pkce or not build_sentinel_token:
        return {"ok": False, "error": "dependencies_missing", "detail": "curl_cffi or utils modules not found"}

    auth_base = "https://auth.openai.com"
    platform_oauth_audience = "https://api.openai.com/v1"
    platform_auth0_client = "eyJuYW1lIjoiYXV0aDAtc3BhLWpzIiwidmVyc2lvbiI6IjEuMjEuMCJ9"
    platform_oauth_client_id = "app_2SKx67EdpoN0G6j64rFvigXD"
    platform_oauth_redirect_uri = "https://platform.openai.com/auth/callback"
    user_agent = USER_AGENT

    session_kwargs = {"impersonate": IMPERSONATE, "verify": False}
    proxy_url = resolve_proxy(proxy)
    if proxy_url:
        session_kwargs["proxy"] = proxy_url

    session = requests.Session(**session_kwargs)
    device_id = str(uuid.uuid4())
    code_verifier, code_challenge = generate_pkce()

    session.cookies.set("oai-did", device_id, domain=".auth.openai.com")
    session.cookies.set("oai-did", device_id, domain="auth.openai.com")

    # 1. Authorize
    params = {
        "issuer": auth_base,
        "client_id": platform_oauth_client_id,
        "audience": platform_oauth_audience,
        "redirect_uri": platform_oauth_redirect_uri,
        "device_id": device_id,
        "screen_hint": "login_or_signup",
        "max_age": "0",
        "login_hint": email,
        "scope": "openid profile email offline_access",
        "response_type": "code",
        "response_mode": "query",
        "state": secrets.token_urlsafe(32),
        "nonce": secrets.token_urlsafe(32),
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "auth0Client": platform_auth0_client,
    }
    authorize_url = f"{auth_base}/api/accounts/authorize?{urlencode(params)}"
    try:
        resp = session.get(authorize_url, headers={"user-agent": user_agent}, allow_redirects=True, timeout=30)
    except Exception as e:
        return {"ok": False, "error": f"authorize_network_error: {str(e)}"}

    if resp.status_code not in (200, 302):
        return {"ok": False, "error": f"authorize_failed_{resp.status_code}"}

    # 2. Password verify
    login_headers = {
        "accept": "application/json",
        "accept-language": "zh-CN,zh;q=0.9",
        "content-type": "application/json",
        "origin": auth_base,
        "priority": "u=1, i",
        "user-agent": user_agent,
        "sec-ch-ua": SEC_CH_UA,
        "sec-ch-ua-mobile": SEC_CH_UA_MOBILE,
        "sec-ch-ua-platform": SEC_CH_UA_PLATFORM,
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "referer": f"{auth_base}/email-verification",
        "oai-device-id": device_id,
    }

    try:
        sentinel_val, oai_sc_val = build_sentinel_token(session, device_id, "password_verify")
        login_headers["openai-sentinel-token"] = sentinel_val
        if oai_sc_val:
            session.cookies.set("oai-sc", oai_sc_val, domain=".openai.com")
    except Exception:
        pass

    try:
        login_resp = session.post(
            f"{auth_base}/api/accounts/password/verify",
            headers=login_headers,
            json={"password": password},
            timeout=30,
        )
    except Exception as e:
        return {"ok": False, "error": f"password_verify_network_error: {str(e)}"}

    if login_resp.status_code != 200:
        return mark_terminal({"ok": False, "error": f"password_verify_failed_{login_resp.status_code}", "detail": login_resp.text})

    login_data = login_resp.json() if login_resp.text else {}
    continue_url = str(login_data.get("continue_url") or "").strip()
    auth_code = ""

    if continue_url and "code=" in continue_url:
        parsed_params = parse_qs(urlparse(continue_url).query)
        auth_code = str((parsed_params.get("code") or [""])[0]).strip()

    # 3. 2FA MFA challenge if needed
    if not auth_code:
        page_info = login_data.get("page", {})
        page_type = str(page_info.get("type") or "")
        if page_type == "mfa_challenge":
            factor_id = page_info.get("payload", {}).get("factor_id", "")
            if not factor_id:
                factors = page_info.get("payload", {}).get("factors", [])
                if factors:
                    factor_id = factors[0].get("id", "")

            if not factor_id:
                return {"ok": False, "error": "mfa_challenge_no_factor_id", "detail": login_data}

            if not totp_secret:
                return {"ok": False, "error": "mfa_challenge_requires_totp_secret", "detail": login_data}

            try:
                totp_code = get_totp(totp_secret)
            except binascii.Error:
                return {"ok": False, "error": "invalid_totp_secret_base32", "detail": "TOTP secret is not valid Base32"}
            except Exception as e:
                return {"ok": False, "error": f"totp_generation_failed: {str(e)}"}

            mfa_headers = dict(login_headers)
            try:
                mfa_sentinel, mfa_sc = build_sentinel_token(session, device_id, "verify_mfa")
                mfa_headers["openai-sentinel-token"] = mfa_sentinel
                if mfa_sc:
                    session.cookies.set("oai-sc", mfa_sc, domain=".openai.com")
            except Exception:
                pass

            mfa_headers["referer"] = f"{auth_base}/mfa-challenge/{factor_id}"

            try:
                mfa_resp = session.post(
                    f"{auth_base}/api/accounts/mfa/verify",
                    headers=mfa_headers,
                    json={
                        "id": factor_id,
                        "type": "totp",
                        "code": totp_code,
                    },
                    timeout=30,
                )
            except Exception as e:
                return {"ok": False, "error": f"mfa_verify_network_error: {str(e)}"}

            if mfa_resp.status_code != 200:
                return mark_terminal({"ok": False, "error": f"mfa_verify_failed_{mfa_resp.status_code}", "detail": mfa_resp.text})

            mfa_data = mfa_resp.json() if mfa_resp.text else {}
            mfa_continue_url = str(mfa_data.get("continue_url") or "").strip()
            if mfa_continue_url and "code=" in mfa_continue_url:
                parsed_params = parse_qs(urlparse(mfa_continue_url).query)
                auth_code = str((parsed_params.get("code") or [""])[0]).strip()

    if not auth_code:
        return mark_terminal({"ok": False, "error": "no_auth_code_obtained", "detail": login_data})

    # 4. Exchange Token
    platform_base = "https://platform.openai.com"
    token_headers = {
        "accept": "*/*",
        "accept-language": "zh-CN,zh;q=0.9",
        "auth0-client": platform_auth0_client,
        "cache-control": "no-cache",
        "content-type": "application/json",
        "origin": platform_base,
        "pragma": "no-cache",
        "priority": "u=1, i",
        "referer": f"{platform_base}/",
        "sec-ch-ua": SEC_CH_UA,
        "sec-ch-ua-mobile": SEC_CH_UA_MOBILE,
        "sec-ch-ua-platform": SEC_CH_UA_PLATFORM,
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site",
        "user-agent": user_agent,
    }
    token_payload = {
        "client_id": platform_oauth_client_id,
        "code_verifier": code_verifier,
        "grant_type": "authorization_code",
        "code": auth_code,
        "redirect_uri": platform_oauth_redirect_uri,
    }

    try:
        token_resp = session.post(
            f"{auth_base}/api/accounts/oauth/token",
            headers=token_headers,
            json=token_payload,
            timeout=60,
        )
    except Exception as e:
        return {"ok": False, "error": f"token_exchange_network_error: {str(e)}"}

    if token_resp.status_code != 200:
        return {"ok": False, "error": f"token_exchange_failed_{token_resp.status_code}", "detail": token_resp.text}

    token_data = token_resp.json() if token_resp.text else {}
    access_token = str(token_data.get("access_token") or "").strip()
    if not access_token:
        return {"ok": False, "error": "empty_access_token", "detail": token_data}

    result = {
        "ok": True,
        "email": email,
        "password": password,
        "totp_secret": totp_secret,
        "access_token": access_token,
        "refresh_token": str(token_data.get("refresh_token") or "").strip(),
        "id_token": str(token_data.get("id_token") or "").strip(),
        "expires_in": token_data.get("expires_in"),
    }

    # ---- SSO relay: capture a chatgpt.com web session cookie while the
    # auth.openai.com SSO cookie in this same session is still hot.  The
    # second authorize deliberately omits max_age — forcing a fresh
    # interactive login here would defeat the whole relay.
    capture = capture_web_session(session, device_id, email=email, password=password)
    result["session_cookie"] = capture.get("cookie") or ""
    result["session_capture"] = capture.get("status") or "failed:unknown"
    return result


# Parameters confirmed live against chatgpt.com's next-auth signin endpoint
# on 2026-12-07 (POST /api/auth/signin/openai → auth url query): the web
# client is app_X8zY6vW2pQ9tR3dE7nK1jL5gH with this exact redirect_uri.
WEB_OAUTH_CLIENT_ID = "app_X8zY6vW2pQ9tR3dE7nK1jL5gH"
WEB_OAUTH_REDIRECT_URI = "https://chatgpt.com/api/auth/callback/openai"
WEB_OAUTH_SCOPE = (
    "openid email profile offline_access model.request model.read "
    "organization.read organization.write"
)
WEB_OAUTH_AUDIENCE = "https://api.openai.com/v1"
# Cookie names worth persisting for the renewal path.  Auth-domain cookies
# (oai-sc, oai-did on .openai.com) are NOT stored — the renewal chain only
# talks to chatgpt.com, so keeping them would widen the stored credential
# surface for no benefit.
SESSION_COOKIE_PREFIXES = (
    "__Secure-authjs.session-token",
    # NOT a template placeholder: this is the literal cookie name next-auth
    # v4 minted ("__Secure-next-auth.session-token") before the authjs
    # rename.  chatgpt.com migrated to authjs, but older captures can still
    # carry the v4 name, so it stays in the preferred-ordering list.
    "__Secure-next-auth.session-token",
    "__Host-authjs.csrf-token",
    "cf_clearance",
)


import re as _re

_SHARD_RE = _re.compile(r"^(?P<base>.+)\.(?P<idx>\d+)$")


def _unshard(name: str) -> str:
    """Strip a next-auth chunk suffix (``.0``/``.1``/…) from a cookie name.

    next-auth splits oversized cookies into ``name.0``, ``name.1`` shards —
    measured live on chatgpt.com 2026-12-07 (the session token arrives as
    `__Secure-next-auth.session-token.0` + ``.1``).  Shards are independent cookie
    NAMES on the wire; the server reassembles them.
    """
    match = _SHARD_RE.match(str(name or ""))
    return match.group("base") if match else str(name or "")


def has_session_cookie(session) -> bool:
    """Whether the jar carries any chatgpt.com session-token cookie or shard."""
    try:
        for cookie in session.cookies.jar:
            domain = str(getattr(cookie, "domain", "") or "").lstrip(".")
            if not (domain == "chatgpt.com" or domain.endswith(".chatgpt.com")):
                continue
            base = _unshard(getattr(cookie, "name", "") or "")
            if base in ("__Secure-authjs.session-token", "__Secure-next-auth.session-token"):
                if getattr(cookie, "value", None):
                    return True
    except Exception:
        pass
    return False


def _chatgpt_cookie_string(session) -> str:
    """Serialize chatgpt.com-domain cookies from the jar, renewal-relevant ones first.

    Sharded names (``…session-token.0``, ``…session-token.1``) are kept
    verbatim: HTTP sends each shard as an independent cookie name and the
    server reassembles them, so storing the shard names as-is round-trips
    losslessly through session_worker.seed_cookie_jar.
    """
    pairs: dict[str, str] = {}
    try:
        for cookie in session.cookies.jar:
            domain = str(getattr(cookie, "domain", "") or "").lstrip(".")
            if not domain or not (domain == "chatgpt.com" or domain.endswith(".chatgpt.com")):
                continue
            name = getattr(cookie, "name", None)
            value = getattr(cookie, "value", None)
            if not name or not value or len(name) > 128 or len(str(value)) > 8192:
                continue
            # Skip transient CF load-balancer/bot cookies — they are cheap
            # to re-acquire and storing them implies an IP binding that the
            # next exchange may not satisfy anyway.  cf_clearance IS kept:
            # unlike __cf_bm it is a durable clearance pass.
            if str(name).startswith(("__cf_bm", "__cflb", "_cfuvid")):
                continue
            pairs[str(name)] = str(value)
    except Exception:
        return ""
    preferred = [n for n in SESSION_COOKIE_PREFIXES if n in pairs]
    # Shard names for the preferred families sort right after the unsharded
    # preferred names, keeping the serialized header stable and readable.
    def _sort_key(n: str) -> tuple:
        base = _unshard(n)
        if base in SESSION_COOKIE_PREFIXES and n not in SESSION_COOKIE_PREFIXES:
            return (SESSION_COOKIE_PREFIXES.index(base), 0, n)
        if n in SESSION_COOKIE_PREFIXES:
            return (SESSION_COOKIE_PREFIXES.index(n), 0, "")
        return (len(SESSION_COOKIE_PREFIXES), 1, n)

    rest = sorted((n for n in pairs if n not in preferred), key=_sort_key)
    ordered = preferred + rest
    return "; ".join(f"{n}={pairs[n]}" for n in ordered)


CHATGPT_WEB_BASE = "https://chatgpt.com"


def capture_web_session(session, device_id: str, email: str = "", password: str = "") -> dict:
    """SSO-relay a chatgpt.com web session through next-auth's real handshake.

    Live-measured 2026-12-07 (VT-01 confirmed): a hand-rolled authorize URL
    for the web client is rejected with 400 invalid_authorize_request.  The
    only working chain is chatgpt.com's own next-auth handshake, whose
    server-generated authorize URL carries the state/code_challenge pair
    that the callback's cookies are bound to:

      1. GET  chatgpt.com/api/auth/csrf            -> csrfToken (+ cookie)
      2. POST chatgpt.com/api/auth/signin/openai   -> {"url": authorize_url}
         (form-encoded csrfToken/callbackUrl/json=true)
      3. GET  <authorize_url> + &login_hint=<email> — the hot auth.openai.com
         SSO session from the password login makes this 307 straight through
         the callback into chatgpt.com, planting the session-token cookies
         (sharded as ``…session-token.0`` / ``.1``).

    Without login_hint the SSO session 302s to /choose-an-account, an HTML
    picker no HTTP client can complete — the hint is mandatory.  When the
    relay is declined (login form / interaction required), fall back once
    to a plain password verify — the session still carries partial state,
    so this stays cheaper than a full re-login.  Any failure degrades to a
    warning only: session capture is an enhancement, never a blocker.
    """
    auth_base = "https://auth.openai.com"

    def handshake() -> tuple[str, str]:
        """Run warmup + csrf + signin; return (authorize_url, failure_tag)."""
        # Warm-up navigation: a real browser arrives at chatgpt.com before
        # any next-auth XHR.  Measured live 2026-12-07: without it the csrf
        # endpoint intermittently answers a Cloudflare 403 HTML challenge.
        # The warmup response itself is allowed to be a 403/302 — what
        # matters is the cf_clearance/edge cookies it may plant.
        try:
            session.get(
                f"{CHATGPT_WEB_BASE}/",
                headers={
                    "user-agent": USER_AGENT,
                    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
                    "accept-language": "en-US,en;q=0.9",
                    "sec-fetch-dest": "document",
                    "sec-fetch-mode": "navigate",
                    "sec-fetch-site": "none",
                    "upgrade-insecure-requests": "1",
                },
                timeout=30,
            )
        except Exception:
            pass  # Warmup failure is not fatal — csrf may still succeed.
        try:
            csrf_resp = session.get(
                f"{CHATGPT_WEB_BASE}/api/auth/csrf",
                headers={
                    "user-agent": USER_AGENT,
                    "accept": "application/json",
                    "referer": f"{CHATGPT_WEB_BASE}/",
                    "sec-fetch-dest": "empty",
                    "sec-fetch-mode": "cors",
                    "sec-fetch-site": "same-origin",
                },
                timeout=30,
            )
        except Exception:
            return "", "network"
        if csrf_resp.status_code == 429:
            return "", "rate_limited"
        if csrf_resp.status_code >= 500:
            return "", f"server_error_{csrf_resp.status_code}"
        if csrf_resp.status_code != 200:
            return "", f"csrf_{csrf_resp.status_code}"
        try:
            csrf_token = str((csrf_resp.json() or {}).get("csrfToken") or "").strip()
        except Exception:
            csrf_token = ""
        if not csrf_token:
            return "", "csrf_missing"

        signin_headers = {
            "accept": "*/*",
            "content-type": "application/x-www-form-urlencoded",
            "origin": CHATGPT_WEB_BASE,
            "referer": f"{CHATGPT_WEB_BASE}/",
            "user-agent": USER_AGENT,
            "sec-ch-ua": SEC_CH_UA,
            "sec-ch-ua-mobile": SEC_CH_UA_MOBILE,
            "sec-ch-ua-platform": SEC_CH_UA_PLATFORM,
        }
        try:
            signin_resp = session.post(
                f"{CHATGPT_WEB_BASE}/api/auth/signin/openai",
                headers=signin_headers,
                data={
                    "csrfToken": csrf_token,
                    "callbackUrl": CHATGPT_WEB_BASE,
                    "json": "true",
                },
                timeout=30,
            )
        except Exception:
            return "", "network"
        if signin_resp.status_code == 429:
            return "", "rate_limited"
        if signin_resp.status_code >= 500:
            return "", f"server_error_{signin_resp.status_code}"
        if signin_resp.status_code != 200:
            return "", f"signin_{signin_resp.status_code}"
        try:
            url = str((signin_resp.json() or {}).get("url") or "").strip()
        except Exception:
            url = ""
        if not url:
            return "", "signin_no_url"
        if "auth.openai.com" not in urlparse(url).netloc:
            # The server must send us to auth.openai.com; anything else is
            # unclassifiable — never follow an arbitrary host with these cookies.
            return "", "signin_url_unexpected"
        return url, ""

    def follow(url: str) -> str:
        """GET the server-issued authorize URL (+login_hint); return status tag."""
        if email:
            sep = "&" if "?" in url else "?"
            url = url + sep + urlencode({"login_hint": email})
        try:
            resp = session.get(
                url,
                headers={"user-agent": USER_AGENT},
                allow_redirects=True,
                timeout=30,
            )
        except Exception:
            return "network"
        final_url = str(resp.url or "")
        final_host = urlparse(final_url).netloc
        if "chatgpt.com" in final_host and has_session_cookie(session):
            return "ok"
        # Precise status classification: only genuine credential/interaction
        # rejections may delete the caller's cookie downstream.  Transient
        # server/rate-limit/unexpected outcomes must use non-credential tags
        # so the JS side fails safe and keeps the old cookie.
        if resp.status_code in (400, 401, 403):
            return f"http_{resp.status_code}"
        if resp.status_code == 429:
            return "rate_limited"
        if resp.status_code >= 500:
            return f"server_error_{resp.status_code}"
        if resp.status_code == 200 and "auth.openai.com" in final_host:
            # Ended on an auth.openai.com HTML page: either the login form
            # or /choose-an-account (login_hint missing or unrecognized).
            # Both mean the SSO session was NOT accepted — credentials are
            # required, so the replay fallback applies.
            return "interaction_required"
        # Landing on chatgpt.com without a session cookie, 3xx stragglers,
        # the /api/auth/error bounce (state/pkce cookie mismatch), captcha
        # walls with odd statuses: unclassifiable — treat as transient.
        return f"unexpected_{resp.status_code}"

    def run_chain() -> str:
        """Full handshake + authorize chain; return 'ok' or a failure tag."""
        url, err = handshake()
        if err:
            return err
        return follow(url)

    if not requests or not generate_pkce:
        return {"cookie": "", "status": "failed:dependencies"}

    status = run_chain()
    if status == "ok":
        return {"cookie": _chatgpt_cookie_string(session), "status": "ok"}

    if status == "interaction_required" and password:
        # Fallback B2: replay the password inside the same session.  The
        # account's MFA was satisfied moments ago, so no second challenge
        # is expected here; if one appears we simply give up.
        login_headers = {
            "accept": "application/json",
            "accept-language": "zh-CN,zh;q=0.9",
            "content-type": "application/json",
            "origin": auth_base,
            "user-agent": USER_AGENT,
            "sec-ch-ua": SEC_CH_UA,
            "sec-ch-ua-mobile": SEC_CH_UA_MOBILE,
            "sec-ch-ua-platform": SEC_CH_UA_PLATFORM,
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
            "referer": f"{auth_base}/email-verification",
            "oai-device-id": device_id,
        }
        try:
            if build_sentinel_token:
                sentinel_val, oai_sc_val = build_sentinel_token(session, device_id, "password_verify")
                login_headers["openai-sentinel-token"] = sentinel_val
                if oai_sc_val:
                    session.cookies.set("oai-sc", oai_sc_val, domain=".openai.com")
        except Exception:
            pass
        try:
            replay = session.post(
                f"{auth_base}/api/accounts/password/verify",
                headers=login_headers,
                json={"password": password},
                timeout=30,
            )
        except Exception:
            return {"cookie": "", "status": "failed:replay_network"}
        if replay.status_code == 200:
            status = run_chain()
            if status == "ok":
                return {"cookie": _chatgpt_cookie_string(session), "status": "ok:password_replay"}
        return {"cookie": "", "status": f"failed:replay_{replay.status_code}"}

    return {"cookie": "", "status": f"failed:{status}"}


def main() -> None:
    """One account per process, stdin JSON / stdout JSON, no stdout tracing."""
    try:
        raw = sys.stdin.read(64 * 1024)
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("action") != "authenticate":
            print(json.dumps({"ok": False, "error": "invalid_input"}))
            return
        email = str(data.get("email") or "").strip()
        password = str(data.get("password") or "")
        secret = str(data.get("totp_secret") or "").strip()
        proxy = str(data.get("proxy") or "").strip()
        if not email or not password or len(email) > 254 or len(password) > 512:
            print(json.dumps({"ok": False, "error": "missing_login"}))
            return
        value = login_with_password_and_totp(email, password, secret, proxy=proxy)
        # Output is consumed privately by the Magpie plugin host; never dump
        # upstream HTML or diagnostic detail that may contain session data.
        if not value.get("ok"):
            failure = {"ok": False, "error": str(value.get("error") or "auth_failed")[:120]}
            # Terminal account states (deactivated / not found) must reach
            # the JS side as machine-readable fields so the account can be
            # parked instead of retried on every sweep.  The code itself is
            # a fixed snake_case token, never user data.
            code = str(value.get("error_code") or "")
            if code:
                failure["error_code"] = code[:64]
            if value.get("error_kind") == "terminal" and code:
                failure["error_kind"] = "terminal"
            print(json.dumps(failure))
            return
        print(json.dumps({
            "ok": True, "access_token": value.get("access_token") or "",
            "refresh_token": value.get("refresh_token") or "",
            "id_token": value.get("id_token") or "",
            "expires_in": value.get("expires_in"),
            # Session capture is advisory: empty string + a status tag when
            # the SSO relay did not produce a web session.  Never fatal.
            "session_cookie": value.get("session_cookie") or "",
            "session_capture": str(value.get("session_capture") or "skipped")[:80],
        }))
    except Exception:
        print(json.dumps({"ok": False, "error": "auth_worker_error"}))

if __name__ == "__main__":
    main()
