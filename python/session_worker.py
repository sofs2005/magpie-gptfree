"""ChatGPT web session token-exchange worker.

Reads one JSON object on stdin, writes one JSON object on stdout, then exits.
Never a long-running process. Errors are sanitized: no cookie values, no
token material and no upstream HTML ever reach stdout.

Actions
-------
refresh_session
    GET https://chatgpt.com/api/auth/session with the account's captured
    web-session cookie, through the account's explicit proxy, presenting the
    shared browser fingerprint (utils/browser_profile). Parses the returned
    accessToken plus any Set-Cookie rotation and returns a rebuilt cookie
    string for atomic vault write-back.
"""
from __future__ import annotations

import json
import sys
import time
from http.cookies import SimpleCookie
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

try:
    from curl_cffi import requests
except ImportError:
    requests = None

from utils.browser_profile import (
    IMPERSONATE,
    SEC_CH_UA,
    SEC_CH_UA_MOBILE,
    SEC_CH_UA_PLATFORM,
    USER_AGENT as DEFAULT_USER_AGENT,
)

MAX_STDIN_BYTES = 64 * 1024
MAX_ERROR_LEN = 120
CHATGPT_BASE = "https://chatgpt.com"
SESSION_ENDPOINT = CHATGPT_BASE + "/api/auth/session"


def truncate(value: object, limit: int = MAX_ERROR_LEN) -> str:
    """One-line, length-capped error text with no secrets in it."""
    text = " ".join(str(value or "").split())
    return text[:limit]


def parse_cookie_header(cookie_string: str) -> dict:
    """Parse a Cookie header string into {name: value}, last write wins."""
    pairs: dict[str, str] = {}
    for part in str(cookie_string or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, value = part.partition("=")
        name = name.strip()
        if not name or len(name) > 128:
            continue
        pairs[name] = value.strip()
    return pairs


def seed_cookie_jar(session, cookie_string: str) -> int:
    """Load a stored Cookie header string into the jar, pinned to chatgpt.com."""
    count = 0
    for name, value in parse_cookie_header(cookie_string).items():
        # Session cookies carry no domain attribute when stored this way;
        # pin them so they never leak to any non-chatgpt.com host.
        session.cookies.set(name, value, domain=".chatgpt.com", path="/")
        count += 1
    return count


def collect_chatgpt_cookies(session) -> dict:
    """Snapshot every chatgpt.com-domain cookie in the jar."""
    found: dict[str, str] = {}
    try:
        for cookie in session.cookies.jar:
            domain = str(getattr(cookie, "domain", "") or "").lstrip(".")
            if domain and (domain == "chatgpt.com" or domain.endswith(".chatgpt.com")):
                if getattr(cookie, "name", None) and getattr(cookie, "value", None):
                    found[cookie.name] = cookie.value
    except Exception:
        pass
    return found


import re as _re

_SHARD_RE = _re.compile(r"^(?P<base>.+\.)(?P<idx>\d+)$")


def _shard_base(name: str) -> str:
    """Base name of a next-auth chunked cookie, or '' when unsharded.

    next-auth splits oversized cookies into ``name.0``, ``name.1`` shards —
    measured live on chatgpt.com 2026-12-07: the session token arrives as
    `__Secure-next-auth.session-token.0` + ``.1``.  Chunk count can CHANGE on rotation
    (token length varies), so a family of shards must be replaced as a set.
    """
    match = _SHARD_RE.match(str(name or ""))
    return match.group("base") if match else ""


def apply_set_cookies(base: dict, headers) -> tuple[dict, bool]:
    """Merge response Set-Cookie headers over the snapshot. Returns (merged, rotated).

    Shard-aware: when the server sets ANY shard of a chunked cookie family
    (or the bare name of a family previously stored as shards), every stale
    shard of that family in the base snapshot is dropped before applying —
    otherwise an old ``name.2`` would survive a rotation to a two-shard token
    and corrupt the reassembled value.
    """
    rotated = False
    raw_headers: list[str] = []
    try:
        raw_headers = [v for _, v in headers.multi_items() if _.lower() == "set-cookie"]
    except Exception:
        try:
            single = headers.get("set-cookie")
            if single:
                raw_headers = [single]
        except Exception:
            raw_headers = []
    # First pass: parse all incoming operations so family detection sees
    # the whole batch regardless of header ordering.
    ops: list[tuple[str, object]] = []  # (name, morsel)
    for header in raw_headers:
        try:
            parsed = SimpleCookie()
            parsed.load(header)
        except Exception:
            continue
        for name, morsel in parsed.items():
            if not name or len(name) > 128 or len(str(morsel.value)) > 8192:
                continue
            ops.append((name, morsel))
    # Determine which shard families are being rewritten.  Family keys are
    # the bare base name (trailing dot stripped).  A family is rewritten
    # when any incoming op is a shard ``X.N``, or the bare ``X`` while the
    # base snapshot holds shards of X.
    families: set[str] = set()
    for name, morsel in ops:
        if _morsel_is_deletion(morsel, morsel.value):
            continue
        shard_base = _shard_base(name)
        if shard_base:
            families.add(shard_base.rstrip("."))
        elif any(_shard_base(k).rstrip(".") == name for k in base):
            families.add(name)
    merged = dict(base)
    for fam in families:
        for key in [k for k in merged if k != fam and _shard_base(k).rstrip(".") == fam]:
            # Drop stale shards of this family — the incoming set replaces
            # them wholesale.  (A pre-existing bare `fam` value stays until
            # the op applies.)
            del merged[key]
            rotated = True
    for name, morsel in ops:
        value = morsel.value
        if _morsel_is_deletion(morsel, value):
            # Deletion of a family root also deletes every shard of it.
            if name in merged:
                rotated = True
                del merged[name]
            for key in [k for k in merged if _shard_base(k).rstrip(".") == name]:
                rotated = True
                del merged[key]
            continue
        if merged.get(name) != value:
            rotated = True
        merged[name] = value
    return merged, rotated


def _morsel_is_deletion(morsel, value: str) -> bool:
    """Whether a Set-Cookie morsel means "delete this cookie".

    Deletion semantics per RFC 6265: an empty value, a Max-Age numerically
    less than or equal to zero (negative values are the standard delete
    directive, e.g. ``Max-Age=-1``), or an Expires date in the past.
    """
    if value == "":
        return True
    # Numeric comparison: any non-positive Max-Age is a deletion, not just
    # the exact string "0".  Non-numeric / absent Max-Age imposes nothing.
    raw_max_age = str(morsel["max-age"] or "").strip()
    if raw_max_age:
        try:
            if int(raw_max_age) <= 0:
                return True
        except (TypeError, ValueError):
            pass
    raw_expires = str(morsel["expires"] or "").strip()
    if raw_expires:
        try:
            from datetime import datetime, timezone
            from email.utils import parsedate_to_datetime
            expires_dt = parsedate_to_datetime(raw_expires)
            if isinstance(expires_dt, datetime):
                if expires_dt.tzinfo is None:
                    expires_dt = expires_dt.replace(tzinfo=timezone.utc)
                if expires_dt <= datetime.now(timezone.utc):
                    return True
        except Exception:
            pass
    return False


def serialize_cookie(pairs: dict) -> str:
    """Back to Cookie header form, session cookie first for readability."""
    names = sorted(pairs.keys(), key=lambda n: (not n.startswith("__Secure-"), n))
    return "; ".join(f"{name}={pairs[name]}" for name in names)


def refresh_session(cookie_string: str, proxy: str = "", user_agent: str = "") -> dict:
    """Exchange a stored web session cookie for a fresh access token."""
    if not requests:
        return {"ok": False, "error": "curl_cffi_missing", "error_kind": "invalid"}
    if not cookie_string or len(cookie_string) > 32768:
        return {"ok": False, "error": "missing_or_oversized_session_cookie", "error_kind": "invalid"}

    session_kwargs = {"impersonate": IMPERSONATE, "verify": False}
    proxy_url = str(proxy or "").strip()
    if proxy_url:
        # The proxy is mandatory context from the caller (account binding);
        # no environment fallback here — the shared-knowledge rules demand
        # an explicit per-account value.
        session_kwargs["proxy"] = proxy_url

    session = requests.Session(**session_kwargs)
    if not seed_cookie_jar(session, cookie_string):
        return {"ok": False, "error": "unparseable_session_cookie", "error_kind": "invalid"}

    ua = str(user_agent or "").strip() or DEFAULT_USER_AGENT
    headers = {
        "accept": "application/json",
        "accept-language": "en-US,en;q=0.9",
        "user-agent": ua,
        "sec-ch-ua": SEC_CH_UA,
        "sec-ch-ua-mobile": SEC_CH_UA_MOBILE,
        "sec-ch-ua-platform": SEC_CH_UA_PLATFORM,
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "referer": f"{CHATGPT_BASE}/",
    }

    try:
        resp = session.get(SESSION_ENDPOINT, headers=headers, timeout=30)
    except Exception as exc:
        return {
            "ok": False,
            "error": truncate(f"network: {type(exc).__name__}"),
            "error_kind": "network",
        }

    status = resp.status_code
    if status == 401:
        return {"ok": False, "error": "unauthorized_401", "error_kind": "unauthorized"}
    if status == 403:
        # A 403 from chatgpt.com behind Cloudflare is ambiguous: the session
        # may be dead, or the edge may be challenging. Heuristic: a JSON
        # body means the application answered (session dead); an HTML body
        # means the challenge layer did (retryable).
        ctype = str(resp.headers.get("content-type", "") or "")
        if "json" in ctype:
            return {"ok": False, "error": "unauthorized_403", "error_kind": "unauthorized"}
        return {"ok": False, "error": "cf_challenge_403", "error_kind": "cf_challenge"}
    if status == 429:
        return {"ok": False, "error": "cf_challenge_429", "error_kind": "cf_challenge"}
    if status != 200:
        return {"ok": False, "error": truncate(f"unexpected_status_{status}"), "error_kind": "invalid"}

    try:
        data = resp.json()
    except Exception:
        return {"ok": False, "error": "invalid_json_body", "error_kind": "invalid"}

    if not isinstance(data, dict) or not data:
        # next-auth answers an empty object when the cookie is unrecognized.
        return {"ok": False, "error": "session_unrecognized", "error_kind": "unauthorized"}

    access_token = str(data.get("accessToken") or "").strip()
    if not access_token or len(access_token) > 16384:
        return {"ok": False, "error": "no_access_token_in_session", "error_kind": "unauthorized"}

    expires_in = 0
    expires_at = str(data.get("expires") or "").strip()
    if expires_at:
        try:
            from datetime import datetime, timezone
            parsed = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            expires_in = max(0, int((parsed - datetime.now(timezone.utc)).total_seconds()))
        except Exception:
            expires_in = 0

    before = collect_chatgpt_cookies(session) or parse_cookie_header(cookie_string)
    merged, rotated = apply_set_cookies(before, resp.headers)
    # curl_cffi updates its jar from the response before returning, so names
    # the jar now carries at a DIFFERENT value than the Set-Cookie merge
    # produced are jar truth for redirect-chain cookies we never saw.  Names
    # present in neither update are simply what went in.
    jar_now = collect_chatgpt_cookies(session)
    for name, value in jar_now.items():
        if merged.get(name) != value and before.get(name) != value:
            merged[name] = value

    return {
        "ok": True,
        "access_token": access_token,
        "expires_in": expires_in,
        "rotated_cookie": serialize_cookie(merged),
        "cookie_rotated": bool(rotated),
    }


def main() -> None:
    """One exchange per process. stdout is exactly one JSON line."""
    try:
        raw = sys.stdin.read(MAX_STDIN_BYTES)
        data = json.loads(raw)
    except Exception:
        print(json.dumps({"ok": False, "error": "invalid_input", "error_kind": "invalid"}))
        return
    if not isinstance(data, dict) or data.get("action") != "refresh_session":
        print(json.dumps({"ok": False, "error": "invalid_action", "error_kind": "invalid"}))
        return
    cookie = str(data.get("session_cookie") or "")
    proxy = str(data.get("proxy") or "").strip()
    user_agent = str(data.get("user_agent") or "").strip()
    result = refresh_session(cookie, proxy=proxy, user_agent=user_agent)
    # Final scrub: never echo the input cookie or token material in errors.
    if not result.get("ok"):
        result["error"] = truncate(result.get("error"))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
