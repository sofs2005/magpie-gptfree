import assert from "node:assert/strict";
import { test, beforeEach } from "node:test";
import {
  SESSION_KINDS,
  SessionRenewalError,
  mergeCookieString,
  parseCookieString,
  recordRenewalPath,
  redactCookie,
  redactSecret,
  refreshSessionToken,
  renewalPathStats,
  resetRenewalPathStats,
  resetSessionBreaker,
  sessionPathBlocked,
  normalizeSessionWorkerResult,
} from "../lib/session-renewal.mjs";
import { renewAccount, sessionCaptureIsCredentialRejection } from "../lib/codex-pool.mjs";

function makeFakeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

beforeEach(() => {
  resetSessionBreaker();
  resetRenewalPathStats();
});

test("parseCookieString / mergeCookieString roundtrip and deletion", () => {
  const parsed = parseCookieString("a=1; b=2; bad; c=");
  assert.equal(parsed.a, "1");
  assert.equal(parsed.b, "2");
  assert.ok(!("bad" in parsed));

  const merged = mergeCookieString("a=1; b=2", { b: "rotated", d: "4", a: "" });
  const again = parseCookieString(merged);
  assert.equal(again.b, "rotated");
  assert.equal(again.d, "4");
  assert.ok(!("a" in again));
});

test("sharded session-token cookie names round-trip verbatim", () => {
  // next-auth chunks oversized cookies as name.0/name.1 — measured live on
  // chatgpt.com 2026-12-07.  The JS side treats shard names as independent
  // cookie names everywhere: parse, merge, redact and worker input.
  const sharded = "__Secure-next-auth.session-token.0=p0; __Secure-next-auth.session-token.1=p1; cf_clearance=cf";
  const parsed = parseCookieString(sharded);
  assert.equal(parsed["__Secure-next-auth.session-token.0"], "p0");
  assert.equal(parsed["__Secure-next-auth.session-token.1"], "p1");
  const merged = mergeCookieString(sharded, { "__Secure-next-auth.session-token.1": "rotated1" });
  const again = parseCookieString(merged);
  assert.equal(again["__Secure-next-auth.session-token.0"], "p0");
  assert.equal(again["__Secure-next-auth.session-token.1"], "rotated1");
  const redacted = redactCookie(sharded);
  assert.ok(!redacted.includes("=p0;") || redacted.includes("…"), "values must be redacted");
});

test("redaction keeps only front6/back4 and never leaks middles", () => {
  const redacted = redactSecret("abcdefghijklmnopqrstuvwxyz");
  assert.equal(redacted, "abcdef…wxyz");
  assert.equal(redactSecret("short"), "[redacted]");
  const cookie = redactCookie("__Secure-authjs.session-token=abcdefghijklmnopqrstuvwxyz; cf=xx");
  assert.ok(cookie.includes("__Secure-authjs.session-token=abcdef…wxyz"));
  assert.ok(!cookie.includes("abcdefghijklmnopqrstuvwxyz"));
});

test("normalizeSessionWorkerResult accepts valid and rejects malformed payloads", () => {
  const good = normalizeSessionWorkerResult(JSON.stringify({
    ok: true, access_token: "tok", rotated_cookie: "a=1", cookie_rotated: true, expires_in: 3600,
  }));
  assert.equal(good.accessToken, "tok");
  assert.equal(good.rotatedCookie, "a=1");
  assert.equal(good.cookieRotated, true);

  assert.throws(() => normalizeSessionWorkerResult("not json"), SessionRenewalError);
  assert.throws(
    () => normalizeSessionWorkerResult(JSON.stringify({ ok: true, access_token: "", rotated_cookie: "" })),
    /缺少 token/,
  );
  try {
    normalizeSessionWorkerResult(JSON.stringify({ ok: false, error: "x", error_kind: "unauthorized" }));
    assert.fail("should throw");
  } catch (err) {
    assert.equal(err.kind, SESSION_KINDS.UNAUTHORIZED);
  }
});

test("refreshSessionToken passes cookie+proxy verbatim and never env-resolves", async () => {
  const seen = {};
  const result = await refreshSessionToken(
    { email: "a@example.com", sessionCookie: "__Secure-authjs.session-token=tok", sessionUA: "UA/1" },
    {
      proxy: "socks5://u@h:1",
      python: async () => "/bin/echo-python",
      worker: async (command, args, opts) => {
        seen.input = JSON.parse(opts.input);
        return JSON.stringify({ ok: true, access_token: "fresh", rotated_cookie: "a=1", cookie_rotated: false });
      },
    },
  );
  assert.equal(result.accessToken, "fresh");
  assert.equal(seen.input.session_cookie, "__Secure-authjs.session-token=tok");
  assert.equal(seen.input.proxy, "socks5://u@h:1");
  assert.equal(seen.input.user_agent, "UA/1");
  assert.equal(seen.input.action, "refresh_session");
});

test("refreshSessionToken breaker: 3 consecutive unauthorized fuse 24h", async () => {
  const fail = async () => JSON.stringify({ ok: false, error: "unauthorized_401", error_kind: "unauthorized" });
  const deps = { python: async () => "py", worker: fail };
  const account = { email: "fuse@example.com", sessionCookie: "x=1" };
  for (let i = 0; i < 3; i++) {
    await assert.rejects(refreshSessionToken(account, deps), SessionRenewalError);
  }
  assert.equal(sessionPathBlocked("fuse@example.com"), "circuit_open");
  // While fused, calls reject before ever reaching the worker.
  let workerCalled = false;
  await assert.rejects(
    refreshSessionToken(account, { ...deps, worker: async () => { workerCalled = true; return "{}"; } }),
    /熔断/,
  );
  assert.equal(workerCalled, false);
});

test("refreshSessionToken cf/network failures back off without fusing", async () => {
  const cf = async () => JSON.stringify({ ok: false, error: "cf", error_kind: "cf_challenge" });
  const deps = { python: async () => "py", worker: cf };
  const account = { email: "cf@example.com", sessionCookie: "x=1" };
  for (let i = 0; i < 3; i++) {
    await assert.rejects(refreshSessionToken(account, deps), SessionRenewalError);
    assert.notEqual(sessionPathBlocked("cf@example.com"), "circuit_open");
  }
  assert.equal(sessionPathBlocked("cf@example.com"), "backoff");
});

test("renewAccount prefers refreshToken, then session, then password", async () => {
  const calls = [];
  const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "s@example.com" });
  const account = {
    email: "s@example.com",
    password: "pw",
    totp: "",
    refreshToken: "rt",
    sessionCookie: "cookie=1",
    accessToken: makeFakeJwt({ exp: 1 }),
  };
  const deps = {
    refreshOAuth: async () => { calls.push("refresh"); throw new Error("rt dead"); },
    sessionRefresh: async () => {
      calls.push("session");
      return { accessToken: future, rotatedCookie: "cookie=2", cookieRotated: true, expiresIn: 3600 };
    },
    authenticate: async () => { calls.push("password"); throw new Error("should not reach"); },
    verify: async () => ({ accepted: true }),
    save: async (rec) => { calls.push("save"); deps._saved = rec; },
  };
  const record = await renewAccount(account, deps);
  assert.deepEqual(calls, ["refresh", "session", "save"]);
  assert.equal(record.accessToken, future);
  // Atomic write-back: token AND rotated cookie land in one record.
  assert.equal(record.sessionCookie, "cookie=2");
  const stats = renewalPathStats();
  assert.equal(stats.refreshToken.fail, 1);
  assert.equal(stats.session.ok, 1);
});

test("renewAccount session path falls back to password when cookie is dead", async () => {
  const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "p@example.com" });
  const calls = [];
  const account = {
    email: "p@example.com",
    password: "pw",
    totp: "",
    sessionCookie: "cookie=dead",
    accessToken: makeFakeJwt({ exp: 1 }),
  };
  let saved;
  const record = await renewAccount(account, {
    refreshOAuth: async () => { throw new Error("no rt"); },
    sessionRefresh: async () => {
      calls.push("session");
      throw new SessionRenewalError(SESSION_KINDS.UNAUTHORIZED, "unauthorized_401");
    },
    authenticate: async () => {
      calls.push("password");
      return {
        tokens: {
          access: future, refresh: "", id: "",
          sessionCookie: "cookie=recaptured", sessionCapture: "ok",
        },
      };
    },
    verify: async () => ({ accepted: true }),
    save: async (rec) => { saved = rec; },
  });
  assert.deepEqual(calls, ["session", "password"]);
  assert.equal(saved.sessionCookie, "cookie=recaptured");
  assert.equal(renewalPathStats().session.fail, 1);
  assert.equal(renewalPathStats().password.ok, 1);
  assert.ok(record);
});

test("renewAccount drops dead session fields when password login recaptures nothing", async () => {
  const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "d@example.com" });
  const account = {
    email: "d@example.com",
    password: "pw",
    totp: "",
    sessionCookie: "cookie=dead",
    sessionMeta: "{}",
    accessToken: makeFakeJwt({ exp: 1 }),
  };
  let saved;
  await renewAccount(account, {
    refreshOAuth: async () => { throw new Error("no rt"); },
    sessionRefresh: async () => { throw new SessionRenewalError(SESSION_KINDS.UNAUTHORIZED, "unauthorized_401"); },
    authenticate: async () => ({
      tokens: { access: future, refresh: "", id: "", sessionCookie: "", sessionCapture: "failed:interaction_required" },
    }),
    verify: async () => ({ accepted: true }),
    save: async (rec) => { saved = rec; },
  });
  assert.equal(saved.sessionCookie, undefined);
  assert.equal(saved.sessionMeta, undefined);
});

test("renewAccount preserves old session cookie when capture fails transiently (network)", async () => {
  const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "t@example.com" });
  const account = {
    email: "t@example.com",
    password: "pw",
    totp: "",
    sessionCookie: "cookie=maybevalid",
    sessionMeta: "{}",
    sessionUA: "UA/1",
    accessToken: makeFakeJwt({ exp: 1 }),
  };
  let saved;
  await renewAccount(account, {
    refreshOAuth: async () => { throw new Error("no rt"); },
    sessionRefresh: async () => { throw new SessionRenewalError(SESSION_KINDS.UNAUTHORIZED, "unauthorized_401"); },
    authenticate: async () => ({
      tokens: { access: future, refresh: "", id: "", sessionCookie: "", sessionCapture: "failed:replay_network" },
    }),
    verify: async () => ({ accepted: true }),
    save: async (rec) => { saved = rec; },
  });
  // Transient network failure must not destroy a possibly-still-valid cookie.
  assert.equal(saved.sessionCookie, "cookie=maybevalid");
  assert.equal(saved.sessionMeta, "{}");
  assert.equal(saved.sessionUA, "UA/1");
});

test("renewAccount preserves old session cookie when capture fails transiently (replay 5xx)", async () => {
  const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "t5@example.com" });
  const account = {
    email: "t5@example.com",
    password: "pw",
    totp: "",
    sessionCookie: "cookie=maybevalid",
    sessionMeta: "{}",
    accessToken: makeFakeJwt({ exp: 1 }),
  };
  let saved;
  await renewAccount(account, {
    refreshOAuth: async () => { throw new Error("no rt"); },
    sessionRefresh: async () => { throw new SessionRenewalError(SESSION_KINDS.UNAUTHORIZED, "unauthorized_401"); },
    authenticate: async () => ({
      tokens: { access: future, refresh: "", id: "", sessionCookie: "", sessionCapture: "failed:replay_500" },
    }),
    verify: async () => ({ accepted: true }),
    save: async (rec) => { saved = rec; },
  });
  assert.equal(saved.sessionCookie, "cookie=maybevalid");
});

test("renewAccount drops session fields on credential-class capture rejections (401/403)", async () => {
  for (const capture of ["failed:replay_401", "failed:replay_403", "failed:http_403", "failed:interaction_required"]) {
    const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "c@example.com" });
    const account = {
      email: "c@example.com",
      password: "pw",
      totp: "",
      sessionCookie: "cookie=dead",
      sessionMeta: "{}",
      accessToken: makeFakeJwt({ exp: 1 }),
    };
    let saved;
    await renewAccount(account, {
      refreshOAuth: async () => { throw new Error("no rt"); },
      sessionRefresh: async () => { throw new SessionRenewalError(SESSION_KINDS.UNAUTHORIZED, "unauthorized_401"); },
      authenticate: async () => ({
        tokens: { access: future, refresh: "", id: "", sessionCookie: "", sessionCapture: capture },
      }),
      verify: async () => ({ accepted: true }),
      save: async (rec) => { saved = rec; },
    });
    assert.equal(saved.sessionCookie, undefined, capture);
    assert.equal(saved.sessionMeta, undefined, capture);
  }
});

test("sessionCaptureIsCredentialRejection classifies failure tags", () => {
  assert.equal(sessionCaptureIsCredentialRejection("failed:interaction_required"), true);
  assert.equal(sessionCaptureIsCredentialRejection("failed:http_401"), true);
  assert.equal(sessionCaptureIsCredentialRejection("failed:http_403"), true);
  assert.equal(sessionCaptureIsCredentialRejection("failed:replay_401"), true);
  assert.equal(sessionCaptureIsCredentialRejection("failed:replay_network"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:replay_500"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:dependencies"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:unknown"), false);
  // Transient relay outcomes from auth_worker follow() (QA round-2 D1):
  // transient statuses must never trigger cookie deletion.
  assert.equal(sessionCaptureIsCredentialRejection("failed:rate_limited"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:server_error_500"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:server_error_502"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:server_error_503"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:unexpected_418"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:unexpected_200"), false);
  assert.equal(sessionCaptureIsCredentialRejection("failed:network"), false);
  // Credential-side tags stay on the delete side.
  assert.equal(sessionCaptureIsCredentialRejection("failed:http_400"), true);
  assert.equal(sessionCaptureIsCredentialRejection("failed:http_429"), false);
  assert.equal(sessionCaptureIsCredentialRejection("ok"), false);
  assert.equal(sessionCaptureIsCredentialRejection("skipped"), false);
  assert.equal(sessionCaptureIsCredentialRejection(""), false);
});

test("renewAccount persists rotated session cookie even when token verification fails", async () => {
  // The server rotated the cookie during the exchange (old cookie is now
  // invalid server-side), but the exchanged token failed /codex/models
  // verification.  The rotated cookie is the newest valid state and MUST be
  // written back even though we fall through to the password path.
  const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "v@example.com" });
  const account = {
    email: "v@example.com",
    password: "pw",
    totp: "",
    sessionCookie: "cookie=old",
    accessToken: makeFakeJwt({ exp: 1 }),
  };
  const saves = [];
  const record = await renewAccount(account, {
    refreshOAuth: async () => { throw new Error("no rt"); },
    sessionRefresh: async () => ({
      accessToken: "badtoken",
      rotatedCookie: "cookie=rotated",
      cookieRotated: true,
      expiresIn: 3600,
    }),
    verify: async (token) => ({ accepted: token !== "badtoken" }),
    authenticate: async () => ({
      tokens: { access: future, refresh: "", id: "", sessionCookie: "", sessionCapture: "failed:interaction_required" },
    }),
    save: async (rec) => { saves.push(rec); },
  });
  // First save: the rotated cookie alone (no new access token trusted).
  assert.equal(saves.length, 2);
  assert.equal(saves[0].sessionCookie, "cookie=rotated");
  assert.equal(saves[0].accessToken, account.accessToken, "bad token must never be persisted");
  // Final record comes from the password path, which inherits the rotated
  // cookie through the updated account object; the interaction_required
  // capture failure then drops it (the relay rejection proves it dead).
  assert.equal(record.accessToken, future);
});

test("renewAccount keeps rotated cookie when password-path capture fails transiently", async () => {
  // Rotation happened, token failed verify, password login succeeded but its
  // capture failed with a network blip: the rotated cookie must survive.
  const future = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 3600, email: "w@example.com" });
  const account = {
    email: "w@example.com",
    password: "pw",
    totp: "",
    sessionCookie: "cookie=old",
    accessToken: makeFakeJwt({ exp: 1 }),
  };
  const saves = [];
  const record = await renewAccount(account, {
    refreshOAuth: async () => { throw new Error("no rt"); },
    sessionRefresh: async () => ({
      accessToken: "badtoken",
      rotatedCookie: "cookie=rotated",
      cookieRotated: true,
      expiresIn: 3600,
    }),
    verify: async (token) => ({ accepted: token !== "badtoken" }),
    authenticate: async () => ({
      tokens: { access: future, refresh: "", id: "", sessionCookie: "", sessionCapture: "failed:replay_network" },
    }),
    save: async (rec) => { saves.push(rec); },
  });
  assert.equal(record.sessionCookie, "cookie=rotated");
  assert.equal(record.accessToken, future);
});

test("recordRenewalPath accumulates per-path counters", () => {
  recordRenewalPath("x@example.com", "session", true);
  recordRenewalPath("x@example.com", "session", true);
  recordRenewalPath("y@example.com", "session", false);
  const stats = renewalPathStats();
  assert.deepEqual(stats.session, { ok: 2, fail: 1 });
});

test("session renewal error messages carry no cookie material", async () => {
  const secret = "testonly_fakecookievalue_no_real_secret_here";
  try {
    await refreshSessionToken(
      { email: "sec@example.com", sessionCookie: `k=${secret}` },
      {
        python: async () => "py",
        worker: async () => JSON.stringify({ ok: false, error: "unauthorized_401", error_kind: "unauthorized" }),
      },
    );
    assert.fail("should throw");
  } catch (err) {
    assert.ok(!String(err.message).includes(secret));
  }
});
