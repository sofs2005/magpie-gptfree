import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CODEX_CLIENT_ID,
  buildCodexAuthorizeUrl,
  createWebOAuthFlow,
  generatePkcePair,
  openExternalUrl,
  parseCallbackInput,
} from "../lib/web-oauth.mjs";
import { webOAuthMethod } from "../lib/provider-native-signin.mjs";
import { renewAccount, rotateAccountsForTest } from "../lib/codex-pool.mjs";
import { createInMemoryStatsStore } from "../lib/pool-stats.mjs";
import { POOL_MARKER, POOL_PROVIDER, accountSlotTag } from "../lib/pool-connection.mjs";

function makeFakeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}


test("web-oauth builds standard Codex PKCE URL and parses callback URLs safely", () => {
  const pkce = generatePkcePair();
  assert.ok(pkce.verifier.length >= 43);
  assert.ok(pkce.challenge.length >= 43);

  const url = buildCodexAuthorizeUrl({ state: "st_abc123", codeChallenge: pkce.challenge });
  const parsed = new URL(url);
  assert.equal(parsed.origin, "https://auth.openai.com");
  assert.equal(parsed.pathname, "/oauth/authorize");
  assert.equal(parsed.searchParams.get("client_id"), CODEX_CLIENT_ID);
  assert.equal(parsed.searchParams.get("redirect_uri"), "http://localhost:1455/auth/callback");
  assert.equal(parsed.searchParams.get("code_challenge_method"), "S256");
  assert.equal(parsed.searchParams.get("state"), "st_abc123");

  assert.deepEqual(
    parseCallbackInput("http://localhost:1455/auth/callback?code=ac_good&state=st_abc123", "st_abc123"),
    { ok: true, code: "ac_good" },
  );
  assert.equal(
    parseCallbackInput("http://localhost:1455/auth/callback?code=ac_good&state=wrong", "st_abc123").ok,
    false,
  );
  assert.equal(
    parseCallbackInput("http://localhost:1455/auth/callback?error=access_denied", "st_abc123").ok,
    false,
  );
  assert.deepEqual(parseCallbackInput("ac_bare_code_12345", "st_abc123"), { ok: true, code: "ac_bare_code_12345" });
});

test("createWebOAuthFlow completes via loopback callback without leaking secrets in status", async () => {
  const saved = [];
  const fakeAccess = makeFakeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    email: "alice@example.com",
    "https://api.openai.com/auth": { chatgpt_plan_type: "plus", chatgpt_account_id: "acct_123" },
  });
  const fakeId = makeFakeJwt({ email: "alice@example.com" });

  const flow = await createWebOAuthFlow({
    callbackPort: 0,
    save: async (rec) => { saved.push(rec); },
    fetcher: async (url, init) => {
      assert.equal(url, "https://auth.openai.com/oauth/token");
      const params = new URLSearchParams(init.body);
      assert.equal(params.get("grant_type"), "authorization_code");
      assert.equal(params.get("code"), "code_loopback_1");
      assert.equal(params.get("client_id"), CODEX_CLIENT_ID);
      assert.ok(params.get("code_verifier"));
      return new Response(JSON.stringify({
        access_token: fakeAccess,
        refresh_token: "rt_secret_value",
        id_token: fakeId,
      }), { status: 200, headers: { "content-type": "application/json" } });
    },
  });

  try {
    assert.equal(flow.callbackListening, true);
    const cbRes = await fetch(`${flow.redirectUri}?code=code_loopback_1&state=${flow.state}`);
    assert.equal(cbRes.status, 200);
    const done = await flow.wait();
    assert.equal(done.state, "done");
    assert.equal(done.slotTag, accountSlotTag("alice@example.com"));
    assert.equal(done.planType, "plus");
    assert.equal(saved.length, 1);
    assert.equal(saved[0].email, "alice@example.com");
    assert.equal(saved[0].refreshToken, "rt_secret_value");
    assert.equal(saved[0].authType, "oauth");
    const serialized = JSON.stringify(done);
    assert.ok(!serialized.includes("alice@example.com"), "raw email must not appear in status");
    assert.ok(!serialized.includes("rt_secret_value"), "refresh token must not appear in status");
    assert.ok(!serialized.includes(fakeAccess), "access token must not appear in status");
  } finally {
    flow.cancel();
  }
});

test("webOAuthMethod returns provider OAuth URL and completes via pasted callback", async () => {
  const claimed = [];
  let synced = 0;
  const fakeAccess = makeFakeJwt({
    exp: Math.floor(Date.now() / 1000) + 3600,
    email: "bob@example.com",
    "https://api.openai.com/auth": { chatgpt_plan_type: "free", chatgpt_account_id: "acct_bob" },
  });
  const method = webOAuthMethod({
    startFlow: (opts) => createWebOAuthFlow({
      ...opts,
      callbackPort: 0,
      save: async () => {},
      fetcher: async () => new Response(JSON.stringify({
        access_token: fakeAccess,
        refresh_token: "rt_bob",
        id_token: makeFakeJwt({ email: "bob@example.com" }),
      }), { status: 200 }),
    }),
    probeQuota: async () => ({ ok: true, imageQuota: 15, planType: "free", rateLimited: false }),
    claimSlotKey: (slot, key) => claimed.push({ slot, key }),
    syncPool: async () => { synced++; },
    activeKey: () => `${POOL_PROVIDER}#entry2`,
  });

  const started = await method.authorize();
  assert.ok(started.url.startsWith("https://auth.openai.com/oauth/authorize?"));
  assert.equal(started.method, "auto");
  const state = new URL(started.url).searchParams.get("state");
  const result = await started.callback(`http://localhost:1455/auth/callback?code=code_paste_bob&state=${state}`);
  assert.equal(result.type, "success");
  assert.equal(result.key, POOL_MARKER);
  assert.equal(result.metadata.poolSlot, accountSlotTag("bob@example.com"));
  assert.ok(!result.metadata.email.includes("bob@example.com"));
  assert.deepEqual(claimed, [{ slot: accountSlotTag("bob@example.com"), key: `${POOL_PROVIDER}#entry2` }]);
  assert.equal(synced, 1);
});

test("openExternalUrl only allows official https://auth.openai.com URLs", () => {
  let called = null;
  openExternalUrl("https://auth.openai.com/oauth/authorize?client_id=test", {
    platform: "win32",
    spawner: (cmd, args, opts) => { called = { cmd, args, opts }; return { unref() {} }; },
  });
  assert.equal(called.cmd, "rundll32.exe");
  assert.equal(called.opts.shell, false);
  assert.throws(() => openExternalUrl("https://evil.example.com/oauth"), /仅允许打开官方 OpenAI/);
  assert.throws(() => openExternalUrl("javascript:alert(1)"), /仅允许打开官方 OpenAI/);
});

test("renewAccount refreshes OAuth accounts using refreshToken without requiring password", async () => {
  const newAccess = makeFakeJwt({ exp: Math.floor(Date.now() / 1000) + 7200, email: "oauth@example.com" });
  const saved = [];
  let httpLoginCalled = 0;
  const updated = await renewAccount(
    { email: "oauth@example.com", password: "", totp: "", accessToken: "old", refreshToken: "rt_old", authType: "oauth" },
    {
      authenticate: async () => { httpLoginCalled++; throw new Error("should not call password login"); },
      refreshOAuth: async ({ refreshToken }) => {
        assert.equal(refreshToken, "rt_old");
        return { accessToken: newAccess, refreshToken: "rt_rotated", idToken: "id_new" };
      },
      verify: async (tok) => ({ accepted: tok === newAccess }),
      save: async (rec) => { saved.push(rec); },
    },
  );
  assert.equal(httpLoginCalled, 0);
  assert.equal(updated.accessToken, newAccess);
  assert.equal(updated.refreshToken, "rt_rotated");
  assert.equal(saved.length, 1);
  assert.equal(saved[0].refreshToken, "rt_rotated");
});
