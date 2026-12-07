import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  CODEX_BASE, poolFetch, probeAccountImageQuota,
} from "../lib/codex-pool.mjs";
import {
  createInMemoryStatsStore, isAccountRateLimited, readPoolStats, recordQuotaCheck,
} from "../lib/pool-stats.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { resolvePoolProxy } from "../lib/pool-settings.mjs";
import { validateProxyUrl } from "../lib/credentials.mjs";

const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
function jwt(delta, email = "a@example.com") {
  return [
    Buffer.from('{"alg":"RS256","typ":"JWT"}').toString("base64url"),
    Buffer.from(JSON.stringify({
      exp: Math.floor(Date.now() / 1000) + delta, email,
      "https://api.openai.com/auth": { chatgpt_account_id: "acct123" },
    })).toString("base64url"),
    "signature",
  ].join(".");
}

function genRequest() {
  return {
    method: "POST",
    body: JSON.stringify({ model: "gpt-image-2", prompt: "a cat" }),
  };
}

test("a fully rate-limited pool short-circuits to 429 without calling the worker", async () => {
  const accA = { email: "full-a@example.com", password: "p", totp: seed, accessToken: jwt(3600, "full-a@example.com") };
  const accB = { email: "full-b@example.com", password: "p", totp: seed, accessToken: jwt(3600, "full-b@example.com") };
  const store = createInMemoryStatsStore();
  const resetA = new Date(Date.now() + 2 * 3600_000).toISOString();
  const resetB = new Date(Date.now() + 5 * 3600_000).toISOString();
  await recordQuotaCheck({ email: accA.email, quota: 0, restoreAt: resetA }, { statsStore: store });
  await recordQuotaCheck({ email: accB.email, quota: 0, restoreAt: resetB }, { statsStore: store });

  let workerCalls = 0;
  const res = await poolFetch(CODEX_BASE + "/images/generations", genRequest(), {
    read: async () => [accA, accB],
    statsStore: store,
    runWorker: async () => {
      workerCalls++;
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });

  assert.equal(workerCalls, 0, "no upstream attempt may be made");
  assert.equal(res.status, 429);
  const body = await res.json();
  assert.equal(body.error.type, "usage_limit_reached");
  assert.match(body.error.message, /生图额度已用完/);
  // The earliest reset is ~2h out: retry-after must reflect it.
  const retryAfter = Number(res.headers.get("retry-after"));
  assert.ok(retryAfter > 1.5 * 3600 && retryAfter <= 2 * 3600,
    `retry-after ${retryAfter} should track the earliest reset`);
  assert.ok(Math.abs(body.error.resets_in_seconds - retryAfter) <= 2);
});

test("the short-circuit message omits timing when no reset is recorded", async () => {
  const acc = { email: "noless@example.com", password: "p", totp: seed, accessToken: jwt(3600, "noless@example.com") };
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: acc.email, quota: 0 }, { statsStore: store });
  const res = await poolFetch(CODEX_BASE + "/images/generations", genRequest(), {
    read: async () => [acc],
    statsStore: store,
    runWorker: async () => {
      throw new Error("worker must not run");
    },
  });
  assert.equal(res.status, 429);
  const body = await res.json();
  assert.equal(body.error.message, "所有 GPTFree 账号的生图额度已用完");
  assert.equal(res.headers.get("retry-after"), null);
});

test("one unknown-quota account keeps the generation path open", async () => {
  const accLimited = { email: "parked@example.com", password: "p", totp: seed, accessToken: jwt(3600, "parked@example.com") };
  const accUnknown = { email: "mystery@example.com", password: "p", totp: seed, accessToken: jwt(3600, "mystery@example.com") };
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: accLimited.email, quota: 0 }, { statsStore: store });
  // accUnknown has no stats entry at all: not limited.

  let workerCalls = 0;
  const res = await poolFetch(CODEX_BASE + "/images/generations", genRequest(), {
    read: async () => [accLimited, accUnknown],
    statsStore: store,
    runWorker: async () => {
      workerCalls++;
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });
  assert.equal(res.status, 200, "an unknown account must be tried");
  assert.ok(workerCalls >= 1);
});

test("a null-quota (unlimited plan) account is not treated as limited", async () => {
  const acc = { email: "unlimited@example.com", password: "p", totp: seed, accessToken: jwt(3600, "unlimited@example.com") };
  const store = createInMemoryStatsStore();
  await recordQuotaCheck(
    { email: acc.email, quota: null, hasImageLimit: false },
    { statsStore: store },
  );
  const stats = await readPoolStats({ statsStore: store });
  const entry = stats.accounts[accountSlotTag(acc.email)];
  assert.equal(entry.imageQuota, null, "null quota must be stored as null, not coerced to 0");
  assert.equal(isAccountRateLimited(acc.email, stats), false);

  let workerCalls = 0;
  const res = await poolFetch(CODEX_BASE + "/images/generations", genRequest(), {
    read: async () => [acc],
    statsStore: store,
    runWorker: async () => {
      workerCalls++;
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });
  assert.equal(res.status, 200, "an unlimited account must be tried");
  assert.ok(workerCalls >= 1);
});

test("probeAccountImageQuota keeps a null worker quota as null in stats", async () => {
  const acc = { email: "probe-null@example.com", password: "p", totp: seed, accessToken: jwt(3600, "probe-null@example.com") };
  const store = createInMemoryStatsStore();
  const probe = await probeAccountImageQuota(acc, {
    statsStore: store,
    runWorker: async () => ({
      ok: true,
      quota: null,
      restore_at: null,
      has_image_limit: false,
      plan_type: "pro",
    }),
  });
  assert.equal(probe.ok, true);
  assert.equal(probe.imageQuota, null);
  assert.equal(probe.rateLimited, false, "unlimited plans are not parked");
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(stats.accounts[accountSlotTag(acc.email)].imageQuota, null);
  assert.equal(stats.accounts[accountSlotTag(acc.email)].hasImageLimit, false);
});

test("probeAccountImageQuota renews an expired token before probing", async () => {
  const acc = { email: "probe-expired@example.com", password: "p", totp: seed, accessToken: jwt(-3600, "probe-expired@example.com") };
  const store = createInMemoryStatsStore();
  let renewals = 0;
  let workerCalls = 0;
  const probe = await probeAccountImageQuota(acc, {
    statsStore: store,
    reauthenticate: async (account) => {
      renewals++;
      return { ...account, accessToken: jwt(3600, account.email) };
    },
    runWorker: async () => {
      workerCalls++;
      return { ok: true, quota: 7, restore_at: null, has_image_limit: true, plan_type: "free" };
    },
  });
  assert.equal(probe.ok, true);
  assert.equal(renewals, 1, "expired tokens must be re-authorized first");
  assert.equal(workerCalls, 1);
  assert.equal(probe.imageQuota, 7);
});

test("probeAccountImageQuota passes the proxy to both reauth and the worker", async () => {
  const acc = { email: "probe-proxy@example.com", password: "p", totp: seed, accessToken: jwt(-3600, "probe-proxy@example.com") };
  const store = createInMemoryStatsStore();
  const seen = {};
  await probeAccountImageQuota(acc, {
    statsStore: store,
    proxy: "http://127.0.0.1:7890",
    reauthenticate: async (account, opts) => {
      seen.reauthProxy = opts?.proxy;
      return { ...account, accessToken: jwt(3600, account.email) };
    },
    runWorker: async (payload) => {
      seen.workerProxy = payload?.proxy;
      return { ok: true, quota: 3, restore_at: null, has_image_limit: true, plan_type: "free" };
    },
  });
  assert.equal(seen.reauthProxy, "http://127.0.0.1:7890");
  assert.equal(seen.workerProxy, "http://127.0.0.1:7890");
});

test("proxy URLs are validated: valid hosts pass, embedded credentials are rejected", () => {
  const clean = validateProxyUrl("http://127.0.0.1:7890");
  assert.equal(clean.error, undefined);
  assert.equal(clean.proxy, "http://127.0.0.1:7890");
  // Proxies carrying userinfo must never be honoured — credentials in a URL
  // are a leak channel and a sign of a pasted URI rather than a configured one.
  const dirty = validateProxyUrl("http://user:pass@127.0.0.1:7890");
  assert.ok(dirty.error);
  assert.equal(validateProxyUrl("not-a-url").error !== undefined, true);
});

test("resolvePoolProxy prefers explicit, then stored settings, then env", async () => {
  const stored = { network: { proxy: "http://127.0.0.1:8080" } };
  const reader = async () => stored;
  assert.equal(
    await resolvePoolProxy({ explicit: "http://127.0.0.1:1111", readFile: reader }),
    "http://127.0.0.1:1111",
  );
  assert.equal(await resolvePoolProxy({ readFile: reader }), "http://127.0.0.1:8080");
  const empty = await resolvePoolProxy({ readFile: async () => ({ network: { proxy: "" } }) });
  // Either empty or an env proxy — the point is it must not be the stored one.
  assert.notEqual(empty, "http://127.0.0.1:8080");
});
