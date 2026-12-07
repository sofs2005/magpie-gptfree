import { strict as assert } from "node:assert";
import { test } from "node:test";
import { GPTFreePoolPlugin } from "../index.mjs";
import { createInMemoryStatsStore, recordQuotaCheck } from "../lib/pool-stats.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";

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

function authFor(email) {
  return {
    type: "api",
    metadata: { poolSlot: accountSlotTag(email) },
  };
}

async function usageHook() {
  const plugin = await GPTFreePoolPlugin();
  assert.equal(typeof plugin.auth.usage, "function");
  return plugin.auth.usage;
}

test("usage hook returns the cached balance without probing while it is fresh", async () => {
  const email = "fresh@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email, quota: 25, restoreAt: new Date(Date.now() + 3600_000).toISOString() }, { statsStore: store });
  const account = { email, accessToken: jwt(7200, email), totp: seed };
  let probeCalls = 0;
  const usage = await usageHook();
  const out = await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async () => {
      probeCalls++;
      return { ok: true, imageQuota: 3, restoreAt: null, planType: "free" };
    },
  });
  assert.equal(probeCalls, 0, "a fresh cached reading must not trigger upstream");
  assert.equal(out.windows.length, 1);
  assert.equal(out.windows[0].balance, 25);
  assert.equal(out.error, undefined);
});

test("usage hook surfaces the refresh failure alongside stale windows", async () => {
  // The exact user-reported bug shape: a positive cached balance whose reset
  // time has passed (so a re-probe is due), and the probe itself failing —
  // previously this silently re-rendered the stale number forever.
  const email = "stale@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck(
    { email, quota: 25, restoreAt: new Date(Date.now() - 60_000).toISOString() },
    { statsStore: store },
  );
  // Pretend the reset time was still in the future when this was recorded,
  // so the reset has genuinely passed since: rewind both the attempt and the
  // confirmed-reading timestamps (an old success, so no failure backoff).
  store.state.accounts[accountSlotTag(email)].quotaCheckedAt =
    new Date(Date.now() - 3600_000).toISOString();
  store.state.accounts[accountSlotTag(email)].quotaRefreshedAt =
    new Date(Date.now() - 3600_000).toISOString();
  const account = { email, accessToken: jwt(7200, email), totp: seed };
  let probeCalls = 0;
  const usage = await usageHook();
  const out = await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async () => {
      probeCalls++;
      return { ok: false, error: "查询生图额度超时，请检查网络或 HTTP(S) 代理" };
    },
  });
  assert.equal(probeCalls, 1, "an expired reset must trigger a re-probe");
  assert.equal(typeof out.error, "string");
  assert.match(out.error, /本次刷新失败/);
  assert.match(out.error, /超时/);
  // The cached 25 is still a number, so the window survives: stale data must
  // not pretend to be fresh, but it is still the best information available.
  assert.equal(out.windows.length, 1);
  assert.equal(out.windows[0].balance, 25);
});

test("usage hook probing uses the resolved proxy and full renewal path", async () => {
  const email = "proxy-user@example.com";
  const store = createInMemoryStatsStore();
  const account = { email, accessToken: jwt(7200, email), totp: seed };
  const seen = {};
  const usage = await usageHook();
  const out = await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    resolveProxy: async () => "http://127.0.0.1:7890",
    probeQuota: async (acct, opts) => {
      seen.proxy = opts?.proxy;
      seen.statsStore = opts?.statsStore;
      return { ok: true, imageQuota: 12, restoreAt: "2026-12-01T00:00:00Z", planType: "plus" };
    },
  });
  assert.equal(seen.proxy, "http://127.0.0.1:7890");
  assert.equal(seen.statsStore, store, "probe must record into the same stats target");
  assert.equal(out.windows.length, 1);
  assert.equal(out.windows[0].balance, 12);
  assert.equal(out.windows[0].resetsAt, "2026-12-01T00:00:00Z");
  assert.equal(out.plan, "plus");
  assert.equal(out.error, undefined);
});

test("usage hook never invents a balance for unlimited (null quota) accounts", async () => {
  const email = "unlimited-user@example.com";
  const store = createInMemoryStatsStore();
  const account = { email, accessToken: jwt(7200, email), totp: seed };
  const usage = await usageHook();
  const out = await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async () => ({
      ok: true, imageQuota: null, restoreAt: null, planType: "pro", hasImageLimit: false,
    }),
  });
  // Unlimited plans have no countable balance: showing 0 used to fake an
  // exhausted account, showing nothing is the honest answer.
  assert.equal(out.windows.length, 0);
  assert.equal(out.error, undefined);
});
