import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { GPTFreePoolPlugin } from "../index.mjs";
import {
  createInMemoryStatsStore,
  readPoolStats,
  recordQuotaCheck,
} from "../lib/pool-stats.mjs";
import { probeAccountImageQuota, setPoolEventsFile } from "../lib/codex-pool.mjs";
import { runQuotaSweep } from "../lib/quota-sweep.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";

/**
 * Regression tests for the frozen-quota bug: one failed probe advanced
 * `quotaCheckedAt`, and since the usage hook treated "checked since the
 * reset" as up-to-date, the account never re-probed and the GUI showed the
 * stale "剩余 25 张" forever. The fix distinguishes attempts
 * (`quotaCheckedAt`) from confirmed readings (`quotaRefreshedAt`).
 */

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
  return { type: "api", metadata: { poolSlot: accountSlotTag(email) } };
}

async function usageHook() {
  const plugin = await GPTFreePoolPlugin();
  return plugin.auth.usage;
}

/**
 * Seed the exact pre-fix polluted state: a positive cached quota whose reset
 * time has passed, and a quotaCheckedAt AFTER the reset (written by a failed
 * probe) with an error recorded — the state that froze accounts. Legacy rows
 * have no quotaRefreshedAt at all.
 */
async function seedFrozenAccount(store, email) {
  await recordQuotaCheck(
    { email, quota: 25, restoreAt: new Date(Date.now() - 60_000).toISOString() },
    { statsStore: store },
  );
  const rec = store.state.accounts[accountSlotTag(email)];
  rec.quotaCheckedAt = new Date(Date.now() - 30_000).toISOString(); // after the reset
  rec.quotaRefreshedAt = null; // pre-fix rows never had this field
  rec.quotaError = "查询生图额度超时，请检查网络或 HTTP(S) 代理";
}

test("frozen account re-probes after the reset once the backoff window passes", async () => {
  const email = "frozen@example.com";
  const store = createInMemoryStatsStore();
  await seedFrozenAccount(store, email);
  // The pollution is old (a sweep failure 10 minutes ago), so backoff is over.
  store.state.accounts[accountSlotTag(email)].quotaCheckedAt =
    new Date(Date.now() - 10 * 60_000).toISOString();
  const account = { email, accessToken: jwt(3600, email), totp: seed };
  let probeCalls = 0;
  const usage = await usageHook();
  const out = await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async () => {
      probeCalls++;
      return { ok: true, imageQuota: 40, restoreAt: new Date(Date.now() + 3600_000).toISOString(), planType: "free" };
    },
  });
  assert.equal(probeCalls, 1, "reset passed + never confirmed must re-probe even though checkedAt is polluted");
  assert.equal(out.windows[0].balance, 40);
  assert.equal(out.error, undefined);
});

test("failure backoff suppresses re-probing within five minutes of a failed attempt", async () => {
  const email = "backoff@example.com";
  const store = createInMemoryStatsStore();
  await seedFrozenAccount(store, email);
  // quotaCheckedAt is 30 seconds ago and the attempt failed → backoff active.
  const account = { email, accessToken: jwt(3600, email), totp: seed };
  let probeCalls = 0;
  const usage = await usageHook();
  const out = await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async () => {
      probeCalls++;
      return { ok: true, imageQuota: 40, restoreAt: null, planType: "free" };
    },
  });
  assert.equal(probeCalls, 0, "a failed attempt less than 5 minutes ago must not be retried on every 30s poll");
  // Cached windows survive, and the error explains why the number is stale.
  assert.equal(out.windows.length, 1);
  assert.equal(out.windows[0].balance, 25);
  assert.equal(typeof out.error, "string");
  assert.match(out.error, /超时|失败/);

  // Once the attempt ages past the backoff window the probe is allowed again.
  store.state.accounts[accountSlotTag(email)].quotaCheckedAt =
    new Date(Date.now() - 6 * 60_000).toISOString();
  const out2 = await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async () => {
      probeCalls++;
      return { ok: true, imageQuota: 40, restoreAt: null, planType: "free" };
    },
  });
  assert.equal(probeCalls, 1, "after the backoff window a retry must happen");
  assert.equal(out2.windows[0].balance, 40);
});

test("successful probe resets quotaError so backoff does not linger", async () => {
  const email = "recover@example.com";
  const store = createInMemoryStatsStore();
  await seedFrozenAccount(store, email);
  store.state.accounts[accountSlotTag(email)].quotaCheckedAt =
    new Date(Date.now() - 10 * 60_000).toISOString();
  const account = { email, accessToken: jwt(3600, email), totp: seed };
  // Simulate the real probe path recording success into the same store.
  const usage = await usageHook();
  await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async (acct, opts) => {
      await recordQuotaCheck({ email: acct.email, quota: 30, restoreAt: null }, opts);
      return { ok: true, imageQuota: 30, restoreAt: null, planType: "free" };
    },
  });
  const stats = await readPoolStats({ statsStore: store });
  const rec = stats.accounts[accountSlotTag(email)];
  assert.equal(rec.quotaError, null, "success must clear the recorded error");
  assert.ok(rec.quotaRefreshedAt, "success must write quotaRefreshedAt");
});

test("recordQuotaCheck error path never writes quotaRefreshedAt", async () => {
  const email = "errpath@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email, quota: 10, restoreAt: null }, { statsStore: store });
  const before = (await readPoolStats({ statsStore: store })).accounts[accountSlotTag(email)];
  assert.ok(before.quotaRefreshedAt, "initial success sets refreshedAt");
  const firstRefreshed = before.quotaRefreshedAt;
  await new Promise((r) => setTimeout(r, 5));
  await recordQuotaCheck({ email, error: "network down" }, { statsStore: store });
  const after = (await readPoolStats({ statsStore: store })).accounts[accountSlotTag(email)];
  assert.equal(after.quotaRefreshedAt, firstRefreshed, "failure must not advance refreshedAt");
  assert.notEqual(after.quotaCheckedAt, firstRefreshed, "failure still advances the attempt timestamp");
  assert.ok(after.quotaError);
});

test("429 rate_limited path counts as a confirmed reading", async () => {
  const email = "limited@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email, rateLimited: true, retryAfter: 3600 }, { statsStore: store });
  const rec = (await readPoolStats({ statsStore: store })).accounts[accountSlotTag(email)];
  assert.ok(rec.quotaRefreshedAt, "429 confirms the spent state and must write quotaRefreshedAt");
  assert.equal(rec.imageQuota, 0);
  assert.equal(rec.quotaError, null);
});

test("legacy rows without quotaRefreshedAt re-probe once the reset passed", async () => {
  const email = "legacy@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck(
    { email, quota: 25, restoreAt: new Date(Date.now() - 60_000).toISOString() },
    { statsStore: store },
  );
  const rec = store.state.accounts[accountSlotTag(email)];
  // Simulate a pre-fix row: no refreshedAt at all, no error either — just an
  // old success from before the reset.
  rec.quotaRefreshedAt = null;
  rec.quotaCheckedAt = new Date(Date.now() - 2 * 3600_000).toISOString();
  const account = { email, accessToken: jwt(3600, email), totp: seed };
  let probeCalls = 0;
  const usage = await usageHook();
  await usage(async () => authFor(email), null, {
    statsStore: store,
    listPool: async () => [account],
    probeQuota: async () => {
      probeCalls++;
      return { ok: true, imageQuota: 50, restoreAt: null, planType: "plus" };
    },
  });
  assert.equal(probeCalls, 1, "legacy rows must unfreeze and probe after the reset");
});

test("quota sweep retries accounts whose last probe failed", async () => {
  const email = "sweepfail@example.com";
  const store = createInMemoryStatsStore();
  // A probe failed five minutes ago: attempt timestamp is fresh, but nothing
  // was ever confirmed. The sweep must NOT treat this account as fresh.
  await recordQuotaCheck({ email, error: "查询生图额度超时" }, { statsStore: store });
  let probed = 0;
  const summary = await runQuotaSweep({
    poolRead: async () => [{ email, accessToken: jwt(3600, email) }],
    staleAfterMinutes: 120,
    probe: async () => {
      probed++;
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
    statsTarget: { statsStore: store },
    pauseDuringImport: false,
  });
  assert.equal(probed, 1, "a failed attempt must not satisfy the stale window");
  assert.equal(summary.checked, 1);
});

test("quota sweep skips accounts with a recent confirmed reading", async () => {
  const email = "sweepfresh@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email, quota: 9, restoreAt: null }, { statsStore: store });
  let probed = 0;
  const summary = await runQuotaSweep({
    poolRead: async () => [{ email, accessToken: jwt(3600, email) }],
    staleAfterMinutes: 120,
    probe: async () => {
      probed++;
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
    statsTarget: { statsStore: store },
    pauseDuringImport: false,
  });
  assert.equal(probed, 0, "a confirmed reading inside the stale window is skipped");
  assert.equal(summary.skipped, 1);
});

test("probeAccountImageQuota writes a quota_probe event line", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-events-"));
  try {
    const eventsFile = join(dir, "events.jsonl");
    setPoolEventsFile(eventsFile);
    const email = "evt@example.com";
    const store = createInMemoryStatsStore();
    const account = { email, accessToken: jwt(3600, email), totp: seed };
    const result = await probeAccountImageQuota(account, {
      statsStore: store,
      reauthenticate: async (acct) => acct,
      runWorker: async () => ({
        ok: true, quota: 7, restore_at: null, has_image_limit: true, plan_type: "free",
      }),
    });
    assert.equal(result.ok, true);
    // The event queue is async; give it a tick to flush.
    await new Promise((r) => setTimeout(r, 50));
    const lines = (await readFile(eventsFile, "utf8")).trim().split("\n").map((l) => JSON.parse(l));
    const probeEvents = lines.filter((l) => l.event === "quota_probe");
    assert.ok(probeEvents.length >= 1, "a quota_probe event must be written");
    const evt = probeEvents[probeEvents.length - 1];
    assert.equal(evt.ok, true);
    assert.equal(evt.quota, 7);
    assert.match(evt.slot, /^s[0-9a-f]{10}$/);
    assert.ok(!JSON.stringify(evt).includes(email), "the event must never contain the email");
  } finally {
    setPoolEventsFile(null);
    await rm(dir, { recursive: true, force: true });
  }
});

test("probeAccountImageQuota failure paths do not write quotaRefreshedAt", async () => {
  const email = "probfail@example.com";
  const store = createInMemoryStatsStore();
  const account = { email, accessToken: jwt(3600, email), totp: seed };
  const result = await probeAccountImageQuota(account, {
    statsStore: store,
    reauthenticate: async (acct) => acct,
    runWorker: async () => ({ ok: false, http_status: 504, error_code: "timeout", error: "timeout" }),
  });
  assert.equal(result.ok, false);
  const rec = (await readPoolStats({ statsStore: store })).accounts[accountSlotTag(email)];
  assert.ok(rec.quotaCheckedAt, "the attempt timestamp is recorded");
  assert.equal(rec.quotaRefreshedAt, null, "a pure failure never confirms a reading");
  assert.ok(rec.quotaError);
});

test("probeAccountImageQuota 429 path writes quotaRefreshedAt", async () => {
  const email = "probe429@example.com";
  const store = createInMemoryStatsStore();
  const account = { email, accessToken: jwt(3600, email), totp: seed };
  const result = await probeAccountImageQuota(account, {
    statsStore: store,
    reauthenticate: async (acct) => acct,
    runWorker: async () => ({ ok: false, http_status: 429, error_code: "rate_limited", retry_after: 1800 }),
  });
  assert.equal(result.ok, true, "429 is a confirmed state, not a failure");
  assert.equal(result.rateLimited, true);
  const rec = (await readPoolStats({ statsStore: store })).accounts[accountSlotTag(email)];
  assert.ok(rec.quotaRefreshedAt, "429 confirmation writes refreshedAt");
  assert.equal(rec.imageQuota, 0);
});
