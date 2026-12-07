import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createInMemoryStatsStore,
  isAccountRateLimited,
  readPoolStats,
  recordImageCall,
  recordQuotaCheck,
} from "../lib/pool-stats.mjs";
import { rotateAccountsForTest } from "../lib/codex-pool.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";

/**
 * Regression tests for the zero-quota re-pin bug: an account whose image
 * quota reached 0 was un-parked as soon as its cooldown timestamp passed,
 * the sticky preferred-slot pin then routed every fresh image request into
 * it again. Zero quota must now be terminal until a sweep/probe reads a
 * positive quota.
 */

test("zero quota is rate-limited even when the cooldown expired", async () => {
  const email = "z@example.com";
  const store = createInMemoryStatsStore();
  const pastIso = new Date(Date.now() - 5 * 60_000).toISOString();
  await recordQuotaCheck({ email, quota: 0, restoreAt: pastIso }, { statsStore: store });
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountRateLimited(email, stats), true, "expired cooldown must not un-park");
  assert.equal(
    isAccountRateLimited(email, stats, { nowMs: Date.now() + 365 * 24 * 3600_000 }),
    true,
    "far future must not un-park either",
  );
});

test("zero quota without any reset time is rate-limited", async () => {
  const email = "noinfo@example.com";
  const store = createInMemoryStatsStore();
  await recordImageCall(
    { email, success: false, rateLimited: true, retryAfter: null },
    { statsStore: store },
  );
  // Clear limitedUntil manually to emulate a row with quota 0 and no times.
  const stats = await readPoolStats({ statsStore: store });
  const tag = accountSlotTag(email);
  stats.accounts[tag].limitedUntil = null;
  stats.accounts[tag].restoreAt = null;
  assert.equal(isAccountRateLimited(email, stats), true);
});

test("a positive sweep reading is the only way out of the parked state", async () => {
  const email = "revive@example.com";
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email, quota: 0, restoreAt: null }, { statsStore: store });
  let stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountRateLimited(email, stats), true);
  await recordQuotaCheck({ email, quota: 4, restoreAt: null }, { statsStore: store });
  stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountRateLimited(email, stats), false);
});

test("rotation parks a preferred zero-quota account even after cooldown expiry", () => {
  const email = "pinned@example.com";
  const tag = accountSlotTag(email);
  const expiredIso = new Date(Date.now() - 3600_000).toISOString();
  const accounts = [{ email }, { email: "healthy@example.com" }];
  const stats = {
    accounts: {
      [tag]: { imageQuota: 0, limitedUntil: expiredIso },
      [accountSlotTag("healthy@example.com")]: { imageQuota: 2, limitedUntil: null },
    },
  };
  const ordered = rotateAccountsForTest(accounts, stats, {
    skipRateLimited: true,
    preferredSlot: tag,
  });
  // 原生 failover 语义：scoped 账号永远优先，但 quota===0 的停放账号被
  // 可用性过滤整体剔除（quota 感知排序是 magpie 原生路由的职责）。
  assert.equal(ordered[0].email, "healthy@example.com", "sticky pin must lose to parking");
  assert.equal(ordered.length, 1, "zero-quota accounts are filtered out entirely");
});

test("concurrent on-disk stats writers never lose each other's updates", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-stats-lock-"));
  const statsFile = join(dir, "pool-stats.json");
  try {
    // Two writers hammering the same file: each decrements a fresh account's
    // quota by 1 twenty times. Without cross-process serialization the
    // read-modify-write overlap drops some decrements.
    const emailA = "writer-a@example.com";
    const emailB = "writer-b@example.com";
    await recordQuotaCheck({ email: emailA, quota: 20 }, { statsFile });
    await recordQuotaCheck({ email: emailB, quota: 20 }, { statsFile });

    const rounds = 20;
    const workers = await Promise.all([
      Promise.all(Array.from({ length: rounds }, () =>
        recordImageCall({ email: emailA, success: true, count: 1 }, { statsFile }))),
      Promise.all(Array.from({ length: rounds }, () =>
        recordImageCall({ email: emailB, success: true, count: 1 }, { statsFile }))),
    ]);
    void workers;
    const final = await readPoolStats({ statsFile });
    assert.equal(final.accounts[accountSlotTag(emailA)].imageQuota, 0, "every decrement of A persisted");
    assert.equal(final.accounts[accountSlotTag(emailB)].imageQuota, 0, "every decrement of B persisted");
    assert.equal(final.totals.successCalls, rounds * 2 + 0, "no success call was lost");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
