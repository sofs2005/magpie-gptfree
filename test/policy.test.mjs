import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createDefaultSettings,
  legacyRotationFlags,
  normalizeSettings,
  readSettings,
  resolveRotationSettings,
  quotaSweepEnabled,
  setMagpieOptionsApi,
  invalidateRotationCache,
} from "../lib/pool-settings.mjs";
import { runQuotaSweep, startQuotaSweep } from "../lib/quota-sweep.mjs";
import { createInMemoryStatsStore, recordQuotaCheck } from "../lib/pool-stats.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { rotateAccountsForTest } from "../lib/codex-pool.mjs";

async function tempDir(tag) {
  return mkdtemp(join(tmpdir(), `gptfree-${tag}-`));
}

// --- settings (legacy read-only layer + magpie options) -------------------

test("settings defaults are valid booleans without a strategy enum", () => {
  const defaults = createDefaultSettings();
  assert.equal(defaults.rotation.roundRobin, false);
  assert.equal(defaults.rotation.quotaFirst, false);
  assert.equal(defaults.rotation.skipRateLimited, true);
  assert.equal(defaults.rotation.respectPreferredSlot, true);
  assert.equal(defaults.sweep.enabled, true);
  assert.ok(defaults.sweep.intervalMinutes > 0);
  // Round-tripping the defaults must not change them.
  assert.deepEqual(normalizeSettings(defaults), defaults);
  assert.deepEqual(normalizeSettings(undefined), defaults);
  assert.deepEqual(normalizeSettings("garbage"), defaults);
});

test("legacy strategy enums map onto the boolean rotation flags", () => {
  assert.deepEqual(legacyRotationFlags({ strategy: "roundRobin" }), {
    roundRobin: true, quotaFirst: false, skipRateLimited: true, respectPreferredSlot: true,
  });
  assert.deepEqual(legacyRotationFlags({ strategy: "quotaFirst" }), {
    roundRobin: false, quotaFirst: true, skipRateLimited: true, respectPreferredSlot: true,
  });
  assert.deepEqual(legacyRotationFlags({ strategy: "preferred" }), {
    roundRobin: false, quotaFirst: false, skipRateLimited: true, respectPreferredSlot: true,
  });
  // prioritySlots is deliberately dropped by the migration.
  assert.ok(!("prioritySlots" in legacyRotationFlags({ strategy: "quotaFirst", prioritySlots: ["s0123456789"] })));
});

test("settings clamp out-of-range sweep numbers and ignore unknown strategies", () => {
  const bad = normalizeSettings({
    rotation: { strategy: "random-evil", skipRateLimited: "yes" },
    sweep: { intervalMinutes: -5, staleAfterMinutes: 999999 },
  });
  assert.equal(bad.rotation.roundRobin, false);
  assert.equal(bad.rotation.quotaFirst, false);
  assert.equal(bad.rotation.skipRateLimited, true);
  assert.equal(bad.sweep.intervalMinutes, 0);
  assert.equal(bad.sweep.staleAfterMinutes, 24 * 60);
});

test("new-style boolean rotation values in a legacy file are honoured", () => {
  const normalized = normalizeSettings({ rotation: { roundRobin: true } });
  assert.equal(normalized.rotation.roundRobin, true);
  assert.equal(normalized.rotation.quotaFirst, false);
});

test("a corrupt settings file falls back to defaults instead of throwing", async () => {
  const dir = await tempDir("settings-bad");
  const file = join(dir, "pool-settings.json");
  try {
    await writeFile(file, "{ not json", "utf8");
    const settings = await readSettings({ file });
    assert.equal(settings.rotation.roundRobin, false);
    assert.equal(settings.rotation.quotaFirst, false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("magpie options override legacy rotation values, quota-first wins a tie", async () => {
  invalidateRotationCache();
  setMagpieOptionsApi({
    option(provider, key) {
      if (key === "round-robin") return true;
      if (key === "quota-first") return true;
      return undefined;
    },
  });
  try {
    const rotation = await resolveRotationSettings("gptfree-pool", {
      readLegacy: async () => createDefaultSettings(),
    });
    assert.equal(rotation.quotaFirst, true);
    assert.equal(rotation.roundRobin, false, "mutual exclusion: quota-first wins");
    assert.equal(rotation.strategy, "quotaFirst");
  } finally {
    setMagpieOptionsApi(null);
    invalidateRotationCache();
  }
});

test("without magpie hosting, legacy file values drive the rotation resolution", async () => {
  invalidateRotationCache();
  setMagpieOptionsApi(null);
  const rotation = await resolveRotationSettings("gptfree-pool", {
    readLegacy: async () => normalizeSettings({ rotation: { strategy: "roundRobin" } }),
  });
  assert.equal(rotation.roundRobin, true);
  assert.equal(rotation.strategy, "roundRobin");
  invalidateRotationCache();
});

test("quota-sweep master switch defaults on and honours the magpie option", () => {
  setMagpieOptionsApi(null);
  assert.equal(quotaSweepEnabled("gptfree-pool"), true);
  setMagpieOptionsApi({ option: (_p, key) => (key === "quota-sweep" ? false : undefined) });
  assert.equal(quotaSweepEnabled("gptfree-pool"), false);
  setMagpieOptionsApi({ option: (_p, key) => (key === "quota-sweep" ? true : undefined) });
  assert.equal(quotaSweepEnabled("gptfree-pool"), true);
  setMagpieOptionsApi(null);
});

// --- scheduled sweep -----------------------------------------------------

test("quota sweep skips recently checked accounts and reports per-account results", async () => {
  const nowMs = Date.now();
  const rows = [
    { email: "fresh@example.com", quotaRefreshedAt: new Date(nowMs - 60_000).toISOString() },
    { email: "stale@example.com", quotaRefreshedAt: new Date(nowMs - 5 * 3600_000).toISOString() },
    { email: "never@example.com", quotaRefreshedAt: null },
  ];
  const probed = [];
  const summary = await runQuotaSweep({
    poolRead: async () => rows,
    nowMs,
    staleAfterMinutes: 120,
    probe: async (row) => {
      probed.push(row.email);
      return { ok: true, imageQuota: 12, rateLimited: false };
    },
    record: async () => {},
  });

  assert.deepEqual(probed.sort(), ["never@example.com", "stale@example.com"]);
  assert.equal(summary.checked, 2);
  assert.equal(summary.skipped, 1);
  assert.equal(summary.ok, 2);
});

test("quota sweep counts rate-limited accounts and survives one failing probe", async () => {
  const rows = [{ email: "a@example.com" }, { email: "b@example.com" }, { email: "c@example.com" }];
  const summary = await runQuotaSweep({
    poolRead: async () => rows,
    probe: async (row) => {
      if (row.email === "a@example.com") return { ok: true, imageQuota: 0, rateLimited: true };
      if (row.email === "b@example.com") throw new Error("network down");
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
  });
  assert.equal(summary.checked, 3);
  assert.equal(summary.rateLimited, 1);
  assert.equal(summary.failed, 1);
  assert.equal(summary.ok, 1);
});

test("quota sweep aborts while an import is running", async () => {
  let probed = 0;
  const summary = await runQuotaSweep({
    poolRead: async () => [{ email: "a@example.com" }],
    isBusy: () => true,
    pauseDuringImport: true,
    probe: async () => { probed++; return { ok: true }; },
    record: async () => {},
  });
  assert.equal(probed, 0);
  assert.equal(summary.aborted, true);
});

test("a sweep also respects a mid-run abort signal", async () => {
  const controller = new AbortController();
  const seen = [];
  const summary = await runQuotaSweep({
    poolRead: async () => [
      { email: "a@example.com" }, { email: "b@example.com" }, { email: "c@example.com" },
    ],
    signal: controller.signal,
    probe: async (row) => {
      seen.push(row.email);
      controller.abort();
      return { ok: true, imageQuota: 3 };
    },
    record: async () => {},
  });
  assert.equal(seen.length, 1);
  assert.equal(summary.aborted, true);
});

test("the sweep timer runs, records an event, and stops cleanly", async () => {
  const timers = [];
  const events = [];
  const controller = startQuotaSweep({
    readSettings: async () => ({
      rotation: {},
      sweep: { enabled: true, intervalMinutes: 30, staleAfterMinutes: 60, pauseDuringImport: true },
    }),
    poolRead: async () => [{ email: "a@example.com" }],
    probe: async () => ({ ok: true, imageQuota: 9, rateLimited: false }),
    record: async (entry) => { events.push(entry); },
    setTimer: (fn, ms) => { timers.push({ fn, ms }); return { unref() {} }; },
    clearTimer: () => {},
    initialDelayMs: 0,
  });
  try {
    // The kickoff timer fires the first pass.
    await timers[0].fn();
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(events.some((e) => e.event === "quota_sweep_done"));
    // A follow-up timer was scheduled for the configured interval.
    assert.ok(timers.some((t) => t.ms === 30 * 60 * 1000));
  } finally {
    controller.stop();
  }
});

// --- rotation ordering ---------------------------------------------------

test("quotaFirst puts accounts with more remaining quota first", () => {
  const accounts = [
    { email: "low@example.com" },
    { email: "high@example.com" },
    { email: "unknown@example.com" },
  ];
  const stats = {
    accounts: {
      [accountSlotTag("low@example.com")]: { imageQuota: 1, limitedUntil: null },
      [accountSlotTag("high@example.com")]: { imageQuota: 25, limitedUntil: null },
    },
  };
  const ordered = rotateAccountsForTest(accounts, stats, {
    strategy: "quotaFirst",
    skipRateLimited: true,
    preferredSlot: "",
    respectPreferredSlot: true,
  });
  assert.equal(ordered[0].email, "high@example.com");
  assert.equal(ordered[ordered.length - 1].email, "unknown@example.com");
});

test("a rate-limited account is pushed to the back under every strategy", () => {
  const future = new Date(Date.now() + 3600_000).toISOString();
  const stats = {
    accounts: {
      [accountSlotTag("dead@example.com")]: { imageQuota: 0, limitedUntil: future },
      [accountSlotTag("alive@example.com")]: { imageQuota: 5, limitedUntil: null },
    },
  };
  for (const strategy of ["preferred", "roundRobin", "quotaFirst"]) {
    const ordered = rotateAccountsForTest(
      [{ email: "dead@example.com" }, { email: "alive@example.com" }],
      stats,
      { strategy, skipRateLimited: true, preferredSlot: "", respectPreferredSlot: true },
    );
    assert.equal(ordered[ordered.length - 1].email, "dead@example.com", strategy);
  }
});

test("skipRateLimited=false keeps the parked account in place", () => {
  const future = new Date(Date.now() + 3600_000).toISOString();
  const stats = {
    accounts: { [accountSlotTag("b@example.com")]: { imageQuota: 0, limitedUntil: future } },
  };
  const ordered = rotateAccountsForTest(
    [{ email: "a@example.com" }, { email: "b@example.com" }],
    stats,
    { strategy: "preferred", skipRateLimited: false, preferredSlot: "", respectPreferredSlot: true },
  );
  assert.equal(ordered.length, 2);
});

test("roundRobin rotates starting accounts even when a preferredSlot is pinned", () => {
  const accounts = [
    { email: "one@example.com" },
    { email: "two@example.com" },
    { email: "three@example.com" },
  ];
  const preferredSlot = accountSlotTag("one@example.com");
  const firsts = new Set();
  for (let i = 0; i < 3; i++) {
    const ordered = rotateAccountsForTest(accounts, null, {
      strategy: "roundRobin",
      skipRateLimited: true,
      preferredSlot,
      respectPreferredSlot: true,
    });
    firsts.add(ordered[0].email);
  }
  assert.equal(firsts.size, 3, "roundRobin must rotate past the pinned preferred slot");
});

test("quota sweep reads quotaRefreshedAt from pool stats and allows staleAfterMinutes=0 to force check", async () => {
  const statsStore = createInMemoryStatsStore();
  await recordQuotaCheck(
    { email: "fresh@example.com", quota: 8, rateLimited: false },
    { statsStore },
  );
  const rows = [{ email: "fresh@example.com" }, { email: "unchecked@example.com" }];

  const skippedRun = [];
  const summary1 = await runQuotaSweep({
    poolRead: async () => rows,
    staleAfterMinutes: 120,
    statsTarget: { statsStore },
    probe: async (row) => {
      skippedRun.push(row.email);
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
  });
  assert.deepEqual(skippedRun, ["unchecked@example.com"]);
  assert.equal(summary1.skipped, 1);
  assert.equal(summary1.checked, 1);

  const forcedRun = [];
  const summary2 = await runQuotaSweep({
    poolRead: async () => rows,
    staleAfterMinutes: 0,
    statsTarget: { statsStore },
    probe: async (row) => {
      forcedRun.push(row.email);
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
  });
  assert.deepEqual(forcedRun.sort(), ["fresh@example.com", "unchecked@example.com"]);
  assert.equal(summary2.skipped, 0);
  assert.equal(summary2.checked, 2);
});

test("startQuotaSweep runNow tracks running state, clears previous timer, and honours stop()", async () => {
  let cleared = 0;
  let releaseProbe;
  const controller = startQuotaSweep({
    readSettings: async () => ({
      rotation: {},
      sweep: { enabled: true, intervalMinutes: 30, staleAfterMinutes: 60, pauseDuringImport: true },
    }),
    poolRead: async () => [{ email: "a@example.com" }, { email: "b@example.com" }],
    probe: async (_row, { signal }) => {
      await new Promise((resolve) => {
        releaseProbe = resolve;
        signal?.addEventListener("abort", resolve, { once: true });
      });
      return { ok: true, imageQuota: 4, rateLimited: false };
    },
    record: async () => {},
    setTimer: (_fn, _ms) => ({ id: Math.random(), unref() {} }),
    clearTimer: () => { cleared++; },
    initialDelayMs: 60_000,
  });

  const runPromise = controller.runNow();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(controller.isRunning(), true);

  // Overlapping runNow is rejected cleanly without double-running.
  const overlapping = await controller.runNow();
  assert.equal(overlapping.aborted, true);

  // stop() aborts the in-flight manual sweep cleanly.
  controller.stop();
  const result = await runPromise;
  assert.equal(controller.isRunning(), false);
  assert.equal(result.aborted, true);
  assert.ok(cleared >= 1);
});
