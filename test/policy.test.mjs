import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createDefaultSettings,
  readSettings,
  quotaSweepEnabled,
  setMagpieOptionsApi,
} from "../lib/pool-settings.mjs";
import { runQuotaSweep, startQuotaSweep } from "../lib/quota-sweep.mjs";
import { createInMemoryStatsStore, recordQuotaCheck } from "../lib/pool-stats.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import {
  filterUsableAccounts,
  orderFailoverCandidates,
  rotateAccountsForTest,
} from "../lib/codex-pool.mjs";

async function tempDir(tag) {
  return mkdtemp(join(tmpdir(), `gptfree-${tag}-`));
}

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

// --- settings (legacy read-only layer + magpie options) -------------------

test("settings defaults carry the sweep config and no rotation fields", () => {
  const defaults = createDefaultSettings();
  assert.equal(defaults.sweep.enabled, true);
  assert.ok(defaults.sweep.intervalMinutes > 0);
  assert.equal(defaults.network.proxy, "");
  assert.equal("rotation" in defaults, false,
    "rotation switches were deleted — native routing replaced them");
});

test("a legacy settings file yields only sweep/network values", async () => {
  const dir = await tempDir("settings-legacy");
  const file = join(dir, "pool-settings.json");
  try {
    // A very old file may still carry rotation/sweep tuning: rotation is
    // ignored entirely, sweep.enabled survives, network.proxy survives.
    await writeFile(file, JSON.stringify({
      rotation: { roundRobin: true, quotaFirst: true, skipRateLimited: false },
      sweep: { enabled: false, intervalMinutes: 7, staleAfterMinutes: 3 },
      network: { proxy: "http://127.0.0.1:7890" },
    }), "utf8");
    const settings = await readSettings({ file });
    assert.equal(settings.sweep.enabled, false);
    assert.equal(settings.network.proxy, "http://127.0.0.1:7890");
    assert.equal("rotation" in settings, false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a corrupt settings file falls back to defaults instead of throwing", async () => {
  const dir = await tempDir("settings-bad");
  const file = join(dir, "pool-settings.json");
  try {
    await writeFile(file, "{ not json", "utf8");
    const settings = await readSettings({ file });
    assert.deepEqual(settings, createDefaultSettings());
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("proxies with embedded credentials are rejected from the legacy file", async () => {
  const dir = await tempDir("settings-proxy");
  const file = join(dir, "pool-settings.json");
  try {
    await writeFile(file, JSON.stringify({
      network: { proxy: "http://user:pass@127.0.0.1:7890" },
    }), "utf8");
    const settings = await readSettings({ file });
    assert.equal(settings.network.proxy, "");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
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
    { email: "fresh@example.com", accessToken: jwt(3600, "fresh@example.com"), quotaRefreshedAt: new Date(nowMs - 60_000).toISOString() },
    { email: "stale@example.com", accessToken: jwt(3600, "stale@example.com"), quotaRefreshedAt: new Date(nowMs - 5 * 3600_000).toISOString() },
    { email: "never@example.com", accessToken: jwt(3600, "never@example.com"), quotaRefreshedAt: null },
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
  const rows = [
    { email: "a@example.com", accessToken: jwt(3600, "a@example.com") },
    { email: "b@example.com", accessToken: jwt(3600, "b@example.com") },
    { email: "c@example.com", accessToken: jwt(3600, "c@example.com") },
  ];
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
      { email: "a@example.com", accessToken: jwt(3600, "a@example.com") },
      { email: "b@example.com", accessToken: jwt(3600, "b@example.com") },
      { email: "c@example.com", accessToken: jwt(3600, "c@example.com") },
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

// --- failover ordering (rotation strategies deleted) ---------------------

test("the magpie-scoped account always heads the failover order", () => {
  const accounts = [
    { email: "first@example.com" },
    { email: "second@example.com" },
    { email: "third@example.com" },
  ];
  const scoped = accountSlotTag("second@example.com");
  const ordered = orderFailoverCandidates(accounts, { scopedSlot: scoped });
  assert.equal(ordered[0].email, "second@example.com");
  // The rest keep magpie account-list order — no rotation ever happens.
  assert.deepEqual(ordered.map((a) => a.email).slice(1), [
    "first@example.com", "third@example.com",
  ]);
  // Repeated calls are stable: the scoped account stays first, always.
  for (let i = 0; i < 3; i++) {
    assert.equal(orderFailoverCandidates(accounts, { scopedSlot: scoped })[0].email,
      "second@example.com");
  }
});

test("expired auth-row accounts are dropped from failover entirely", () => {
  const live = { email: "live@example.com", accessToken: jwt(3600, "live@example.com"), source: "auth-row" };
  const stale = { email: "stale@example.com", accessToken: jwt(-3600, "stale@example.com"), source: "auth-row" };
  const vaultStale = { email: "vault@example.com", accessToken: jwt(-3600, "vault@example.com"), source: "vault" };
  const ordered = orderFailoverCandidates([stale, live, vaultStale], {});
  // auth-row expired → skipped (usage hook renews them in scope);
  // vault expired → kept (in-place renewal is scope-free).
  assert.deepEqual(ordered.map((a) => a.email), ["live@example.com", "vault@example.com"]);
});

test("dead and rate-limited accounts are filtered out of failover", () => {
  const future = new Date(Date.now() + 3600_000).toISOString();
  const stats = {
    accounts: {
      [accountSlotTag("dead@example.com")]: { imageQuota: 0, limitedUntil: future },
      [accountSlotTag("alive@example.com")]: { imageQuota: 5, limitedUntil: null },
    },
  };
  const filtered = filterUsableAccounts(
    [{ email: "dead@example.com" }, { email: "alive@example.com" }],
    stats,
  );
  assert.deepEqual(filtered.map((a) => a.email), ["alive@example.com"]);
});

test("rotateAccountsForTest combines scoped-first ordering with availability filtering", () => {
  const stats = {
    accounts: {
      [accountSlotTag("parked@example.com")]: {
        imageQuota: 0, limitedUntil: new Date(Date.now() + 3600_000).toISOString(),
      },
    },
  };
  const accounts = [
    { email: "parked@example.com" },
    { email: "scoped@example.com" },
    { email: "plain@example.com" },
  ];
  const ordered = rotateAccountsForTest(accounts, stats, {
    scopedSlot: accountSlotTag("scoped@example.com"),
  });
  assert.deepEqual(ordered.map((a) => a.email), ["scoped@example.com", "plain@example.com"]);
});

test("quota sweep reads quotaRefreshedAt from pool stats and allows staleAfterMinutes=0 to force check", async () => {
  const statsStore = createInMemoryStatsStore();
  await recordQuotaCheck(
    { email: "fresh@example.com", quota: 8, rateLimited: false },
    { statsStore },
  );
  const rows = [
    { email: "fresh@example.com", accessToken: jwt(3600, "fresh@example.com") },
    { email: "unchecked@example.com", accessToken: jwt(3600, "unchecked@example.com") },
  ];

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
  const controller = startQuotaSweep({
    readSettings: async () => ({
      rotation: {},
      sweep: { enabled: true, intervalMinutes: 30, staleAfterMinutes: 60, pauseDuringImport: true },
    }),
    poolRead: async () => [
      { email: "a@example.com", accessToken: jwt(3600, "a@example.com") },
      { email: "b@example.com", accessToken: jwt(3600, "b@example.com") },
    ],
    probe: async (_row, { signal }) => {
      await new Promise((resolve) => {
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
