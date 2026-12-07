/**
 * Terminal account-death handling: detection, marking, rotation exclusion,
 * sweep/probe skipping, GUI data flow and revival.
 *
 * Terminal means the upstream auth server stated the account itself is
 * deactivated or non-existent (auth_worker emits error_kind=terminal). These
 * tests pin that dead accounts stop consuming upstream calls entirely while
 * never being confused with transient rate limits — and that one successful
 * probe or renewal revives them.
 */
import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  CODEX_BASE,
  poolFetch,
  probeAccountImageQuota,
  renewAccount,
  rotateAccountsForTest,
} from "../lib/codex-pool.mjs";
import { TerminalAuthError, normalizeWorkerResult } from "../lib/dsh-http-auth.mjs";
import {
  createInMemoryStatsStore,
  clearAccountDead,
  isAccountDead,
  isAccountRateLimited,
  markAccountDead,
  readPoolStats,
  recordQuotaCheck,
  summarizePoolStats,
} from "../lib/pool-stats.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { runQuotaSweep } from "../lib/quota-sweep.mjs";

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

function acct(email, delta = 7200) {
  return { email, password: "p", totp: seed, accessToken: jwt(delta, email) };
}

// --- worker output parsing ------------------------------------------------

test("normalizeWorkerResult throws TerminalAuthError on terminal worker output", () => {
  assert.throws(
    () => normalizeWorkerResult(JSON.stringify({
      ok: false,
      error: "mfa_verify_failed_400",
      error_kind: "terminal",
      error_code: "account_deactivated",
    })),
    (err) => err instanceof TerminalAuthError && err.terminal === true && err.code === "account_deactivated",
  );
});

test("normalizeWorkerResult stays a plain error for transient failures", () => {
  assert.throws(
    () => normalizeWorkerResult(JSON.stringify({ ok: false, error: "password_verify_failed_401" })),
    (err) => !(err instanceof TerminalAuthError) && err.terminal !== true,
  );
  // A terminal-looking code without the error_kind flag must not classify either.
  assert.throws(
    () => normalizeWorkerResult(JSON.stringify({ ok: false, error: "x", error_code: "account_deactivated" })),
    (err) => !(err instanceof TerminalAuthError),
  );
});

// --- stats marking ---------------------------------------------------------

test("markAccountDead pins quota 0 with dead markers; clearAccountDead revives", async () => {
  const store = createInMemoryStatsStore();
  await recordQuotaCheck({ email: "d1@example.com", quota: 5 }, { statsStore: store });
  await markAccountDead("d1@example.com", "account_deactivated", { statsStore: store });
  let stats = await readPoolStats({ statsStore: store });
  const entry = stats.accounts[accountSlotTag("d1@example.com")];
  assert.equal(entry.imageQuota, 0, "death parks the account like a spent allowance");
  assert.ok(entry.deadAt, "deadAt recorded");
  assert.equal(entry.deadReason, "account_deactivated");
  assert.equal(isAccountDead("d1@example.com", stats), true);
  assert.equal(isAccountRateLimited("d1@example.com", stats), true, "dead accounts park like rate-limited ones");

  // A second marking keeps the original timestamp.
  const first = entry.deadAt;
  await new Promise((r) => setTimeout(r, 5));
  await markAccountDead("d1@example.com", "account_deactivated", { statsStore: store });
  stats = await readPoolStats({ statsStore: store });
  assert.equal(stats.accounts[accountSlotTag("d1@example.com")].deadAt, first);

  // Non-machine reasons are refused entirely.
  await markAccountDead("d2@example.com", "Cloudflare blocked us!!", { statsStore: store });
  stats = await readPoolStats({ statsStore: store });
  assert.equal(stats.accounts[accountSlotTag("d2@example.com")], undefined);

  const cleared = await clearAccountDead("d1@example.com", { statsStore: store });
  assert.equal(cleared, true);
  stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead("d1@example.com", stats), false);
  assert.equal(await clearAccountDead("d1@example.com", { statsStore: store }), false, "second clear is a no-op");
});

test("a successful recordQuotaCheck revives a dead account automatically", async () => {
  const store = createInMemoryStatsStore();
  await markAccountDead("revive@example.com", "user_deactivated", { statsStore: store });
  await recordQuotaCheck({ email: "revive@example.com", quota: 3 }, { statsStore: store });
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead("revive@example.com", stats), false, "confirmed quota reading proves life");
  assert.equal(stats.accounts[accountSlotTag("revive@example.com")].imageQuota, 3);
});

test("a 429 quota reading also revives — upstream answered, so the account exists", async () => {
  const store = createInMemoryStatsStore();
  await markAccountDead("revive429@example.com", "account_deactivated", { statsStore: store });
  await recordQuotaCheck({ email: "revive429@example.com", rateLimited: true, retryAfter: 600 }, { statsStore: store });
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead("revive429@example.com", stats), false);
});

test("a failed probe does NOT clear the dead marker", async () => {
  const store = createInMemoryStatsStore();
  await markAccountDead("stilldead@example.com", "account_deactivated", { statsStore: store });
  await recordQuotaCheck({ email: "stilldead@example.com", error: "network timeout" }, { statsStore: store });
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead("stilldead@example.com", stats), true, "transient failure never revives");
});

// --- rotation ---------------------------------------------------------------

test("rotation excludes dead accounts entirely, keeping live ones first", async () => {
  const store = createInMemoryStatsStore();
  const dead = acct("rot-dead@example.com");
  const live = acct("rot-live@example.com");
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });
  const stats = await readPoolStats({ statsStore: store });
  const ordered = rotateAccountsForTest([dead, live], stats, { skipRateLimited: true });
  assert.deepEqual(ordered.map((a) => a.email), ["rot-live@example.com"], "dead account must not appear at all");
});

test("dead accounts do not trip the fully-limited short-circuit for live accounts", async () => {
  const dead = acct("short-dead@example.com");
  const live = acct("short-live@example.com");
  const store = createInMemoryStatsStore();
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });

  let workerCalls = 0;
  const res = await poolFetch(CODEX_BASE + "/images/generations", genRequest(), {
    read: async () => [dead, live],
    statsStore: store,
    runWorker: async () => {
      workerCalls++;
      return { ok: true, created: 1, data: [{ b64_json: "AAA", media_type: "image/png" }] };
    },
  });
  assert.equal(res.status, 200, "the live account must still be tried — no 429 short-circuit");
  assert.ok(workerCalls >= 1);
});

test("one dead + one rate-limited account still short-circuits 429 without touching upstream", async () => {
  const dead = acct("mix-dead@example.com");
  const limited = acct("mix-limited@example.com");
  const store = createInMemoryStatsStore();
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });
  await recordQuotaCheck({ email: limited.email, rateLimited: true, retryAfter: 3600 }, { statsStore: store });

  let workerCalls = 0;
  const res = await poolFetch(CODEX_BASE + "/images/generations", genRequest(), {
    read: async () => [dead, limited],
    statsStore: store,
    runWorker: async () => { workerCalls++; throw new Error("worker must not run"); },
  });
  assert.equal(workerCalls, 0, "no upstream call at all");
  assert.equal(res.status, 429, "the limited account short-circuits; the dead one does not block it");
});

test("a pool of only dead accounts fails fast with a deactivation message", async () => {
  const dead = acct("only-dead@example.com");
  const store = createInMemoryStatsStore();
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });

  let workerCalls = 0;
  const res = await poolFetch(CODEX_BASE + "/images/generations", genRequest(), {
    read: async () => [dead],
    statsStore: store,
    runWorker: async () => { workerCalls++; throw new Error("worker must not run"); },
  });
  assert.equal(workerCalls, 0);
  assert.equal(res.status, 503);
  const body = await res.json();
  assert.equal(body.error.code, "accounts_deactivated");
  assert.match(body.error.message, /停用/);
});

// --- probe skipping + forced re-verification --------------------------------

test("probeAccountImageQuota skips dead accounts without touching upstream", async () => {
  const store = createInMemoryStatsStore();
  const dead = acct("probe-dead@example.com");
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });

  let workerCalls = 0;
  const probe = await probeAccountImageQuota(dead, {
    statsStore: store,
    runWorker: async () => { workerCalls++; return { ok: true, quota: 9 }; },
  });
  assert.equal(workerCalls, 0, "no upstream worker invocation for a dead account");
  assert.equal(probe.ok, false);
  assert.equal(probe.errorCode, "account_dead");
  assert.equal(probe.skippedDead, true);
});

test("forceProbe overrides the dead skip, and success revives the account", async () => {
  const store = createInMemoryStatsStore();
  const dead = acct("probe-force@example.com");
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });

  let workerCalls = 0;
  const probe = await probeAccountImageQuota(dead, {
    statsStore: store,
    forceProbe: true,
    runWorker: async () => {
      workerCalls++;
      return { ok: true, quota: 9, restore_at: null, has_image_limit: true, plan_type: "free" };
    },
  });
  assert.equal(workerCalls, 1, "manual refresh must reach upstream");
  assert.equal(probe.ok, true);
  assert.equal(probe.imageQuota, 9);
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead(dead.email, stats), false, "a successful probe revives the dead account");
});

// --- renewal death marking + revival -----------------------------------------

test("renewAccount marks the account dead when auth reports a terminal error", async () => {
  const store = createInMemoryStatsStore();
  const account = { email: "term@example.com", password: "p", totp: seed, accessToken: jwt(-3600, "term@example.com") };
  await assert.rejects(
    renewAccount(account, {
      statsStore: store,
      authenticate: async () => {
        throw new TerminalAuthError("account_deactivated", "账号已被停用或不存在（account_deactivated）");
      },
      verify: async () => ({ accepted: false }),
      save: async () => {},
    }),
    (err) => err instanceof TerminalAuthError,
  );
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead(account.email, stats), true, "terminal auth failure must mark the account dead");
  assert.equal(stats.accounts[accountSlotTag(account.email)].deadReason, "account_deactivated");
});

test("renewAccount does NOT mark dead on transient auth failures", async () => {
  const store = createInMemoryStatsStore();
  const account = { email: "transient@example.com", password: "p", totp: seed, accessToken: jwt(-3600, "transient@example.com") };
  await assert.rejects(
    renewAccount(account, {
      statsStore: store,
      authenticate: async () => { throw new Error("DSH HTTP 授权未完成（password_verify_failed_401）"); },
      verify: async () => ({ accepted: false }),
      save: async () => {},
    }),
  );
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead(account.email, stats), false, "wrong password / transient failure is not terminal");
});

test("a successful password renewal revives a previously dead account", async () => {
  const store = createInMemoryStatsStore();
  const account = { email: "lazarus@example.com", password: "p", totp: seed, accessToken: jwt(-3600, "lazarus@example.com") };
  await markAccountDead(account.email, "account_deactivated", { statsStore: store });

  const freshToken = jwt(7200, account.email);
  const renewed = await renewAccount(account, {
    statsStore: store,
    authenticate: async () => ({ tokens: { access: freshToken, refresh: "", id: "", sessionCookie: "", sessionCapture: "skipped" } }),
    verify: async () => ({ accepted: true, models: { "gpt-6": {} } }),
    save: async () => {},
  });
  assert.equal(renewed.accessToken, freshToken);
  // Revival bookkeeping is fire-and-forget inside renewAccount.
  for (let i = 0; i < 20; i++) {
    const stats = await readPoolStats({ statsStore: store });
    if (!isAccountDead(account.email, stats)) break;
    await new Promise((r) => setTimeout(r, 10));
  }
  const stats = await readPoolStats({ statsStore: store });
  assert.equal(isAccountDead(account.email, stats), false, "successful renewal must clear the dead marker");
});

// --- sweep skipping -----------------------------------------------------------

test("quota sweep skips dead accounts but still probes live ones", async () => {
  const store = createInMemoryStatsStore();
  const dead = acct("sweep-dead@example.com");
  const live = acct("sweep-live@example.com");
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });

  const probed = [];
  const summary = await runQuotaSweep({
    poolRead: async () => [dead, live],
    statsTarget: { statsStore: store },
    staleAfterMinutes: 120,
    probe: async (row) => {
      probed.push(row.email);
      return { ok: true, imageQuota: 5, rateLimited: false };
    },
    record: async () => {},
  });
  assert.deepEqual(probed, ["sweep-live@example.com"], "only the live account is probed");
  assert.equal(summary.checked, 1);
  assert.ok(summary.skipped >= 1, "the dead account counts as skipped");
});

// --- GUI data flow ------------------------------------------------------------

test("summarizePoolStats surfaces dead status, reason and count", async () => {
  const store = createInMemoryStatsStore();
  const dead = acct("gui-dead@example.com");
  await markAccountDead(dead.email, "account_deactivated", { statsStore: store });
  const stats = await readPoolStats({ statsStore: store });
  const rows = [
    { email: dead.email, accessToken: dead.accessToken },
    { email: "gui-live@example.com", accessToken: jwt(7200, "gui-live@example.com") },
  ];
  const summary = summarizePoolStats(rows, stats);
  const deadRow = summary.accounts.find((a) => a.slotTag === accountSlotTag(dead.email));
  assert.equal(deadRow.quotaStatus, "dead", "dead outranks limited/error/unchecked");
  assert.ok(deadRow.deadAt);
  assert.equal(deadRow.deadReason, "account_deactivated");
  assert.equal(summary.quotaStats.dead, 1);
  const liveRow = summary.accounts.find((a) => a.slotTag === accountSlotTag("gui-live@example.com"));
  assert.notEqual(liveRow.quotaStatus, "dead");
});

// --- re-import revival (deadAt must not survive a successful re-import) ---------

test("re-importing a dead account via full login clears the dead marker", async () => {
  const { importOneAccount } = await import("../lib/auth-import.mjs");
  const store = createInMemoryStatsStore();
  const email = "reimport-login@example.com";
  await markAccountDead(email, "account_deactivated", { statsStore: store });
  assert.equal(isAccountDead(email, await readPoolStats({ statsStore: store })), true);

  const account = { email, password: "p", totp: seed, kind: "credentials" };
  const { record } = await importOneAccount(account, {
    statsStore: store,
    login: async () => ({ tokens: { access: jwt(7200, email) } }),
    verifyToken: async () => ({ accepted: true }),
    savePool: async () => {},
  });
  assert.ok(record);
  // noteAlive is fire-and-forget: give the microtask queue a turn.
  for (let i = 0; i < 50; i++) {
    const stats = await readPoolStats({ statsStore: store });
    if (!isAccountDead(email, stats)) break;
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.equal(isAccountDead(email, await readPoolStats({ statsStore: store })), false);
});

test("re-importing a dead account via token reuse also clears the dead marker", async () => {
  const { importOneAccount } = await import("../lib/auth-import.mjs");
  const store = createInMemoryStatsStore();
  const email = "reimport-token@example.com";
  await markAccountDead(email, "account_deactivated", { statsStore: store });

  const account = {
    email, password: "p", totp: seed,
    kind: "access_token", tokenState: "unexpired_unverified",
    accessToken: jwt(7200, email),
  };
  const { record } = await importOneAccount(account, {
    statsStore: store,
    verifyToken: async () => ({ accepted: true }),
    savePool: async () => {},
    login: async () => { throw new Error("must not be called on token reuse"); },
  });
  assert.ok(record);
  for (let i = 0; i < 50; i++) {
    const stats = await readPoolStats({ statsStore: store });
    if (!isAccountDead(email, stats)) break;
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.equal(isAccountDead(email, await readPoolStats({ statsStore: store })), false);
});

test("a revived account returns to rotation order after re-import", async () => {
  const { importOneAccount } = await import("../lib/auth-import.mjs");
  const store = createInMemoryStatsStore();
  const email = "rot-revive@example.com";
  const liveEmail = "rot-live@example.com";
  // Give the dead account positive quota then kill it: it is excluded.
  await recordQuotaCheck({ email, quota: 9 }, { statsStore: store });
  await recordQuotaCheck({ email: liveEmail, quota: 1 }, { statsStore: store });
  await markAccountDead(email, "account_deactivated", { statsStore: store });

  const accounts = [acct(email), acct(liveEmail)];
  let stats = await readPoolStats({ statsStore: store });
  let rotated = rotateAccountsForTest(accounts, stats, { strategy: "roundRobin" });
  assert.equal(rotated.length, 1, "dead account is excluded from rotation");
  assert.equal(rotated[0].email, liveEmail);

  // Re-import succeeds → dead marker cleared → rotation includes it again.
  await importOneAccount({ email, password: "p", totp: seed, kind: "credentials" }, {
    statsStore: store,
    login: async () => ({ tokens: { access: jwt(7200, email) } }),
    verifyToken: async () => ({ accepted: true }),
    savePool: async () => {},
  });
  for (let i = 0; i < 50; i++) {
    stats = await readPoolStats({ statsStore: store });
    if (!isAccountDead(email, stats)) break;
    await new Promise((r) => setTimeout(r, 5));
  }
  // markAccountDead artificially zeroes the quota; clearAccountDead does not
  // resurrect it — the fresh positive reading arrives with the quota probe
  // that follows every successful import.
  await recordQuotaCheck({ email, quota: 8, rateLimited: false }, { statsStore: store });
  stats = await readPoolStats({ statsStore: store });
  rotated = rotateAccountsForTest(accounts, stats, { strategy: "roundRobin" });
  assert.equal(rotated.length, 2, "revived account returns to rotation");
  assert.ok(rotated.some((a) => a.email === email));
});
