import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtemp, readFile, rm, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  LOCK_STALE_MS,
  acquireFileLock,
  createInMemoryStatsStore,
  readPoolStats,
  readPoolStatsDetailed,
  recordImageCall,
  recordQuotaCheck,
} from "../lib/pool-stats.mjs";
import {
  CODEX_BASE,
  poolFetch,
  setPoolEventsFile,
} from "../lib/codex-pool.mjs";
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

function makeAccount(email) {
  return { email, password: "p", totp: seed, accessToken: jwt(3600, email) };
}

function okWorker() {
  return async () => ({
    ok: true,
    created: 1731150000,
    data: [{ b64_json: Buffer.from("png").toString("base64"), media_type: "image/png" }],
  });
}

async function withTempDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), "gptfree-corrupt-"));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// readPoolStatsDetailed: corruption surfacing
// ---------------------------------------------------------------------------

test("readPoolStatsDetailed: missing file is empty stats, NOT corruption", async () => {
  await withTempDir(async (dir) => {
    const file = join(dir, "pool-stats.json");
    const res = await readPoolStatsDetailed({ statsFile: file });
    assert.equal(res.corrupted, false);
    assert.equal(res.error, null);
    assert.deepEqual(res.stats.accounts, {});
    assert.equal(res.stats.totals.successCalls, 0);
  });
});

test("readPoolStatsDetailed: invalid JSON is corruption, empty stats, no throw", async () => {
  await withTempDir(async (dir) => {
    const file = join(dir, "pool-stats.json");
    await writeFile(file, "{ not valid json !!!", { mode: 0o600 });
    const res = await readPoolStatsDetailed({ statsFile: file });
    assert.equal(res.corrupted, true, "parse failure must be flagged");
    assert.ok(/invalid JSON/.test(res.error), `error should mention invalid JSON: ${res.error}`);
    assert.deepEqual(res.stats.accounts, {});
    // The plain reader used by GUI/usage paths must not throw either.
    const plain = await readPoolStats({ statsFile: file });
    assert.deepEqual(plain.accounts, {});
  });
});

test("readPoolStatsDetailed: non-object JSON top level counts as corruption", async () => {
  await withTempDir(async (dir) => {
    for (const payload of ["[1,2,3]", "42", "\"text\"", "null"]) {
      const file = join(dir, "pool-stats.json");
      await writeFile(file, payload, { mode: 0o600 });
      const res = await readPoolStatsDetailed({ statsFile: file });
      assert.equal(res.corrupted, true, `payload ${payload} must be corruption`);
      assert.deepEqual(res.stats.accounts, {});
    }
  });
});

test("readPoolStatsDetailed: valid stats file reads clean", async () => {
  await withTempDir(async (dir) => {
    const file = join(dir, "pool-stats.json");
    const email = "clean@example.com";
    await recordQuotaCheck({ email, quota: 7 }, { statsFile: file });
    const res = await readPoolStatsDetailed({ statsFile: file });
    assert.equal(res.corrupted, false);
    assert.equal(res.error, null);
    assert.equal(res.stats.accounts[accountSlotTag(email)].imageQuota, 7);
  });
});

test("writer self-heals a corrupted stats file instead of crashing", async () => {
  await withTempDir(async (dir) => {
    const file = join(dir, "pool-stats.json");
    await writeFile(file, "{{{corrupt", { mode: 0o600 });
    const email = "heal@example.com";
    // Must not throw even though the file on disk is garbage.
    await recordImageCall({ email, success: true, count: 1 }, { statsFile: file });
    const res = await readPoolStatsDetailed({ statsFile: file });
    assert.equal(res.corrupted, false, "file was repaired by the write");
    assert.equal(res.stats.totals.successCalls, 1);
    assert.equal(res.stats.accounts[accountSlotTag(email)].successCalls, 1);
  });
});

// ---------------------------------------------------------------------------
// codex-pool image path: corruption detection, logging, no crash
// ---------------------------------------------------------------------------

test("poolFetch detects corrupted stats: warns, logs stats_read_failed, request completes", async () => {
  await withTempDir(async (dir) => {
    const statsFile = join(dir, "pool-stats.json");
    const eventsFile = join(dir, "pool-events.jsonl");
    await writeFile(statsFile, "{ this is not json", { mode: 0o600 });
    setPoolEventsFile(eventsFile);

    const warnings = [];
    const origWarn = console.warn;
    console.warn = (...args) => { warnings.push(args.join(" ")); };
    try {
      const acc = makeAccount("corrupt@example.com");
      const res = await poolFetch(CODEX_BASE + "/images/generations", {
        method: "POST",
        body: JSON.stringify({ model: "gpt-image-2", prompt: "tiny house" }),
      }, {
        read: async () => [acc],
        statsFile,
        runWorker: okWorker(),
      });
      assert.equal(res.status, 200, "request flow must not crash on corrupted stats");
      const body = await res.json();
      assert.equal(body.data.length, 1);

      assert.ok(
        warnings.some((w) => w.includes("pool-stats corrupted")),
        `expected a corruption console.warn, got: ${JSON.stringify(warnings)}`,
      );

      // The events file is appended asynchronously through a queue; poll briefly.
      let eventsText = "";
      for (let i = 0; i < 25; i++) {
        eventsText = await readFile(eventsFile, "utf8").catch(() => "");
        if (eventsText.includes("stats_read_failed") && eventsText.includes("rotation_unprotected")) break;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      assert.ok(eventsText.includes("stats_read_failed"), "corruption must be logged as stats_read_failed");
      assert.ok(eventsText.includes("rotation_unprotected"), "degraded rotation must be logged too");
      const readFailedLine = eventsText.split("\n").find((l) => l.includes("stats_read_failed"));
      assert.ok(/invalid JSON/.test(readFailedLine), `event should carry the parse error: ${readFailedLine}`);
    } finally {
      console.warn = origWarn;
      setPoolEventsFile(null);
    }
  });
});

test("poolFetch with missing stats file does NOT warn (first run is normal)", async () => {
  await withTempDir(async (dir) => {
    const statsFile = join(dir, "pool-stats.json");
    const warnings = [];
    const origWarn = console.warn;
    console.warn = (...args) => { warnings.push(args.join(" ")); };
    try {
      const acc = makeAccount("firstrun@example.com");
      const res = await poolFetch(CODEX_BASE + "/images/generations", {
        method: "POST",
        body: JSON.stringify({ model: "gpt-image-2", prompt: "quiet forest" }),
      }, {
        read: async () => [acc],
        statsFile,
        runWorker: okWorker(),
      });
      assert.equal(res.status, 200);
      assert.equal(
        warnings.filter((w) => w.includes("pool-stats")).length,
        0,
        `no warning expected for a missing file, got: ${JSON.stringify(warnings)}`,
      );
    } finally {
      console.warn = origWarn;
    }
  });
});

test("poolFetch with valid stats keeps rate-limit protection active (no false positive)", async () => {
  await withTempDir(async (dir) => {
    const statsFile = join(dir, "pool-stats.json");
    const accDead = makeAccount("dead@example.com");
    const accLive = makeAccount("live@example.com");
    await recordQuotaCheck({ email: accDead.email, quota: 0, restoreAt: null }, { statsFile });
    await recordQuotaCheck({ email: accLive.email, quota: 3, restoreAt: null }, { statsFile });

    const warnings = [];
    const origWarn = console.warn;
    console.warn = (...args) => { warnings.push(args.join(" ")); };
    try {
      const callOrder = [];
      const res = await poolFetch(CODEX_BASE + "/images/generations", {
        method: "POST",
        body: JSON.stringify({ model: "gpt-image-2", prompt: "small boat" }),
      }, {
        read: async () => [accDead, accLive],
        statsFile,
        runWorker: async (payload) => {
          callOrder.push(payload.access_token);
          return {
            ok: true,
            created: 1731150000,
            data: [{ b64_json: Buffer.from("png").toString("base64"), media_type: "image/png" }],
          };
        },
      });
      assert.equal(res.status, 200);
      assert.equal(warnings.filter((w) => w.includes("pool-stats corrupted")).length, 0);
      // Zero-quota account must be parked behind the healthy one.
      assert.deepEqual(callOrder, [accLive.accessToken]);
    } finally {
      console.warn = origWarn;
    }
  });
});

// ---------------------------------------------------------------------------
// Lockfile: stale-lock breaking and fresh-lock timeout degradation
// ---------------------------------------------------------------------------

test("stale lockfile (older than LOCK_STALE_MS) is broken and the write proceeds", async () => {
  await withTempDir(async (dir) => {
    const statsFile = join(dir, "pool-stats.json");
    const lockPath = statsFile + ".lock";
    // Simulate a crashed process: lockfile created long ago.
    await writeFile(lockPath, "99999", { mode: 0o600, flag: "wx" });
    const past = new Date(Date.now() - LOCK_STALE_MS - 5_000);
    await utimes(lockPath, past, past);

    const email = "stale@example.com";
    const before = Date.now();
    await recordImageCall({ email, success: true, count: 1 }, { statsFile });
    const elapsed = Date.now() - before;
    assert.ok(elapsed < 3_000, `stale lock must be broken quickly, took ${elapsed}ms`);

    const stats = await readPoolStats({ statsFile });
    assert.equal(stats.accounts[accountSlotTag(email)].successCalls, 1);
    // The stale lock file must be gone once the writer released it.
    await assert.rejects(stat(lockPath), /ENOENT/, "lock released after write");
  });
});

test("fresh lockfile held by another process: acquire times out and update degrades without blocking", async () => {
  await withTempDir(async (dir) => {
    const statsFile = join(dir, "pool-stats.json");
    const lockPath = statsFile + ".lock";
    // A fresh lock: another live writer holds it (mtime = now).
    await writeFile(lockPath, String(process.pid), { mode: 0o600, flag: "wx" });

    // acquireFileLock with a short budget must reject.
    await assert.rejects(
      acquireFileLock(statsFile, { maxWaitMs: 250 }),
      /timed out/,
      "fresh lock must time out instead of being broken",
    );
    // The lock is fresh, so it must NOT have been removed by the failing acquirer.
    await stat(lockPath);

    // updatePoolStats catches the timeout and degrades to an unlocked write
    // rather than dropping the update or hanging for the full 5s default.
    const email = "degraded@example.com";
    const before = Date.now();
    await recordImageCall(
      { email, success: true, count: 1 },
      { statsFile, lockMaxWaitMs: 250 },
    );
    const elapsed = Date.now() - before;
    assert.ok(elapsed < 3_000, `degraded path must not block, took ${elapsed}ms`);
    const stats = await readPoolStats({ statsFile });
    assert.equal(
      stats.accounts[accountSlotTag(email)].successCalls,
      1,
      "update must survive lock-acquisition timeout (degraded mode)",
    );

    await rm(lockPath, { force: true });
  });
});

test("memory-store callers are unaffected by corruption logic", async () => {
  const store = createInMemoryStatsStore();
  const res = await readPoolStatsDetailed({ statsStore: store });
  assert.equal(res.corrupted, false);
  assert.equal(res.error, null);
});
