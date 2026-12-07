/**
 * Local non-secret quota and image call statistics store.
 *
 * Keyed strictly by `accountSlotTag(email)` (`s<sha256-prefix>`). Never writes raw
 * emails, passwords, TOTP secrets, JWTs, or URLs to disk. Uses serialized atomic
 * writes inside `poolDir()/pool-stats.json` (or an isolated in-memory store).
 */
import { randomBytes } from "node:crypto";
import { chmod, mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { accessTokenState, safeAccountName } from "./credentials.mjs";
import { accountSlotTag, formatAccountSlotLabel } from "./pool-connection.mjs";
import { poolDir } from "./pool-vault.mjs";

const STATS_FILE = "pool-stats.json";
const FORMAT_VERSION = 1;
const SLOT_TAG_RE = /^s[0-9a-f]{10}$/;

/**
 * Fallback cool-down when upstream reports a rate limit without a usable reset
 * time (e.g. the Free-plan cap phrased as "上限将在 23小时 后重置"). Without a
 * `limitedUntil` the account is never considered rate-limited, so it keeps
 * being picked first and every request hits the same dead slot.
 */
const DEFAULT_RATE_LIMIT_COOLDOWN_SEC = 60 * 60;
const MAX_COOLDOWN_SEC = 7 * 24 * 60 * 60;

function cooldownSeconds(retryAfter) {
  const n = Number(retryAfter);
  if (Number.isFinite(n) && n > 0) return Math.min(Math.trunc(n), MAX_COOLDOWN_SEC);
  return DEFAULT_RATE_LIMIT_COOLDOWN_SEC;
}

let pending = Promise.resolve();
function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

export function defaultStatsFile() {
  return join(poolDir(), STATS_FILE);
}

export function createEmptyStats() {
  return {
    version: FORMAT_VERSION,
    totals: { successCalls: 0, failCalls: 0 },
    accounts: {},
  };
}

export function sanitizeStatsMessage(message, limit = 180) {
  const cleaned = String(message || "")
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?/g, "[redacted-token]")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[redacted-email]")
    .replace(/https?:\/\/[^\s"'<>]+/gi, "[url]")
    .replace(/[\r\n\0\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.slice(0, limit);
}

function cleanIso(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  const ms = Date.parse(value.trim());
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function cleanCount(value) {
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : 0;
}

function cleanQuota(value) {
  if (value === null || value === undefined || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.trunc(n) : null;
}

function cleanPlanType(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().slice(0, 32);
  return /^[a-zA-Z0-9._ -]+$/.test(trimmed) ? trimmed : null;
}

/**
 * Terminal account-death error codes. Mirrors TERMINAL_ERROR_CODES in
 * python/auth_worker.py. Only account-state rejections belong here —
 * credential mistakes, TOTP failures and CF/captcha walls are transient
 * and must never mark an account dead.
 */
export const TERMINAL_DEAD_REASON_RE = /^[a-z][a-z0-9_]{2,63}$/;

function cleanDeadReason(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().slice(0, 64);
  return TERMINAL_DEAD_REASON_RE.test(trimmed) ? trimmed : null;
}

function normalizeAccountEntry(entry) {
  const src = entry && typeof entry === "object" ? entry : {};
  const deadAt = cleanIso(src.deadAt);
  return {
    imageQuota: cleanQuota(src.imageQuota),
    hasImageLimit: typeof src.hasImageLimit === "boolean" ? src.hasImageLimit : null,
    planType: cleanPlanType(src.planType),
    restoreAt: cleanIso(src.restoreAt),
    limitedUntil: cleanIso(src.limitedUntil),
    quotaCheckedAt: cleanIso(src.quotaCheckedAt),
    // `quotaCheckedAt` is the last ATTEMPT (success or failure alike);
    // `quotaRefreshedAt` is the last time a reading was actually CONFIRMED —
    // a successful probe or a 429 rate_limited acknowledgement. Pure error
    // paths must never write it, or one failed probe freezes every "the
    // reset has passed, re-probe now" decision downstream. Legacy rows
    // written before this field existed have it as null, which downstream
    // logic treats as "never successfully confirmed" — exactly what unfreezes
    // the accounts frozen by the pre-fix bug.
    quotaRefreshedAt: cleanIso(src.quotaRefreshedAt),
    quotaError: typeof src.quotaError === "string" && src.quotaError.trim()
      ? sanitizeStatsMessage(src.quotaError)
      : null,
    successCalls: cleanCount(src.successCalls),
    failCalls: cleanCount(src.failCalls),
    lastUsedAt: cleanIso(src.lastUsedAt),
    // Terminal account state: the upstream auth server said this account is
    // deactivated / non-existent. `deadAt` is when the terminal state was
    // first observed; `deadReason` is the machine error code. Both are
    // cleared automatically when any probe or renewal succeeds again.
    deadAt,
    deadReason: deadAt ? cleanDeadReason(src.deadReason) : null,
    // Set by the out-of-scope quota sweep when the account's access token is
    // expired; the usage hook (which runs in-scope) performs the renewal and
    // clears it. Never written by any in-scope path.
    needsRenewal: src.needsRenewal === true,
    // Usage-hook renewal failure bookkeeping: without a backoff a wrong
    // password or a dead network would re-run the full password+TOTP login
    // against auth.openai.com every 30 seconds (magpie's usage poll), which
    // is exactly the risk-control signature of a credential brute-force.
    // `renewalFailedAt` is the last failure time, `renewalFailCount` the
    // consecutive-failure counter feeding RENEWAL_BACKOFF_MS. Both are reset
    // by a successful renewal or by the user re-importing the account.
    renewalFailedAt: cleanIso(src.renewalFailedAt),
    renewalFailCount: cleanCount(src.renewalFailCount),
  };
}

function normalizeStats(parsed) {
  const base = createEmptyStats();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return base;
  base.totals = {
    successCalls: cleanCount(parsed.totals?.successCalls),
    failCalls: cleanCount(parsed.totals?.failCalls),
  };
  if (parsed.accounts && typeof parsed.accounts === "object" && !Array.isArray(parsed.accounts)) {
    for (const [slotTag, entry] of Object.entries(parsed.accounts)) {
      if (!SLOT_TAG_RE.test(slotTag)) continue;
      base.accounts[slotTag] = normalizeAccountEntry(entry);
    }
  }
  return base;
}

function resolveTargetSlot(emailOrTag, explicitTag = "") {
  if (typeof explicitTag === "string" && SLOT_TAG_RE.test(explicitTag)) return explicitTag;
  if (typeof emailOrTag === "string") {
    const trimmed = emailOrTag.trim();
    if (SLOT_TAG_RE.test(trimmed)) return trimmed;
    if (trimmed.includes("@")) return accountSlotTag(trimmed);
  }
  return "";
}

/**
 * Cross-process advisory lock for the read-modify-write cycle. The in-process
 * `exclusive()` chain serializes writers within one host, but the GUI sweep
 * and a provider-loader image request can run in different plugin-host
 * processes sharing the same stats file: their read-merge-write overlapped
 * and each overwrite silently dropped the other's quota decrement or
 * limitedUntil entry, making a 0-quota account look never-checked.
 *
 * The lock is a mkdir-style `wx` lockfile with a hard staleness break (a
 * crashed holder must not freeze the pool) and bounded retries. No external
 * dependencies — a worst-case lock acquisition failure degrades to the old
 * racy behaviour rather than blocking image generation.
 */
export const LOCK_STALE_MS = 30_000;
export const LOCK_MAX_WAIT_MS = 5_000;
const LOCK_RETRY_MS = 40;

export async function acquireFileLock(file, { maxWaitMs = LOCK_MAX_WAIT_MS } = {}) {
  const lockPath = file + ".lock";
  const started = Date.now();
  for (;;) {
    try {
      await writeFile(lockPath, String(process.pid), { mode: 0o600, flag: "wx" });
      return async () => { await rm(lockPath, { force: true }).catch(() => {}); };
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      // Break a stale lock left behind by a crashed process.
      try {
        const info = await stat(lockPath);
        if (Date.now() - info.mtimeMs > LOCK_STALE_MS) {
          await rm(lockPath, { force: true }).catch(() => {});
          continue;
        }
      } catch {
        continue; // Lock vanished between attempt and stat: retry at once.
      }
      if (Date.now() - started >= maxWaitMs) {
        throw new Error("pool-stats lock acquisition timed out");
      }
      await new Promise((resolve) => setTimeout(resolve, LOCK_RETRY_MS));
    }
  }
}

/**
 * Read and normalize the on-disk stats file, reporting health alongside it.
 *
 * `corrupted` distinguishes the two failure shapes callers care about:
 *  - ENOENT (first run, stats never written) — NOT corrupted, empty stats is
 *    the correct answer and must not trip rate-limit-protection warnings.
 *  - Unreadable file, invalid JSON, or a top-level shape that cannot be a
 *    stats object — corrupted. Silently normalizing this to empty stats used
 *    to make every account look un-limited, re-pinning 0-quota accounts to
 *    the front of rotation with no log anywhere.
 */
async function readFromDisk(file) {
  let raw;
  try {
    raw = await readFile(file, "utf8");
  } catch (err) {
    if (err?.code === "ENOENT") {
      return { stats: createEmptyStats(), corrupted: false, error: null };
    }
    return {
      stats: createEmptyStats(),
      corrupted: true,
      error: sanitizeStatsMessage(err?.message || "stats file unreadable"),
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return {
      stats: createEmptyStats(),
      corrupted: true,
      error: sanitizeStatsMessage(`stats file contains invalid JSON: ${err?.message || "parse error"}`),
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      stats: createEmptyStats(),
      corrupted: true,
      error: "stats file is not a stats object",
    };
  }
  return { stats: normalizeStats(parsed), corrupted: false, error: null };
}

async function writeToDisk(file, stats) {
  const dir = dirname(file);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${randomBytes(6).toString("hex")}.tmp`;
  const payload = JSON.stringify(normalizeStats(stats), null, 2);
  try {
    await writeFile(tmp, payload, { mode: 0o600, flag: "wx" });
    await rename(tmp, file);
    try { await chmod(file, 0o600); } catch {}
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

function resolveStoreTarget({ statsFile, statsStore } = {}) {
  if (statsStore && typeof statsStore === "object") return { memory: statsStore, file: null };
  if (statsFile === false || statsFile === null) return { memory: null, file: null };
  if (typeof statsFile === "string" && statsFile) return { memory: null, file: statsFile };
  return { memory: null, file: defaultStatsFile() };
}

/**
 * Detailed read of the stats store. Never throws: `corrupted`/`error` flag a
 * present-but-invalid stats file so provider request paths can log and
 * degrade loudly, while GUI/usage callers keep getting a usable (empty)
 * stats object instead of an exception.
 */
export async function readPoolStatsDetailed(opts = {}) {
  const { memory, file } = resolveStoreTarget(opts);
  if (memory) {
    if (!memory.state) memory.state = createEmptyStats();
    return { stats: normalizeStats(memory.state), corrupted: false, error: null };
  }
  if (!file) return { stats: createEmptyStats(), corrupted: false, error: null };
  return exclusive(() => readFromDisk(file));
}

export async function readPoolStats(opts = {}) {
  const detail = await readPoolStatsDetailed(opts);
  return detail.stats;
}

async function updatePoolStats(mutator, opts = {}) {
  const { memory, file } = resolveStoreTarget(opts);
  if (memory) {
    if (!memory.state) memory.state = createEmptyStats();
    const current = normalizeStats(memory.state);
    const next = (await mutator(current)) || current;
    memory.state = normalizeStats(next);
    return memory.state;
  }
  if (!file) {
    const current = createEmptyStats();
    return normalizeStats((await mutator(current)) || current);
  }
  return exclusive(async () => {
    // Serialize across processes as well: the GUI sweep, the usage hook and
    // the provider loader may live in different host processes, and an
    // unlocked read-modify-write silently drops whichever update wrote first
    // (quota decrements, limitedUntil resets) — leaving a 0-quota account
    // looking never-checked and eligible for rotation again.
    let release = async () => {};
    try {
      release = await acquireFileLock(file, {
        maxWaitMs: Number.isFinite(Number(opts.lockMaxWaitMs))
          ? Math.max(0, Number(opts.lockMaxWaitMs))
          : LOCK_MAX_WAIT_MS,
      }).catch(() => async () => {});
    } catch {
      release = async () => {};
    }
    try {
      // A corrupted stats file is NOT fatal here: start from empty stats so
      // the write below repairs the file instead of losing this update or
      // crashing the caller. Readers (readPoolStatsDetailed) are the ones
      // responsible for surfacing the corruption.
      const current = (await readFromDisk(file)).stats;
      const next = (await mutator(current)) || current;
      const normalized = normalizeStats(next);
      await writeToDisk(file, normalized);
      return normalized;
    } finally {
      await release();
    }
  });
}

export function createInMemoryStatsStore() {
  return { state: createEmptyStats() };
}

export async function recordQuotaCheck({
  email = "",
  slotTag = "",
  quota = null,
  restoreAt = null,
  hasImageLimit = null,
  planType = null,
  error = null,
  rateLimited = false,
  retryAfter = null,
} = {}, opts = {}) {
  const tag = resolveTargetSlot(email, slotTag);
  if (!tag) return null;
  const checkedAt = new Date().toISOString();
  return updatePoolStats((stats) => {
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (error && !rateLimited) {
      // Pure failure: only the attempt timestamp advances. `quotaRefreshedAt`
      // is intentionally untouched — writing it here is what froze accounts
      // whose reset time passed while a probe failed once.
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        quotaCheckedAt: checkedAt,
        quotaError: sanitizeStatsMessage(error) || "额度查询失败",
      });
      return stats;
    }

    if (rateLimited) {
      // A 429 IS a successful read of the account state: the upstream
      // confirmed the allowance is spent. So `quotaRefreshedAt` advances
      // alongside the attempt timestamp.
      const retrySec = Number(retryAfter);
      const limitedUntil = Number.isFinite(retrySec) && retrySec > 0
        ? new Date(Date.now() + Math.min(Math.trunc(retrySec), MAX_COOLDOWN_SEC) * 1000).toISOString()
        : cleanIso(restoreAt) || new Date(Date.now() + DEFAULT_RATE_LIMIT_COOLDOWN_SEC * 1000).toISOString();
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        // A 429 answer from upstream is proof of life: a deactivated account
        // is rejected at auth long before it can be rate-limited. Revive.
        deadAt: null,
        deadReason: null,
        imageQuota: 0,
        limitedUntil,
        restoreAt: cleanIso(restoreAt) || prev.restoreAt,
        planType: planType || prev.planType,
        quotaCheckedAt: checkedAt,
        quotaRefreshedAt: checkedAt,
        quotaError: null,
      });
      return stats;
    }

    // A null quota is "unknown / no per-image allowance", NOT zero. Coercing
    // it to 0 (numericQuota ?? 0) used to write a fake 0 into stats for every
    // unlimited account, and since zero quota is the terminal parked state
    // (isAccountRateLimited), those accounts never generated an image again.
    // Only a real numeric 0 — or an upstream 429 — may ever produce one.
    const numericQuota = cleanQuota(quota);
    const cleanRestore = cleanIso(restoreAt);
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      // A confirmed quota reading is proof of life: the dead marker (if any)
      // is cleared — OpenAI re-enabled the account or never really killed it.
      deadAt: null,
      deadReason: null,
      imageQuota: numericQuota,
      hasImageLimit: typeof hasImageLimit === "boolean" ? hasImageLimit : prev.hasImageLimit,
      planType: planType || prev.planType,
      restoreAt: cleanRestore,
      limitedUntil: numericQuota === 0 ? cleanRestore : null,
      quotaCheckedAt: checkedAt,
      // Success path — including a genuine quota=0 reading: the state was
      // confirmed, so the refresh timestamp advances.
      quotaRefreshedAt: checkedAt,
      quotaError: null,
    });
    return stats;
  }, opts);
}

export async function recordImageCall({
  email = "",
  slotTag = "",
  success = false,
  count = 1,
  rateLimited = false,
  retryAfter = null,
  error = "",
} = {}, opts = {}) {
  const tag = resolveTargetSlot(email, slotTag);
  const usedCount = Math.max(1, cleanCount(count) || 1);
  const nowIso = new Date().toISOString();

  return updatePoolStats((stats) => {
    if (success) {
      stats.totals.successCalls += usedCount;
    } else {
      stats.totals.failCalls += 1;
    }
    if (!tag) return stats;

    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (success) {
      let nextQuota = prev.imageQuota;
      if (typeof nextQuota === "number") {
        nextQuota = Math.max(0, nextQuota - usedCount);
      }
      stats.accounts[tag] = normalizeAccountEntry({
        ...prev,
        imageQuota: nextQuota,
        quotaError: null,
        successCalls: prev.successCalls + usedCount,
        lastUsedAt: nowIso,
      });
      return stats;
    }

    let nextQuota = prev.imageQuota;
    let nextLimitedUntil = prev.limitedUntil;
    let nextCheckedAt = prev.quotaCheckedAt;
    if (rateLimited) {
      nextQuota = 0;
      nextLimitedUntil = new Date(Date.now() + cooldownSeconds(retryAfter) * 1000).toISOString();
      nextCheckedAt = nowIso;
    }
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      imageQuota: nextQuota,
      limitedUntil: nextLimitedUntil,
      quotaCheckedAt: nextCheckedAt,
      // Keep the last real reason on the row so the GUI can explain why this
      // account is parked, instead of silently discarding it.
      quotaError: rateLimited
        ? (sanitizeStatsMessage(error) || prev.quotaError || null)
        : (sanitizeStatsMessage(error) || prev.quotaError || null),
      failCalls: prev.failCalls + 1,
      lastUsedAt: nowIso,
    });
    return stats;
  }, opts);
}

/**
 * Mark an account as terminally dead (upstream auth says deactivated or
 * non-existent). `deadAt` is only written the first time — re-detections keep
 * the original timestamp so the GUI can report how long the account has been
 * dead. The reason must be a machine snake_case token; anything else is
 * rejected because only upstream terminal codes may ever park an account
 * permanently.
 */
export async function markAccountDead(emailOrTag, reason, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  const cleanReason = cleanDeadReason(reason);
  if (!tag || !cleanReason) return null;
  const nowIso = new Date().toISOString();
  return updatePoolStats((stats) => {
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      deadAt: prev.deadAt || nowIso,
      deadReason: cleanReason,
      // A dead account can never generate: park it like a spent allowance so
      // no downstream consumer needs a second dead-aware branch. The death
      // markers are what distinguish it from a real rate limit.
      imageQuota: 0,
      quotaError: null,
    });
    return stats;
  }, opts);
}

/**
 * Clear the dead marker when a probe or renewal succeeds against upstream —
 * a successful read of live state proves OpenAI re-enabled the account (or
 * the deactivation was transient). Returns true when a marker was cleared,
 * false when the account was not dead or unknown. Cheap no-op fast path: a
 * single read avoids the read-modify-write when nothing is marked, so the
 * hot renewal path does not write the stats file for every healthy account.
 */
export async function clearAccountDead(emailOrTag, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return false;
  try {
    const { stats } = await readPoolStatsDetailed(opts);
    if (!normalizeAccountEntry(stats.accounts[tag])?.deadAt) return false;
  } catch {
    return false;
  }
  await updatePoolStats((stats) => {
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (!prev.deadAt) return stats;
    const next = { ...prev };
    delete next.deadAt;
    delete next.deadReason;
    // Renewal failure bookkeeping resets along with the dead marker: the
    // event that revives an account (successful renewal, or the user
    // re-importing fresh credentials) is exactly what the backoff and the
    // stop threshold wait for.
    next.renewalFailedAt = null;
    next.renewalFailCount = 0;
    // The zeroed quota left by markAccountDead is NOT resurrected — the
    // successful caller writes the fresh reading itself right after; lifting
    // the artificial 0 here would briefly expose an unverified number.
    stats.accounts[tag] = normalizeAccountEntry(next);
    return stats;
  }, opts);
  return true;
}

/**
 * Whether an account is marked terminally dead in stats.
 */
export function isAccountDead(email, stats) {
  const tag = resolveTargetSlot(email);
  if (!tag) return false;
  const entry = stats?.accounts?.[tag];
  return typeof entry?.deadAt === "string" && Boolean(entry.deadAt);
}

/**
 * Mark (or clear) the needsRenewal flag for a slot. The quota sweep runs
 * outside any account scope and therefore cannot write renewed tokens back
 * to magpie auth rows (client.auth.set would hit the wrong account); it
 * sets this flag instead, and the usage hook — which always runs inside the
 * account's scope — performs the actual renewal on magpie's next 30s poll.
 */
export async function markNeedsRenewal(emailOrTag, needed = true, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return null;
  return updatePoolStats((stats) => {
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      needsRenewal: needed === true,
    });
    return stats;
  }, opts);
}

/** Whether the sweep flagged this account's token as expired/needing renewal. */
export function needsRenewal(email, stats) {
  const tag = resolveTargetSlot(email);
  if (!tag) return false;
  return stats?.accounts?.[tag]?.needsRenewal === true;
}

// ---------------------------------------------------------------------------
// Renewal failure backoff (risk-control protection)
// ---------------------------------------------------------------------------

/**
 * Backoff ladder for consecutive usage-hook renewal failures, indexed by the
 * failure count BEFORE the current attempt: the first failure parks renewal
 * for 5 minutes, the second for 30, the third and beyond for 2 hours (cap).
 */
export const RENEWAL_BACKOFF_MS = [5 * 60 * 1000, 30 * 60 * 1000, 2 * 60 * 60 * 1000];

/**
 * After this many consecutive renewal failures the account gives up entirely:
 * every further usage poll would be another hammer against auth.openai.com
 * with credentials that provably do not work. The only way back is the user
 * re-importing the account (fresh credentials), which is exactly the same
 * re-import path that revives dead accounts — clearRenewalFailures rides
 * along there.
 */
export const RENEWAL_STOP_THRESHOLD = 5;

/**
 * Record one usage-hook renewal failure. Never called for terminal auth
 * errors — those park the account via markAccountDead on their own path.
 */
export async function recordRenewalFailure(emailOrTag, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return null;
  const nowIso = new Date().toISOString();
  return updatePoolStats((stats) => {
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    stats.accounts[tag] = normalizeAccountEntry({
      ...prev,
      renewalFailedAt: nowIso,
      renewalFailCount: prev.renewalFailCount + 1,
    });
    return stats;
  }, opts);
}

/**
 * Reset the consecutive-failure counter after a successful renewal or when
 * the user re-imports the account. Clears the stopped state too: fresh
 * credentials are precisely the user action the stop threshold waits for.
 */
export async function clearRenewalFailures(emailOrTag, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return false;
  try {
    const { stats } = await readPoolStatsDetailed(opts);
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (!prev.renewalFailCount && !prev.renewalFailedAt) return false;
  } catch {
    return false;
  }
  await updatePoolStats((stats) => {
    const prev = normalizeAccountEntry(stats.accounts[tag]);
    if (!prev.renewalFailCount && !prev.renewalFailedAt) return stats;
    const next = { ...prev, renewalFailedAt: null, renewalFailCount: 0 };
    stats.accounts[tag] = normalizeAccountEntry(next);
    return stats;
  }, opts);
  return true;
}

/**
 * Whether the usage hook may attempt a token renewal right now.
 *
 * @returns {{blocked: false} | {blocked: true, reason: "backoff"|"stopped"}}
 *   "backoff" — inside the exponential cool-down, retry silently later;
 *   "stopped" — RENEWAL_STOP_THRESHOLD consecutive failures reached, no
 *   further attempts until the account is re-imported.
 */
export function renewalBackoffState(emailOrTag, stats, { nowMs = Date.now() } = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return { blocked: false };
  const entry = stats?.accounts?.[tag];
  if (!entry) return { blocked: false };
  const count = cleanCount(entry.renewalFailCount);
  if (count >= RENEWAL_STOP_THRESHOLD) return { blocked: true, reason: "stopped" };
  if (count <= 0) return { blocked: false };
  const failedMs = Date.parse(entry.renewalFailedAt || "");
  if (!Number.isFinite(failedMs)) return { blocked: false };
  const step = Math.min(count - 1, RENEWAL_BACKOFF_MS.length - 1);
  if (nowMs - failedMs < RENEWAL_BACKOFF_MS[step]) return { blocked: true, reason: "backoff" };
  return { blocked: false };
}

export async function removeAccountStats(emailOrTag, opts = {}) {
  const tag = resolveTargetSlot(emailOrTag);
  if (!tag) return null;
  return updatePoolStats((stats) => {
    delete stats.accounts[tag];
    return stats;
  }, opts);
}

/**
 * An account whose recorded image quota is exactly zero is rate-limited,
 * full stop. Letting the cooldown expiry (`limitedUntil`/`restoreAt`) un-park
 * it re-pinned a dead account to the front of the queue: rotation kept
 * routing fresh image requests into a slot that could only fail with 429.
 * `limitedUntil` is still recorded for the GUI to display; the only way back
 * into rotation is a quota sweep (or a manual probe) observing quota > 0 and
 * writing that positive reading through `recordQuotaCheck`.
 */
export function isAccountRateLimited(email, stats, { nowMs = Date.now() } = {}) {
  void nowMs;
  const tag = resolveTargetSlot(email);
  if (!tag) return false;
  const entry = stats?.accounts?.[tag];
  if (!entry) return false;
  return cleanQuota(entry.imageQuota) === 0;
}

export function summarizePoolStats(rows, stats, { nowMs = Date.now(), resolveId = null } = {}) {
  const safeStats = normalizeStats(stats);
  const accounts = [];
  let active = 0;
  let limited = 0;
  let unchecked = 0;
  let errored = 0;
  let needsRenew = 0;
  let checked = 0;
  let totalQuota = 0;
  let dead = 0;

  for (const row of Array.isArray(rows) ? rows : []) {
    if (!row || typeof row.email !== "string" || !row.email.includes("@")) continue;
    const slotTag = accountSlotTag(row.email);
    const slotLabel = formatAccountSlotLabel(row.email);
    const tokenState = row.accessToken ? accessTokenState(row.accessToken).state : "missing";
    const hasAccess = !!row.accessToken;
    const rec = safeStats.accounts[slotTag] || null;

    const imageQuota = rec ? rec.imageQuota : cleanQuota(row.imageQuota);
    const quotaError = rec?.quotaError || (typeof row.quotaError === "string" ? sanitizeStatsMessage(row.quotaError) : null);
    const quotaResetAt = rec?.limitedUntil || rec?.restoreAt || cleanIso(row.quotaResetAt);
    const quotaCheckedAt = rec?.quotaCheckedAt || cleanIso(row.quotaCheckedAt);
    const quotaRefreshedAt = rec?.quotaRefreshedAt || cleanIso(row.quotaRefreshedAt);
    const hasImageLimit = rec?.hasImageLimit ?? (typeof row.hasImageLimit === "boolean" ? row.hasImageLimit : null);
    const planType = rec?.planType || cleanPlanType(row.planType);
    const successCalls = rec ? rec.successCalls : cleanCount(row.successCalls);
    const failCalls = rec ? rec.failCalls : cleanCount(row.failCalls);
    const lastUsedAt = rec?.lastUsedAt || cleanIso(row.lastUsedAt);

    const deadAt = rec?.deadAt || null;
    const deadReason = rec?.deadReason || null;
    const resetMs = quotaResetAt ? Date.parse(quotaResetAt) : NaN;
    const cooldownExpired = imageQuota === 0 && Number.isFinite(resetMs) && resetMs <= nowMs;
    const tokenUsable = hasAccess && tokenState === "unexpired_unverified";
    const tokenBroken = !hasAccess || tokenState === "missing" || tokenState === "invalid";

    let quotaStatus;
    if (deadAt) {
      // Terminal death outranks every other state: the account will not
      // recover on its own, regardless of what the token or quota look like.
      quotaStatus = "dead";
      dead++;
    } else if (tokenBroken) {
      quotaStatus = "unavailable";
      needsRenew++;
    } else if (imageQuota === 0) {
      quotaStatus = "limited";
      limited++;
    } else if (typeof imageQuota === "number" && imageQuota > 0) {
      if (tokenUsable) {
        quotaStatus = "available";
        active++;
        totalQuota += imageQuota;
      } else {
        quotaStatus = "needs_renew";
        needsRenew++;
      }
    } else if (quotaError) {
      quotaStatus = "error";
      errored++;
    } else {
      quotaStatus = "unchecked";
      unchecked++;
    }

    if (imageQuota !== null) checked++;

    accounts.push({
      ...(typeof resolveId === "function" ? { id: resolveId(row.email) } : {}),
      email: safeAccountName(row.email),
      slotLabel,
      slotTag,
      updatedAt: row.updatedAt || null,
      hasAccess,
      tokenState,
      imageQuota,
      quotaStatus,
      hasImageLimit,
      planType,
      quotaResetAt,
      quotaCheckedAt,
      quotaRefreshedAt,
      quotaError,
      cooldownExpired,
      successCalls,
      failCalls,
      lastUsedAt,
      deadAt,
      deadReason,
    });
  }

  return {
    accounts,
    quotaStats: {
      total: accounts.length,
      active,
      limited,
      unchecked,
      errored,
      needsRenew,
      checked,
      dead,
      totalQuota,
      totalSuccess: safeStats.totals.successCalls,
      totalFail: safeStats.totals.failCalls,
      updatedAt: new Date(nowMs).toISOString(),
    },
  };
}
