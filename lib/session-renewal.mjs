/**
 * Web-session renewal: exchange an account's captured chatgpt.com session
 * cookie for a fresh access token, and write the rotated cookie + new token
 * back to the vault in a single upsert so the pair never drifts apart.
 *
 * Security rules enforced here (docs/arch-session-renewal.md §9):
 *   - cookie/token values are NEVER written to logs or error messages —
 *     redact() keeps only the first 6 / last 4 characters when a value must
 *     appear at all, and renewal errors do not even include that;
 *   - the account's explicit proxy is passed verbatim to the worker — no
 *     environment fallback, no random substitution;
 *   - worker stderr/stdout never get relayed into exceptions.
 */
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { ensureWorkerPython, run } from "./python-bootstrap.mjs";

const PYDIR = join(dirname(fileURLToPath(import.meta.url)), "../python");
const WORKER = join(PYDIR, "session_worker.py");
const REQUIREMENTS = join(PYDIR, "requirements.txt");
let setup = null;

async function workerPython() {
  if (!setup) setup = ensureWorkerPython({ requirements: REQUIREMENTS }).catch((error) => {
    setup = null;
    throw error;
  });
  return setup;
}

export { workerPython };

/** front-6/back-4 redaction for any secret-ish string. */
export function redactSecret(value) {
  const s = String(value || "");
  if (s.length <= 12) return "[redacted]";
  return s.slice(0, 6) + "…" + s.slice(-4);
}

/**
 * Redact a cookie header string for log output: names stay visible, values
 * collapse to first6…last4. Never used for renewal input — logging only.
 */
export function redactCookie(cookieString) {
  return String(cookieString || "").split(";").map((part) => {
    const idx = part.indexOf("=");
    if (idx < 0) return part.trim().slice(0, 40);
    const name = part.slice(0, idx).trim();
    return `${name}=${redactSecret(part.slice(idx + 1).trim())}`;
  }).join("; ");
}

/** Parse a Cookie header string into {name: value}; last write wins. */
export function parseCookieString(cookieString) {
  const out = {};
  for (const part of String(cookieString || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx < 1) continue;
    const name = part.slice(0, idx).trim();
    if (!name || name.length > 128) continue;
    out[name] = part.slice(idx + 1).trim();
  }
  return out;
}

/**
 * Merge Set-Cookie style name/value pairs over an existing cookie header
 * string. `setCookies` is {name: value}; an empty value deletes the name.
 * Exported for tests and for callers reconstructing cookie strings from
 * browser-side captures.
 *
 * NOTE: plain key/value semantics — NOT shard-family aware. Chunked cookies
 * (`name.0`/`name.1`) must be rotated through the python session worker,
 * whose apply_set_cookies replaces the whole shard family as a set. Do not
 * use this helper to merge partial shard updates: stale shards would survive.
 */
export function mergeCookieString(oldString, setCookies) {
  const merged = parseCookieString(oldString);
  for (const [name, value] of Object.entries(setCookies || {})) {
    if (!name) continue;
    if (value === "" || value == null) delete merged[name];
    else merged[name] = String(value);
  }
  const names = Object.keys(merged).sort((a, b) =>
    (a.startsWith("__Secure-") ? 0 : 1) - (b.startsWith("__Secure-") ? 0 : 1) || a.localeCompare(b));
  return names.map((n) => `${n}=${merged[n]}`).join("; ");
}

// ---------------------------------------------------------------------------
// Failure classification + circuit breaker
// ---------------------------------------------------------------------------

/** error_kind values produced by session_worker.py. */
export const SESSION_KINDS = Object.freeze({
  UNAUTHORIZED: "unauthorized",
  CF_CHALLENGE: "cf_challenge",
  NETWORK: "network",
  INVALID: "invalid",
});

export class SessionRenewalError extends Error {
  constructor(kind, message) {
    super(message);
    this.kind = kind;
  }
}

const CIRCUIT_THRESHOLD = 3;          // consecutive unauthorized before fuse
const CIRCUIT_OPEN_MS = 24 * 60 * 60 * 1000;  // 24h fuse once tripped
const BACKOFF_MS = [60 * 1000, 5 * 60 * 1000, 15 * 60 * 1000];  // 1/5/15 min

// In-memory per-email breaker state. Process-local by design: renewal is
// already globally serialized inside this process, and cross-process
// concurrency is out of scope per README.
const breakerState = new Map();

function breakerFor(email) {
  const key = String(email || "").trim().toLowerCase();
  if (!breakerState.has(key)) {
    breakerState.set(key, { failCount: 0, openUntil: 0, backoffStep: 0, backoffUntil: 0 });
  }
  return breakerState.get(key);
}

/** Reset a breaker entry (test hook). */
export function resetSessionBreaker(email) {
  if (email === undefined) breakerState.clear();
  else breakerState.delete(String(email).trim().toLowerCase());
}

/** Read-only snapshot for observability/statistics. */
export function sessionBreakerSnapshot(email) {
  const s = breakerFor(email);
  return { failCount: s.failCount, open: Date.now() < s.openUntil, backoffActive: Date.now() < s.backoffUntil };
}

/**
 * Whether the session path may even be attempted right now.
 * Returns null when clear, or a string reason when blocked.
 */
export function sessionPathBlocked(email) {
  const s = breakerFor(email);
  const now = Date.now();
  if (s.openUntil && now < s.openUntil) return "circuit_open";
  if (s.backoffUntil && now < s.backoffUntil) return "backoff";
  return null;
}

function noteUnauthorized(email) {
  const s = breakerFor(email);
  s.failCount += 1;
  if (s.failCount >= CIRCUIT_THRESHOLD) {
    s.openUntil = Date.now() + CIRCUIT_OPEN_MS;
    s.failCount = 0;
  }
}

function noteRetryable(email) {
  // CF challenge / network failure: exponential cooldown, does NOT count
  // toward the unauthorized fuse.
  const s = breakerFor(email);
  const step = Math.min(s.backoffStep, BACKOFF_MS.length - 1);
  s.backoffUntil = Date.now() + BACKOFF_MS[step];
  s.backoffStep = Math.min(s.backoffStep + 1, BACKOFF_MS.length - 1);
}

function noteSuccess(email) {
  const s = breakerFor(email);
  s.failCount = 0;
  s.openUntil = 0;
  s.backoffStep = 0;
  s.backoffUntil = 0;
}

// ---------------------------------------------------------------------------
// Worker invocation
// ---------------------------------------------------------------------------

export function normalizeSessionWorkerResult(raw) {
  let parsed;
  try { parsed = JSON.parse(String(raw)); }
  catch { throw new SessionRenewalError(SESSION_KINDS.INVALID, "session 换票后端返回无效数据"); }
  if (parsed?.ok === true) {
    const accessToken = String(parsed.access_token || "");
    const rotated = String(parsed.rotated_cookie || "");
    if (!accessToken || accessToken.length > 16384 || !rotated || rotated.length > 32768)
      throw new SessionRenewalError(SESSION_KINDS.INVALID, "session 换票返回缺少 token 或轮换 cookie");
    return {
      accessToken,
      rotatedCookie: rotated,
      cookieRotated: parsed.cookie_rotated === true,
      expiresIn: Number.isFinite(Number(parsed.expires_in)) ? Number(parsed.expires_in) : 0,
    };
  }
  const kind = Object.values(SESSION_KINDS).includes(parsed?.error_kind)
    ? parsed.error_kind
    : SESSION_KINDS.INVALID;
  // The worker's error string is already sanitized; still cap it defensively.
  const detail = String(parsed?.error || kind).replace(/[\r\n\t]+/g, " ").slice(0, 120);
  throw new SessionRenewalError(kind, detail);
}

/**
 * Run one refresh_session exchange for `account`.
 *
 * `account` must carry `sessionCookie` (vault field). Returns the normalized
 * worker result. Throws SessionRenewalError with a `kind` so the caller can
 * classify without string matching. Breaker bookkeeping (failCount, fuse,
 * backoff) is updated here so every caller shares the same accounting.
 */
export async function refreshSessionToken(account, {
  proxy = "",
  signal,
  worker = run,
  python = workerPython,
} = {}) {
  const cookie = typeof account?.sessionCookie === "string" ? account.sessionCookie.trim() : "";
  if (!cookie) throw new SessionRenewalError(SESSION_KINDS.INVALID, "账号无可用 session cookie");
  const blocked = sessionPathBlocked(account.email);
  if (blocked) throw new SessionRenewalError(SESSION_KINDS.INVALID, `session 路径暂时熔断（${blocked}）`);
  if (signal?.aborted) throw new SessionRenewalError(SESSION_KINDS.INVALID, "session 换票已取消");

  const command = await python();
  let output;
  try {
    output = await worker(command, [WORKER], {
      input: JSON.stringify({
        action: "refresh_session",
        session_cookie: cookie,
        // Explicit per-account proxy only; the worker does not fall back to
        // environment proxies for this chain.
        proxy: String(proxy || ""),
        user_agent: typeof account.sessionUA === "string" ? account.sessionUA : "",
      }),
      timeout: 60000,
      signal,
    });
  } catch (err) {
    noteRetryable(account.email);
    throw new SessionRenewalError(SESSION_KINDS.NETWORK, "session 换票进程失败");
  }

  try {
    const result = normalizeSessionWorkerResult(output);
    noteSuccess(account.email);
    return result;
  } catch (err) {
    if (err instanceof SessionRenewalError) {
      if (err.kind === SESSION_KINDS.UNAUTHORIZED) noteUnauthorized(account.email);
      else if (err.kind === SESSION_KINDS.CF_CHALLENGE || err.kind === SESSION_KINDS.NETWORK) noteRetryable(account.email);
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Renewal-path statistics (R1.4 lightweight observability)
// ---------------------------------------------------------------------------

const pathHits = new Map();

/** Record one renewal-path outcome. path: refreshToken|session|password. */
export function recordRenewalPath(email, path, ok) {
  const key = String(path || "unknown");
  const entry = pathHits.get(key) || { ok: 0, fail: 0 };
  if (ok) entry.ok += 1;
  else entry.fail += 1;
  pathHits.set(key, entry);
}

/** Snapshot + reset semantics are intentionally absent: cumulative counts. */
export function renewalPathStats() {
  const out = {};
  for (const [path, entry] of pathHits) out[path] = { ...entry };
  return out;
}

/** Test hook. */
export function resetRenewalPathStats() {
  pathHits.clear();
}
