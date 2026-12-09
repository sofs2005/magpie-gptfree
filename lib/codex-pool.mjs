/**
 * Standalone temporary access-token pool for ChatGPT's Codex backend.
 * This does NOT modify Magpie's native Codex accounts, and does not
 * pretend that access-only tokens have a refresh token.
 *
 * An access token is only admitted after OpenAI's own /codex/models endpoint
 * returns a non-empty model list. JWT exp is just a preflight hint.
 */
import { accessTokenState } from "./credentials.mjs";
import { accountSlotTag } from "./pool-connection.mjs";
import { listPool, poolDir, upsertPool } from "./pool-vault.mjs";
import { changeAuthFile } from "./auth-file-write.mjs";
import { authFilePath } from "./auth-file-read.mjs";
import { mergePoolAccounts, buildRowWriteback, isPoolAuthRow } from "./pool-accounts.mjs";
import { appendFile, rename, stat } from "node:fs/promises";
import { join } from "node:path";
import { isTerminalAuthError, loginHTTPAccount } from "./dsh-http-auth.mjs";
import { refreshCodexToken } from "./web-oauth.mjs";
import {
  SESSION_KINDS,
  SessionRenewalError,
  recordRenewalPath,
  refreshSessionToken,
  sessionPathBlocked,
} from "./session-renewal.mjs";
import {
  buildWebTextModelCatalog,
  executeWebTextGeneration,
} from "./chatgpt-web-text.mjs";
import {
  ImageHttpError,
  buildImageModelCatalog,
  checkWebImageQuota,
  executeWebImageGeneration,
  isImageModelId,
  parseImageRequest,
} from "./chatgpt-web-image.mjs";
import { resolveImageMaxN } from "./pool-settings.mjs";
import {
  clearAccountDead,
  defaultStatsFile,
  isAccountDead,
  isAccountRateLimited,
  markAccountDead,
  readPoolStatsDetailed,
  recordImageCall,
  recordQuotaCheck,
  sanitizeStatsMessage,
} from "./pool-stats.mjs";
export const CODEX_BASE = "https://chatgpt.com/backend-api/codex";
export const CODEX_VERSION = "0.164.0";
const MODEL_URL = CODEX_BASE + "/models?client_version=" + encodeURIComponent(CODEX_VERSION);
const MODEL_ID = /^[a-zA-Z0-9._:-]{1,128}$/;
const modelPrompts = new Map();
const pendingAuth = new Map();
let authQueue = Promise.resolve();

const EVENTS_FILE = "pool-events.jsonl";
const MAX_EVENTS_BYTES = 2 * 1024 * 1024;
let eventsFileOverride;
let eventQueue = Promise.resolve();

/**
 * Read all pool accounts: magpie auth rows first (enumerated through the
 * captured getAuth / authCopy, no-arg — host.js:1024), vault rows as the
 * migration-period fallback. Both inputs are injectable for tests; absent
 * injection means "no source available", never a crash.
 *
 * @returns {Promise<object[]>} deduplicated domain accounts in magpie
 *   account order (auth rows first, vault leftovers after).
 */
export async function readPoolAccounts({
  readAuthRows = null,
  readVault = null,
  read = null,
} = {}) {
  // `read` is the legacy injection point: tests and the pre-native code pass
  // a raw account-array reader. When present it wins entirely (no vault/auth
  // layering) so every existing injection keeps its exact semantics.
  if (typeof read === "function" && read !== listPool) {
    const rows = await read().catch(() => []);
    return Array.isArray(rows) ? rows : [];
  }
  let authRows = null;
  if (typeof readAuthRows === "function") {
    authRows = await readAuthRows().catch(() => null);
  }
  let vaultRows = null;
  const vaultReader = typeof readVault === "function" ? readVault
    : (read === listPool || !read ? listPool : null);
  if (typeof vaultReader === "function") {
    vaultRows = await vaultReader().catch(() => null);
  }
  const merged = mergePoolAccounts({ authRows, vaultRows });
  // With neither source available but a legacy default reader, fall back to
  // the raw vault read so pre-native standalone scripts keep working.
  if (!merged.accounts.length && typeof read === "function" && read !== listPool) {
    const rows = await read().catch(() => []);
    return Array.isArray(rows) ? rows : [];
  }
  return merged.accounts;
}

/**
 * Order failover candidates for one request:
 *   1. the account magpie's native routing selected (scoped slot) first;
 *   2. the rest in input order — which readPoolAccounts produces sorted by
 *      metadata.poolSlot (a hash of the account email). NOTE: this is a
 *      fixed, stable but arbitrary hash ordering — NOT the user's drag
 *      ordering in the Providers page. The user's drag order is invisible
 *      here: authCopy() iterates rows in file insertion order and the
 *      object keys come out alphabetized, so the Go-side ordering never
 *      reaches this plugin. Deterministic failover order is what matters
 *      (it keeps the pool stable across restarts); which exact ordering it
 *      is does not, because magpie's native router picks the first
 *      candidate anyway.
 *   3. expired auth-row tokens are dropped: fetch failover may never renew
 *      them (a renewal write would hit the wrong scope — host.js:1348);
 *      the usage hook renews them on magpie's 30s poll instead. Vault
 *      rows (migration window) can still be renewed in place, so they stay.
 * Filtering dead/quota=0 accounts happens in the caller (it needs stats).
 */
export function orderFailoverCandidates(accounts, { scopedSlot = "" } = {}) {
  if (!Array.isArray(accounts) || !accounts.length) return [];
  const usable = accounts.filter((a) => {
    if (!a || typeof a !== "object") return false;
    if (a.source === "auth-row" &&
        accessTokenState(a.accessToken).state !== "unexpired_unverified") return false;
    return true;
  });
  if (typeof scopedSlot === "string" && scopedSlot) {
    const hit = usable.findIndex((a) =>
      typeof a?.email === "string" && accountSlotTag(a.email) === scopedSlot);
    if (hit > 0) {
      const first = usable[hit];
      return [first, ...usable.slice(0, hit), ...usable.slice(hit + 1)];
    }
  }
  return usable;
}

/**
 * Availability filter replacing the old rotation strategies. Removes
 * terminally dead accounts entirely, then (when stats say so) accounts
 * whose confirmed remaining quota is exactly zero / cooling down. The
 * survivors keep their failover order — quota-aware routing is magpie's
 * native router job now, fed through the usage hook's balance windows.
 */
export function filterUsableAccounts(accounts, stats) {
  if (!Array.isArray(accounts)) return [];
  let out = accounts.slice();
  if (stats) {
    out = out.filter((a) => typeof a?.email !== "string" || !isAccountDead(a.email, stats));
    out = out.filter((a) => typeof a?.email !== "string" || !isAccountRateLimited(a.email, stats));
  }
  return out;
}

/** Test seam kept for the rewritten policy tests: filter + order in one. */
export function rotateAccountsForTest(accounts, stats, options = {}) {
  const scopedSlot = typeof options.scopedSlot === "string" ? options.scopedSlot
    : typeof options.preferredSlot === "string" ? options.preferredSlot : "";
  const ordered = orderFailoverCandidates(accounts, { scopedSlot });
  if (options.skipRateLimited === false) {
    if (!stats) return ordered;
    return ordered.filter((a) => typeof a?.email !== "string" || !isAccountDead(a.email, stats));
  }
  return filterUsableAccounts(ordered, stats);
}

/**
 * The failover reauthentication policy: vault-source accounts (migration
 * window) may renew in place — their save path is the vault, scope-free.
 * Auth-row accounts may NOT: fetch failover has no correct scope for the
 * writeback, so they are skipped entirely when expired (the filter above
 * already drops them) and a 401 mid-request just fails over to the next
 * candidate. Throwing here turns the renewal attempt into a failover step.
 */
export function failoverReauthenticate(inner) {
  return async (account, opts = {}) => {
    if (account?.source === "auth-row") {
      throw new Error("auth-row 账号 token 已失效；等待 usage 轮询续期");
    }
    return inner(account, opts);
  };
}

/**
 * Append one JSON line to `poolDir()/pool-events.jsonl`. The file is rotated
 * (old copy kept as `.1`) once it passes 2 MiB.
 *
 * It records slot tags and error codes only — never emails, tokens or URLs —
 * and every failure is swallowed, because logging must not break a request.
 *
 * Disabled under `node --test` unless a test points `setPoolEventsFile()` at a
 * temp file, so the suite never pollutes the real diagnostic log.
 */
function logPoolEvent(entry) {
  if (eventsFileOverride === undefined && process.env.NODE_TEST_CONTEXT) return Promise.resolve();
  const line = JSON.stringify({ t: new Date().toISOString(), ...entry }) + "\n";
  eventQueue = eventQueue.then(async () => {
    const file = eventsFileOverride !== undefined
      ? eventsFileOverride
      : join(poolDir(), EVENTS_FILE);
    if (!file) return;
    try {
      let size = 0;
      try { size = (await stat(file)).size; } catch {}
      if (size > MAX_EVENTS_BYTES) {
        await rename(file, file + ".1").catch(() => {});
      }
      await appendFile(file, line, { mode: 0o600 });
    } catch {
      // A log that cannot be written must never fail the image request.
    }
  }, () => {});
  return eventQueue;
}

export function setPoolEventsFile(file) {
  eventsFileOverride = file === null ? null : file;
}

function accessClaims(token) {
  try {
    const payload = String(token).split(".")[1];
    if (!payload || payload.length > 65536) return {};
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch { return {}; }
}

function getAccountID(token) {
  const c = accessClaims(token);
  return c?.["https://api.openai.com/auth"]?.chatgpt_account_id ||
    c?.chatgpt_account_id || "";
}

export function isWebOnlyToken(token) {
  const claims = accessClaims(token);
  if (!claims) return false;
  if (getAccountID(token)) return false;
  return String(claims.client_id || "") === "app_2SKx67EdpoN0G6j64rFvigXD"
    || Boolean(claims["https://api.openai.com/auth"] || claims["https://api.openai.com/profile"]);
}

export function isCodexToken(token) {
  return !isWebOnlyToken(token);
}

function upstreamHeaders(token, accountID, streaming) {
  const h = new Headers({
    Authorization: "Bearer " + token,
    originator: "magpie_gptfree",
    "User-Agent": `MagpieGPTFree/${CODEX_VERSION}`,
    version: CODEX_VERSION,
    "OpenAI-Beta": "responses=experimental",
    Accept: streaming ? "text/event-stream" : "application/json",
  });
  if (accountID) h.set("chatgpt-account-id", accountID);
  if (streaming) h.set("Content-Type", "application/json");
  return h;
}

export function parseCodexCatalog(payload) {
  if (!Array.isArray(payload?.models)) throw new Error("Codex models response is invalid");
  const models = {};
  for (const item of payload.models.slice(0, 256)) {
    const id = item?.slug;
    if (typeof id !== "string" || !MODEL_ID.test(id) ||
        (item.visibility && item.visibility !== "list")) continue;
    const title = typeof item.display_name === "string" ? item.display_name : id;
    const prompt = item?.model_messages?.instructions_template || item?.base_instructions;
    if (typeof prompt === "string" && prompt.length <= 150000) modelPrompts.set(id, prompt);
    models[id] = {
      id, name: title,
      api: { id, url: CODEX_BASE, npm: "@ai-sdk/openai" },
      provider: { npm: "@ai-sdk/openai" },
      tool_call: true,
      limit: { context: Number(item.context_window) || 200000, output: 32000 },
    };
  }
  if (!Object.keys(models).length) throw new Error("Codex did not provide usable models");
  return models;
}

export async function verifyAccessToken(token, { fetcher = fetch, signal, expectedEmail = "" } = {}) {
  if (accessTokenState(token).state !== "unexpired_unverified")
    return { accepted: false, reason: "expired_or_unverified" };
  const claims = accessClaims(token);
  const who = String(claims.email || "").trim().toLowerCase();
  if (who && expectedEmail && who !== expectedEmail.trim().toLowerCase())
    return { accepted: false, reason: "identity_mismatch" };
  const h = upstreamHeaders(token, getAccountID(token), false);
  let response;
  try {
    response = await fetcher(MODEL_URL, {
      headers: h, method: "GET", redirect: "error",
      signal: signal || AbortSignal.timeout(15000),
    });
  } catch {
    return { accepted: false, reason: "network_error" };
  }
  if (!response.ok) return { accepted: false, reason: "status_" + response.status };
  try {
    const models = parseCodexCatalog(await response.json());
    return { accepted: true, models };
  } catch {
    return { accepted: false, reason: "invalid_catalog" };
  }
}

export function prepareCodexBody(raw) {
  let b;
  try { b = typeof raw === "string" ? JSON.parse(raw) : structuredClone(raw); }
  catch { throw new Error("Cannot decode Responses request body"); }
  if (!b || typeof b !== "object" || Array.isArray(b))
    throw new Error("Responses request body is not an object");
  for (const key of [
    "max_output_tokens", "max_completion_tokens", "temperature", "top_p",
    "previous_response_id", "user", "safety_identifier", "prompt_cache_options",
  ]) delete b[key];
  if (!["priority", "ultrafast"].includes(b.service_tier)) delete b.service_tier;
  if (typeof b.input === "string")
    b.input = [{ type: "message", role: "user", content: [{ type: "input_text", text: b.input }] }];
  if (!Array.isArray(b.input)) b.input = [];
  b.input = b.input.filter((item) => item?.type !== "item_reference").map((item) => {
    if (!item || typeof item !== "object") return item;
    const copy = { ...item };
    delete copy.id;
    if (["message", "reasoning"].includes(copy.type)) delete copy.status;
    if (copy.role === "system") copy.role = "developer";
    return copy;
  });
  const own = typeof b.instructions === "string" ? b.instructions.trim() : "";
  const standard = modelPrompts.get(b.model);
  if (standard && own && standard !== own) {
    b.input.unshift({
      type: "message", role: "developer",
      content: [{ type: "input_text", text: own }],
    });
    b.instructions = standard;
  } else if (standard) b.instructions = standard;
  b.store = false;
  b.stream = true;
  b.tool_choice = "auto";
  if (b.parallel_tool_calls === undefined) b.parallel_tool_calls = true;
  if (!b.text) b.text = { verbosity: "medium" };
  if (b.reasoning?.effort === "ultra") b.reasoning.effort = "max";
  if (b.reasoning?.effort !== "none") {
    if (b.reasoning && !b.reasoning.summary) b.reasoning.summary = "auto";
    if (!Array.isArray(b.include)) b.include = [];
    if (!b.include.includes("reasoning.encrypted_content"))
      b.include.push("reasoning.encrypted_content");
  }
  return JSON.stringify(b);
}

/**
 * Resolve the stats target for death bookkeeping inside renewAccount.
 * Production renewals (real vault upsert) write to the default stats file;
 * tests that inject their own save/verify hooks stay disk-free unless they
 * pass an explicit statsFile/statsStore — same opt-in posture the quota
 * probe path already uses.
 */
function resolveRenewalStatsTarget(statsFile, statsStore, save) {
  if (statsStore) return { statsStore };
  if (typeof statsFile === "string") return { statsFile };
  if (statsFile === false || statsFile === null) return { statsFile: null };
  // The vault upsert and the locked auth-file write are both pool-native
  // persistence: terminal death must be recorded beside them, or a revoked
  // account keeps burning worker round-trips forever. Only foreign test
  // saves stay side-effect-free.
  return save === upsertPool || save === persistAuthRowRecord
    ? { statsFile: defaultStatsFile() }
    : { statsFile: null };
}

export async function renewAccount(account, {
  authenticate = loginHTTPAccount,
  refreshOAuth = refreshCodexToken,
  verify = verifyAccessToken,
  save = null,
  proxy = "",
  sessionRefresh = refreshSessionToken,
  statsFile,
  statsStore,
} = {}) {
  // Persistence of a renewed record depends on where the account lives:
  // vault-source accounts (CLI import / migration window) write back to the
  // vault. Auth-row accounts write straight into plugin-auth.json under the
  // host's own lock — race-free because the host re-reads the file under
  // that same lock before every write of its own (host.js changeAuth), and
  // its cached copy is invalidated by mtime. The usage hook's scoped
  // client.auth.set path (makeAccountPersist) still wins when injected,
  // since it also triggers the host's sign-in-changed bookkeeping.
  if (typeof save !== "function") {
    save = async (record) => (record?.source === "auth-row"
      ? persistAuthRowRecord(record)
      : upsertPool(record));
  }

  const prior = pendingAuth.get(account.email);
  if (prior) return prior;
  const statsTarget = resolveRenewalStatsTarget(statsFile, statsStore, save);
  // Terminal death bookkeeping never blocks the renewal itself: a stats
  // write failure must not eat a valid new token or convert the upstream
  // answer into something else.
  const noteDead = (err) => {
    if (!isTerminalAuthError(err)) return;
    void markAccountDead(account.email, err.code || "account_deactivated", statsTarget).catch(() => {});
  };
  const noteAlive = () => {
    void clearAccountDead(account.email, statsTarget).catch(() => {});
  };
  // Serialize renewals to avoid a surge of simultaneous reauthorization
  // attempts or concurrent rotating refresh_token races.
  const task = authQueue.then(async () => {
    const rt = typeof account?.refreshToken === "string" ? account.refreshToken.trim() : "";
    if (rt) {
      try {
        const refreshed = await refreshOAuth({ refreshToken: rt, proxy });
        const verified = await verify(refreshed.accessToken, { expectedEmail: account.email });
        if (verified.accepted) {
          // Persist the upstream account id when a refresh surfaces one that the
          // stored record is missing (or that differs). Old / TXT-imported
          // accounts only ever get chatgptAccountId here, since it is not set
          // during their original import. Field name is camelCase to match the
          // rest of the JS domain model.
          const refreshedAccountId = typeof refreshed.accountId === "string" ? refreshed.accountId.trim() : "";
          const currentAccountId = typeof account?.chatgptAccountId === "string" ? account.chatgptAccountId.trim() : "";
          const record = {
            ...account,
            accessToken: refreshed.accessToken,
            refreshToken: refreshed.refreshToken || rt,
            ...(refreshed.idToken ? { idToken: refreshed.idToken } : {}),
            ...(refreshedAccountId && refreshedAccountId !== currentAccountId
              ? { chatgptAccountId: refreshedAccountId }
              : {}),
            updatedAt: new Date().toISOString(),
          };
          await save(record);
          recordRenewalPath(account.email, "refreshToken", true);
          noteAlive();
          void logPoolEvent({ event: "renewal", path: "refreshToken", slot: accountSlotTag(account.email), ok: true }).catch(() => {});
          return record;
        }
      } catch (err) {
        recordRenewalPath(account.email, "refreshToken", false);
        if (!account?.password && !account?.sessionCookie) {
          throw new Error("网页 OAuth 授权已过期或失效，请在 GPT Image Free 重新进行网页登录授权");
        }
      }
      if (!account?.password && !account?.sessionCookie) {
        throw new Error("网页 OAuth 刷新返回的 Token 未通过校验，请在 GPT Image Free 重新进行网页登录授权");
      }
    }

    // Priority 2: web session exchange. Cheaper than a password login and
    // touches nothing on auth.openai.com, so it is the preferred path for
    // TXT-imported accounts that captured a session cookie. The cookie and
    // the fresh token are written back in ONE upsert — never split.
    const cookie = typeof account?.sessionCookie === "string" ? account.sessionCookie.trim() : "";
    if (cookie && typeof sessionRefresh === "function" && !sessionPathBlocked(account.email)) {
      try {
        const exchanged = await sessionRefresh(account, { proxy });
        const verified = await verify(exchanged.accessToken, { expectedEmail: account.email });
        if (verified.accepted) {
          let meta = { source: "sso_relay", rotations: 0, failCount: 0 };
          try { meta = { ...meta, ...JSON.parse(account.sessionMeta || "{}") }; } catch {}
          const record = {
            ...account,
            accessToken: exchanged.accessToken,
            sessionCookie: exchanged.rotatedCookie,
            sessionCookieAt: new Date().toISOString(),
            sessionMeta: JSON.stringify({ ...meta, rotations: (meta.rotations || 0) + 1, failCount: 0 }),
            updatedAt: new Date().toISOString(),
          };
          await save(record);
          recordRenewalPath(account.email, "session", true);
          noteAlive();
          void logPoolEvent({ event: "renewal", path: "session", slot: accountSlotTag(account.email), ok: true, rotated: exchanged.cookieRotated === true }).catch(() => {});
          return record;
        }
        // The token exchanged but failed verification: fall through to the
        // password path rather than trusting a half-good credential.
        // However, the server may already have rotated the session cookie
        // (invalidating the old one server-side), so the rotated cookie is
        // persisted even though the token is rejected — the rotation is a
        // completed fact and the rotated cookie is the newest valid state.
        // Dropping it here would leave the vault with a dead cookie and the
        // session path would then 401 forever.
        if (typeof exchanged.rotatedCookie === "string" && exchanged.rotatedCookie
            && exchanged.rotatedCookie !== cookie) {
          try {
            const partial = {
              ...account,
              sessionCookie: exchanged.rotatedCookie,
              sessionCookieAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
            };
            await save(partial);
            account = partial;
          } catch {
            // A failed partial save is non-fatal: the password path below
            // still re-captures or preserves what it can.
          }
        }
        recordRenewalPath(account.email, "session", false);
      } catch (err) {
        recordRenewalPath(account.email, "session", false);
        // unauthorized means the cookie is dead — dropping it in the next
        // write happens implicitly when the password path re-captures (or
        // not). cf/network kinds are retryable and already back off inside
        // session-renewal's breaker; either way we degrade to the password
        // path now, which is the required transparent fallback.
        if (!(err instanceof SessionRenewalError)) throw err;
      }
    }

    if (!account?.password) {
      throw new Error("该账号为网页 OAuth 授权且缺少 refresh_token，请在 GPT Image Free 重新进行网页登录授权");
    }
    // Same standalone DSH HTTP path for initial login and token expiry/401.
    // No browser/GUI popup is started by automatic reauthentication.
    let tokens;
    try {
      ({ tokens } = await authenticate(account, proxy ? { proxy } : undefined));
    } catch (err) {
      // A terminal upstream answer (account deactivated / not found) marks
      // the account dead in stats so rotation, sweeps and probes stop
      // spending worker round-trips on it. The error is rethrown unchanged.
      noteDead(err);
      throw err;
    }
    const verified = await verify(tokens.access, { expectedEmail: account.email });
    if (!verified.accepted)
      throw new Error("HTTP 登录返回的 Platform Token 不能用于当前 Magpie 模型接口");
    const record = { ...account, accessToken: tokens.access, updatedAt: new Date().toISOString() };
    // The password login re-attempts the SSO relay: a fresh capture replaces
    // the dead cookie.  When the capture fails we decide by failure kind:
    // interaction/credential rejections mean the old cookie is server-side
    // dead, so the session fields are dropped (never retried forever);
    // transient failures (network blips, dependency issues, CF/5xx) say
    // nothing about the old cookie's validity, so it is preserved.
    if (typeof tokens.sessionCookie === "string" && tokens.sessionCookie) {
      record.sessionCookie = tokens.sessionCookie;
      record.sessionCookieAt = new Date().toISOString();
      record.sessionMeta = JSON.stringify({ source: "sso_relay", rotations: 0, failCount: 0 });
    } else if (sessionCaptureIsCredentialRejection(tokens.sessionCapture)) {
      delete record.sessionCookie;
      delete record.sessionCookieAt;
      delete record.sessionMeta;
      delete record.sessionUA;
    }
    await save(record);
    recordRenewalPath(account.email, "password", true);
    // A full password+TOTP login producing a verified token is the strongest
    // possible proof of life: revive unconditionally.
    noteAlive();
    void logPoolEvent({
      event: "renewal", path: "password", slot: accountSlotTag(account.email), ok: true,
      sessionCapture: typeof tokens.sessionCapture === "string" ? tokens.sessionCapture.slice(0, 40) : "",
    }).catch(() => {});
    return record;
  });
  authQueue = task.catch(() => {});
  pendingAuth.set(account.email, task);
  try { return await task; }
  finally { pendingAuth.delete(account.email); }
}

/**
 * Classify an SSO-relay capture failure tag (auth_worker `failed:<tag>`).
 * Credential/interaction rejections mean the server refused the relay — the
 * old session cookie (if any) is almost certainly dead, so dropping it is
 * correct.  Transient failures (network errors, missing local dependencies,
 * server 5xx, Cloudflare challenges) say nothing about cookie validity and
 * must NOT trigger deletion.  Unknown tags fail safe: transient (keep).
 */
export function sessionCaptureIsCredentialRejection(sessionCapture) {
  const tag = String(sessionCapture || "");
  if (!tag.startsWith("failed:")) return false;
  const reason = tag.slice("failed:".length);
  // SSO relay declined — auth server demanded a fresh interactive login.
  if (reason === "interaction_required") return true;
  // The relayed authorize itself was rejected with a client error.
  // 429 is rate limiting — transient, never a credential statement.
  if (/^http_4\d\d$/.test(reason) && reason !== "http_429") return true;
  // The password replay was rejected with a client error (401/403 = bad or
  // revoked credentials).  replay_5xx and CF challenges stay transient.
  if (/^replay_4\d\d$/.test(reason) && reason !== "replay_429") return true;
  return false;
}

async function candidate(account, { reauthenticate = renewAccount } = {}) {
  if (accessTokenState(account.accessToken).state === "unexpired_unverified")
    return account;
  return reauthenticate(account);
}

function mergeDiscoveredModels(models, token) {
  // A Web-only (Platform OAuth) account is answered by the Web endpoints, and
  // those know none of the slugs the Codex catalogue lists: gpt-6-luna,
  // gpt-5.6-luna and gpt-5.6-terra are there, but sending one to the Web
  // conversation endpoint runs gpt-6 instead (or, for gpt-6-luna, the default
  // model with the name echoed back). Listing them offered models that never
  // ran. The Codex catalogue is kept for tokens that really speak Codex.
  const webOnly = isWebOnlyToken(token);
  return {
    ...(webOnly ? buildWebTextModelCatalog(CODEX_BASE) : {}),
    ...(webOnly ? {} : (models || {})),
    ...buildImageModelCatalog(CODEX_BASE),
  };
}

export async function discoverPoolModels({
  read = listPool, readAuthRows = null, readVault = null, fetcher = fetch,
  reauthenticate = renewAccount, preferredSlot = "",
} = {}) {
  const accounts = await readPoolAccounts({ read, readAuthRows, readVault });
  if (!accounts.length) return {};
  // Scoped-first ordering: model discovery is driven by the magpie-selected
  // account, with the rest of the pool as failover in account-list order.
  const orderedAccounts = orderFailoverCandidates(accounts, { scopedSlot: preferredSlot });
  let fallbackWebOnly = false;
  for (const account of orderedAccounts) {
    if (accessTokenState(account.accessToken).state !== "unexpired_unverified")
      continue;
    const probe = await verifyAccessToken(account.accessToken, { fetcher });
    if (probe.accepted) return mergeDiscoveredModels(probe.models, account.accessToken);
    if (isWebOnlyToken(account.accessToken) && probe.status !== 401) {
      fallbackWebOnly = true;
    }
  }
  for (const account of orderedAccounts) {
    try {
      if (reauthenticate === renewAccount) {
        let models = null;
        let acceptedToken = "";
        await renewAccount(account, {
          verify: async (token, opts) => {
            const res = await verifyAccessToken(token, { ...opts, fetcher });
            if (res.accepted) {
              models = res.models;
              acceptedToken = token;
            }
            return res;
          },
        });
        if (models) return mergeDiscoveredModels(models, acceptedToken);
      } else {
        const renewed = await reauthenticate(account);
        if (renewed?.accessToken) {
          const probe = await verifyAccessToken(renewed.accessToken, { fetcher });
          if (probe.accepted) return mergeDiscoveredModels(probe.models, renewed.accessToken);
          if (isWebOnlyToken(renewed.accessToken) && probe.status !== 401) {
            fallbackWebOnly = true;
          }
        }
      }
    } catch {
      // Try the next pooled account before giving up on discovery.
    }
  }
  if (fallbackWebOnly) {
    return { ...buildWebTextModelCatalog(CODEX_BASE), ...buildImageModelCatalog(CODEX_BASE) };
  }
  return {};
}

function friendlyRefreshReason(err) {
  const message = String(err?.message || "");
  const known = /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|HTTP 登录|认证后端|不能用于当前 Magpie|停用/.test(message);
  return known ? sanitizeStatsMessage(message, 180) :
    "检测或刷新授权失败；请检查账号、TOTP、网络或代理";
}

function friendlyQuotaError(res) {
  const status = Number(res?.http_status || 502);
  const code = String(res?.error_code || "");
  if (status === 401 || code === "unauthorized") {
    return "网页鉴权 401（Token 无 chatgpt.com 网页权限或已失效）";
  }
  if (status === 403 || code === "forbidden") {
    return "Cloudflare / 网页端拒绝访问 (403)，请尝试配置或更换代理";
  }
  if (status === 504 || code === "worker_timeout" || code === "timeout") {
    return "查询生图额度超时，请检查网络或 HTTP(S) 代理";
  }
  if (code === "dependencies_missing" || code === "worker_start_failed") {
    return "Python 生图 Worker 环境不可用";
  }
  return sanitizeStatsMessage(res?.error) || "查询生图额度失败，请检查网络或代理";
}

export async function probeAccountImageQuota(account, {
  proxy = "",
  timezoneOffsetMin = -480,
  runWorker,
  reauthenticate = renewAccount,
  statsFile,
  statsStore,
  signal,
  forceProbe = false,
} = {}) {
  const targetStats = {
    ...(statsFile !== undefined ? { statsFile } : {}),
    ...(statsStore !== undefined ? { statsStore } : {}),
  };
  // Every probe outcome is written to the pool event log (slot tag, ok/quota
  // or error code — never emails/tokens), so a future "why didn't it refresh"
  // question is answerable from pool-events.jsonl instead of guesswork.
  const done = (result) => {
    const entry = {
      event: "quota_probe",
      slot: accountSlotTag(account?.email || ""),
      ok: result?.ok === true,
      errorCode: result?.errorCode || "",
    };
    if (result?.ok === true) {
      entry.quota = typeof result.imageQuota === "number" ? result.imageQuota : null;
      entry.rateLimited = result.rateLimited === true;
    }
    void logPoolEvent(entry).catch(() => {});
    return result;
  };
  if (!account || typeof account.email !== "string" || !account.email.includes("@")) {
    return {
      ok: false,
      imageQuota: null,
      restoreAt: null,
      hasImageLimit: null,
      planType: null,
      rateLimited: false,
      error: "账号记录无效",
      httpStatus: 400,
      errorCode: "invalid_account",
      renewed: false,
      account,
    };
  }

  // Terminally dead accounts are skipped outright: upstream already told us
  // the account no longer exists, so any further probe is pure cost plus
  // risk-control exposure. The one escape hatch is a manual GUI refresh,
  // which passes forceProbe — OpenAI occasionally un-deactivates accounts,
  // and a successful probe/renewal then clears the marker (recordQuotaCheck
  // success paths and renewAccount both revive).
  if (!forceProbe) {
    const deadStats = await readPoolStatsDetailed(targetStats).then((d) => d.stats).catch(() => null);
    if (deadStats && isAccountDead(account.email, deadStats)) {
      const rec = deadStats.accounts?.[accountSlotTag(account.email)];
      const reason = rec?.deadReason || "account_deactivated";
      const msg = "账号已被停用（" + reason + "），如需复核请点击检测/刷新";
      return done({
        ok: false,
        imageQuota: null,
        restoreAt: null,
        hasImageLimit: null,
        planType: null,
        rateLimited: false,
        error: msg,
        httpStatus: 403,
        errorCode: "account_dead",
        renewed: false,
        account,
        skippedDead: true,
      });
    }
  }

  // Death bookkeeping inside renewAccount (dead marking on terminal errors,
  // revival on success) must land in the same stats store the probe writes
  // to; injected reauthenticate fakes in tests receive the extra keys harmlessly.
  const renewalExtras = reauthenticate === renewAccount ? { ...targetStats } : {};
  let current = account;
  let renewed = false;
  if (accessTokenState(current?.accessToken).state !== "unexpired_unverified") {
    if (typeof reauthenticate === "function") {
      try {
        current = await reauthenticate(current, { proxy, ...renewalExtras });
        renewed = true;
      } catch (err) {
        const msg = friendlyRefreshReason(err);
        await recordQuotaCheck({ email: account.email, error: msg }, targetStats);
        return done({
          ok: false,
          imageQuota: null,
          restoreAt: null,
          hasImageLimit: null,
          planType: null,
          rateLimited: false,
          error: msg,
          httpStatus: 401,
          errorCode: "unauthorized",
          renewed: false,
          account,
        });
      }
    } else {
      const msg = "Token 已过期或缺失，需要重新授权";
      await recordQuotaCheck({ email: account.email, error: msg }, targetStats);
      return done({
        ok: false,
        imageQuota: null,
        restoreAt: null,
        hasImageLimit: null,
        planType: null,
        rateLimited: false,
        error: msg,
        httpStatus: 401,
        errorCode: "unauthorized",
        renewed: false,
        account,
      });
    }
  }

  let res = await checkWebImageQuota({
    accessToken: current.accessToken,
    proxy,
    timezoneOffsetMin,
    signal,
    ...(runWorker ? { runWorker } : {}),
  });

  if (res?.ok !== true && Number(res?.http_status) === 401 && typeof reauthenticate === "function") {
    try {
      const updated = await reauthenticate(current, { proxy, ...renewalExtras });
      if (updated?.accessToken) {
        current = updated;
        renewed = true;
        res = await checkWebImageQuota({
          accessToken: current.accessToken,
          proxy,
          timezoneOffsetMin,
          signal,
          ...(runWorker ? { runWorker } : {}),
        });
      }
    } catch (err) {
      const msg = friendlyRefreshReason(err);
      await recordQuotaCheck({ email: account.email, error: msg }, targetStats);
      return done({
        ok: false,
        imageQuota: null,
        restoreAt: null,
        hasImageLimit: null,
        planType: null,
        rateLimited: false,
        error: msg,
        httpStatus: 401,
        errorCode: "unauthorized",
        renewed,
        account: current,
      });
    }
  }

  if (res?.ok === true) {
    // The worker reports quota null when the plan carries no image_gen
    // allowance (unlimited/unknown plan). That is NOT 0: parking accounts
    // keys off quota === 0, and coercing null into 0 used to freeze every
    // unlimited account out of the pool forever. Only a real numeric 0
    // means the allowance is spent.
    const rawQuota = res.quota;
    const numeric = typeof rawQuota === "number" && Number.isFinite(rawQuota)
      ? Math.max(0, Math.trunc(rawQuota))
      : (rawQuota === null || rawQuota === undefined ? null : null);
    const imageQuota = numeric;
    const restoreAt = res.restore_at || null;
    const hasImageLimit = typeof res.has_image_limit === "boolean" ? res.has_image_limit : null;
    const planType = res.plan_type || null;
    await recordQuotaCheck({
      email: account.email,
      quota: imageQuota,
      restoreAt,
      hasImageLimit,
      planType,
    }, targetStats);
    return done({
      ok: true,
      imageQuota,
      restoreAt,
      hasImageLimit,
      planType,
      rateLimited: imageQuota === 0,
      error: null,
      httpStatus: 200,
      errorCode: "",
      renewed,
      account: current,
    });
  }


  if (Number(res?.http_status) === 429 || res?.error_code === "rate_limited") {
    const updatedStats = await recordQuotaCheck({
      email: account.email,
      rateLimited: true,
      retryAfter: res?.retry_after ?? null,
      restoreAt: res?.restore_at ?? null,
    }, targetStats);
    const slotRec = updatedStats?.accounts?.[accountSlotTag(account.email)];
    return done({
      ok: true,
      imageQuota: 0,
      restoreAt: slotRec?.limitedUntil || slotRec?.restoreAt || res?.restore_at || null,
      hasImageLimit: true,
      planType: slotRec?.planType || null,
      rateLimited: true,
      error: null,
      httpStatus: 429,
      errorCode: "rate_limited",
      renewed,
      account: current,
    });
  }

  const errMsg = friendlyQuotaError(res);
  await recordQuotaCheck({ email: account.email, error: errMsg }, targetStats);
  return done({
    ok: false,
    imageQuota: null,
    restoreAt: null,
    hasImageLimit: null,
    planType: null,
    rateLimited: false,
    error: errMsg,
    httpStatus: Number(res?.http_status || 502),
    errorCode: String(res?.error_code || "quota_check_failed"),
    renewed,
    account: current,
  });
}

export async function refreshPoolAccount(account, {
  fetcher = fetch, verify = verifyAccessToken, reauthenticate = renewAccount,
  proxy = "", forceRenew = false,
  includeQuota = false, quotaOnly = false, timezoneOffsetMin = -480,
  runWorker, statsFile, statsStore, signal,
  forceProbe = false,
} = {}) {
  if (!account || typeof account.email !== "string")
    return { ok: false, status: "failed", renewed: false, reason: "账号记录无效" };

  const refreshRenewalExtras = reauthenticate === renewAccount
    ? {
        ...(statsStore !== undefined ? { statsStore } : {}),
        ...(statsFile !== undefined ? { statsFile } : {}),
      }
    : {};

  if (!includeQuota && !quotaOnly) {
    try {
      if (!forceRenew && accessTokenState(account.accessToken).state === "unexpired_unverified") {
        const probe = await verify(account.accessToken, { fetcher, expectedEmail: account.email });
        if (probe.accepted) {
          return {
            ok: true,
            status: "valid",
            renewed: false,
            tokenState: "unexpired_unverified",
            modelCount: Object.keys(probe.models || {}).length,
          };
        }
      }
      const updated = await reauthenticate(account, { proxy, ...refreshRenewalExtras });
      return {
        ok: true,
        status: "renewed",
        renewed: true,
        tokenState: accessTokenState(updated?.accessToken || "").state,
      };
    } catch (err) {
      return { ok: false, status: "failed", renewed: false, reason: friendlyRefreshReason(err) };
    }
  }

  const resolvedStats = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (verify === verifyAccessToken && reauthenticate === renewAccount
      ? { statsFile: defaultStatsFile() }
      : { statsFile: null });

  if (quotaOnly) {
    let targetAccount = account;
    let forcedRenew = false;
    try {
      if (forceRenew && typeof reauthenticate === "function") {
        targetAccount = await reauthenticate(account, { proxy, ...refreshRenewalExtras });
        forcedRenew = true;
      }
      const quotaProbe = await probeAccountImageQuota(targetAccount, {
        proxy,
        timezoneOffsetMin,
        runWorker,
        reauthenticate,
        forceProbe,
        ...resolvedStats,
        signal,
      });
      const wasRenewed = forcedRenew || quotaProbe.renewed;
      const tokenState = accessTokenState(quotaProbe.account?.accessToken || targetAccount?.accessToken || "").state;
      if (quotaProbe.ok) {
        return {
          ok: true,
          status: wasRenewed ? "renewed" : "valid",
          renewed: wasRenewed,
          tokenState,
          quotaOk: true,
          imageQuota: quotaProbe.imageQuota,
          quotaResetAt: quotaProbe.restoreAt,
          hasImageLimit: quotaProbe.hasImageLimit,
          planType: quotaProbe.planType,
          quotaError: null,
        };
      }
      return {
        ok: false,
        status: "failed",
        renewed: wasRenewed,
        tokenState,
        reason: quotaProbe.error || "生图额度查询失败",
        quotaOk: false,
        imageQuota: null,
        quotaResetAt: null,
        hasImageLimit: null,
        planType: null,
        quotaError: quotaProbe.error || "生图额度查询失败",
      };
    } catch (err) {
      return {
        ok: false,
        status: "failed",
        renewed: false,
        reason: friendlyRefreshReason(err),
        quotaOk: false,
        quotaError: friendlyRefreshReason(err),
      };
    }
  }

  let baseResult;
  let currentAccount = account;
  try {
    let acceptedLive = false;
    if (!forceRenew && accessTokenState(account.accessToken).state === "unexpired_unverified") {
      const probe = await verify(account.accessToken, { fetcher, expectedEmail: account.email });
      if (probe.accepted) {
        acceptedLive = true;
        baseResult = {
          ok: true,
          status: "valid",
          renewed: false,
          tokenState: "unexpired_unverified",
          modelCount: Object.keys(probe.models || {}).length,
        };
      }
    }
    if (!acceptedLive) {
      currentAccount = await reauthenticate(account, { proxy, ...refreshRenewalExtras });
      baseResult = {
        ok: true,
        status: "renewed",
        renewed: true,
        tokenState: accessTokenState(currentAccount?.accessToken || "").state,
      };
    }
  } catch (err) {
    return { ok: false, status: "failed", renewed: false, reason: friendlyRefreshReason(err) };
  }

  const quotaProbe = await probeAccountImageQuota(currentAccount, {
    proxy,
    timezoneOffsetMin,
    runWorker,
    reauthenticate,
    forceProbe,
    ...resolvedStats,
    signal,
  });
  return {
    ...baseResult,
    renewed: Boolean(baseResult.renewed || quotaProbe.renewed),
    status: quotaProbe.renewed ? "renewed" : baseResult.status,
    tokenState: accessTokenState(quotaProbe.account?.accessToken || currentAccount?.accessToken || "").state,
    quotaOk: quotaProbe.ok,
    imageQuota: quotaProbe.imageQuota,
    quotaResetAt: quotaProbe.restoreAt,
    hasImageLimit: quotaProbe.hasImageLimit,
    planType: quotaProbe.planType,
    quotaError: quotaProbe.error || null,
  };
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

// imageErrorResponse is an image failure as magpie reads one. A used-up
// allowance says when it comes back — resets_at / resets_in_seconds, the shape
// gateway/resetsIn parses (ChatGPT's own refusal) — and carries Retry-After,
// so magpie rests the account until then instead of asking it again in a
// minute. Without them an exhausted pool looked like a 5xx.
function imageErrorResponse(err) {
  const error = {
    message: err.message,
    type: err.status === 400 ? "invalid_request_error" : "server_error",
    ...(err.code ? { code: err.code } : {}),
  };
  const headers = { "content-type": "application/json" };
  // null means "upstream never said": Number(null) is 0 and would silently
  // strip the reset info, so guard the conversion on a real value.
  const wait = err.retryAfter === null || err.retryAfter === undefined
    ? NaN
    : Math.floor(Number(err.retryAfter));
  if (err.status === 429 && Number.isFinite(wait) && wait > 0) {
    const secs = Math.min(wait, 8 * 86400);
    error.type = "usage_limit_reached";
    error.resets_in_seconds = secs;
    error.resets_at = Math.floor(Date.now() / 1000) + secs;
    headers["retry-after"] = String(secs);
  }
  return new Response(JSON.stringify({ error }), { status: err.status, headers });
}

function handleChatProbe(rawBody) {
  let model = "";
  try {
    const text = rawBody instanceof Uint8Array ? Buffer.from(rawBody).toString("utf8") :
      rawBody instanceof ArrayBuffer ? Buffer.from(rawBody).toString("utf8") :
      String(rawBody || "");
    const parsed = text ? JSON.parse(text) : {};
    model = String(parsed?.model || "").trim();
  } catch {}
  if (isImageModelId(model)) {
    return jsonResponse({
      error: {
        message: "This image model does not support /v1/chat/completions; use /v1/images/generations or /v1/images/edits instead.",
        type: "invalid_request_error",
      },
    }, 400);
  }
  return jsonResponse({
    error: {
      message: "Codex models on this provider require /v1/responses instead of /v1/chat/completions.",
      type: "invalid_request_error",
    },
  }, 400);
}

export async function poolFetch(input, init, {
  read = listPool, readAuthRows = null, readVault = null, fetcher = fetch,
  reauthenticate = renewAccount, preferredSlot = "",
  runWorker, webTextRunner, proxy = "", statsFile, statsStore,
} = {}) {
  let dest;
  try { dest = new URL(String(input)); }
  catch { throw new Error("Invalid Magpie request URL"); }
  if (dest.origin !== "https://chatgpt.com" || dest.username || dest.password || dest.hash)
    throw new Error("GPTFree plugin only forwards Codex /responses and /images endpoints");

  if (dest.pathname === "/backend-api/codex/chat/completions") {
    return handleChatProbe(init?.body);
  }

  if (dest.pathname === "/backend-api/codex/images/generations" ||
      dest.pathname === "/backend-api/codex/images/edits") {
    let parsedReq;
    try {
      // Resolve the configurable image cap (env > settings file > default 4).
      // A settings/env failure must not break image requests: fall back to 4.
      const maxN = await resolveImageMaxN().catch(() => 4);
      parsedReq = await parseImageRequest(dest.pathname, init?.body, init?.headers, { maxN });
    } catch (err) {
      if (err instanceof ImageHttpError) return imageErrorResponse(err);
      return jsonResponse({ error: { message: "Invalid image request", type: "invalid_request_error" } }, 400);
    }

    const accounts = await readPoolAccounts({ read, readAuthRows, readVault });
    if (!accounts.length) {
      return jsonResponse({ error: { message: "GPTFree pool is empty; import accounts first" } }, 503);
    }

    const resolvedStats = (statsFile !== undefined || statsStore !== undefined)
      ? {
          ...(statsFile !== undefined ? { statsFile } : {}),
          ...(statsStore !== undefined ? { statsStore } : {}),
        }
      : (read === listPool ? { statsFile: defaultStatsFile() } : { statsFile: null });

    // Never swallow a stats failure silently: with no stats, every rate-limit
    // protection in applyRotationStrategy is bypassed and a 0-quota account
    // is eligible for the sticky pin again. Corruption never throws (the GUI
    // shares this reader and must not crash), so detect the flag explicitly
    // and treat corrupted stats as absent — logging both the warning and the
    // stats_read_failed event so the log shows why the pool went blind.
    const detailed = await readPoolStatsDetailed(resolvedStats).catch((statsErr) => ({
      stats: null,
      corrupted: true,
      error: sanitizeStatsMessage(statsErr?.message || statsErr || "unknown", 120),
    }));
    let stats = detailed?.stats ?? null;
    if (detailed?.corrupted) {
      console.warn(
        "[gptfree] pool-stats corrupted or unreadable; rate-limit protection disabled for this request:",
        detailed.error || "unknown",
      );
      void logPoolEvent({
        event: "stats_read_failed",
        error: detailed.error || "unknown",
      }).catch(() => {});
      stats = null;
    }
    if (!stats) {
      await logPoolEvent({ event: "rotation_unprotected", reason: "stats_null" }).catch(() => {});
    }
    // 可用性过滤 + 固定顺序 failover（轮换已删除）：scoped slot 优先，
    // 其余按 poolSlot（邮箱哈希）排序——稳定但任意，与用户拖拽顺序无关
    // （authCopy 的行序/键序对插件不可见拖拽态）；dead / quota=0 / 429 冷却 / auth-row
    // token 过期的账号被过滤。额度感知是 magpie 原生路由的职责。
    const candidates = orderFailoverCandidates(accounts, { scopedSlot: preferredSlot });
    const deadFiltered = stats
      ? candidates.filter((acc) => typeof acc?.email !== "string" || !isAccountDead(acc.email, stats))
      : candidates;
    const limitedSet = new Set(
      stats ? deadFiltered.filter((acc) => isAccountRateLimited(acc?.email || "", stats)) : [],
    );
    const ordered = deadFiltered.filter((acc) => !limitedSet.has(acc));
    const rateLimitedAccounts = [...limitedSet];
    // A pool whose every account is dead ends up with an empty order even
    // though credentials exist. Answer plainly rather than the generic
    // pool-empty shape: these accounts exist but will not recover on their
    // own — re-importing the same email is the re-verification path.
    if (accounts.length > 0 && ordered.length === 0 && stats && !rateLimitedAccounts.length) {
      await logPoolEvent({ event: "pool_all_dead", pooled: accounts.length }).catch(() => {});
      return jsonResponse({
        error: {
          message: "GPT Image Free 内所有账号已被上游停用（terminal）；请重新导入账号或移除后导入新账号",
          type: "server_error",
          code: "accounts_deactivated",
        },
      }, 503);
    }
    if (!ordered.length && rateLimitedAccounts.length) {
      // Every remaining account is quota-spent: fall through to the
      // fully-limited short-circuit below by treating the limited set as the
      // effective order for the reset-time computation.
    }

    // Short-circuit a fully-parked pool: when every account's known quota is
    // zero, each upstream attempt can only produce one more 429. The cost of
    // asking anyway is real (each try burns a full worker round-trip) and the
    // answer is already known, so fail fast with the same 429 shape the
    // per-account path would have produced — including Retry-After when any
    // parked account recorded a reset time. Accounts whose quota is null
    // (never probed, or unlimited plan) are NOT limited, so one unknown
    // account is enough to keep the generation path open.
    if (stats && candidates.length > 0 && !ordered.length && rateLimitedAccounts.length) {
      const nowMs = Date.now();
      let earliestMs = Infinity;
      for (const acc of rateLimitedAccounts) {
        const entry = stats.accounts?.[accountSlotTag(acc?.email || "")];
        for (const iso of [entry?.restoreAt, entry?.limitedUntil]) {
          const ms = iso ? Date.parse(iso) : NaN;
          if (Number.isFinite(ms) && ms > nowMs && ms < earliestMs) earliestMs = ms;
        }
      }
      const hasReset = Number.isFinite(earliestMs);
      const retryAfterSec = hasReset
        ? Math.max(1, Math.ceil((earliestMs - nowMs) / 1000))
        : null;
      let message = "所有 GPTFree 账号的生图额度已用完";
      if (hasReset) {
        const hours = retryAfterSec / 3600;
        // Round up to a tenth of an hour so "0.0 小时" never appears.
        const shown = Math.max(0.1, Math.ceil(hours * 10) / 10);
        message += `，约 ${shown} 小时后恢复`;
      }
      await logPoolEvent({
        event: "pool_fully_limited",
        pooled: rateLimitedAccounts.length,
        retryAfter: retryAfterSec,
      }).catch(() => {});
      return imageErrorResponse(
        new ImageHttpError(429, message, "rate_limited", retryAfterSec),
      );
    }

    try {
      const result = await executeWebImageGeneration({
        accounts: ordered,
        request: parsedReq,
        signal: init?.signal,
        reauthenticate: failoverReauthenticate(reauthenticate),
        ...(runWorker ? { runWorker } : {}),
        proxy,
        onAccountResult: async (evt) => {
          // One structured line per account attempt, so a future "which account
          // and why" question is answerable from the plugin's own log instead
          // of being reverse-engineered from Magpie's usage ledger.
          await logPoolEvent({
            event: "image_call",
            slot: accountSlotTag(evt.account?.email || ""),
            ok: evt.success === true,
            status: evt.httpStatus ?? null,
            code: evt.errorCode || "",
            rateLimited: evt.rateLimited === true,
            retryAfter: evt.retryAfter ?? null,
            pooled: candidates.length,
            tried: ordered.length,
          });
          if (!resolvedStats.statsStore && !resolvedStats.statsFile) return;
          return recordImageCall({
            email: evt.account?.email,
            success: evt.success === true,
            count: evt.count || 1,
            rateLimited: evt.rateLimited === true,
            retryAfter: evt.retryAfter ?? null,
            error: evt.errorCode || "",
          }, resolvedStats);
        },
      });
      return jsonResponse(result, 200);
    } catch (err) {
      if (err?.name === "AbortError") throw err;
      if (err instanceof ImageHttpError) return imageErrorResponse(err);
      return jsonResponse({ error: { message: "Image generation failed", type: "server_error" } }, 503);
    }
  }

  if (dest.pathname !== "/backend-api/codex/responses")
    throw new Error("GPTFree plugin only forwards Codex /responses and /images endpoints");
  let rawParsed;
  try {
    rawParsed = JSON.parse(String(init?.body || "{}"));
    if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
      throw new Error("invalid body");
    }
  } catch {
    return new Response('{"error":{"message":"Invalid Responses request"}}', {
      status: 400, headers: { "content-type": "application/json" },
    });
  }
  const accounts = await readPoolAccounts({ read, readAuthRows, readVault });
  if (!accounts.length) return new Response('{"error":{"message":"GPTFree pool is empty; import accounts first"}}', {
    status: 503, headers: { "content-type": "application/json" },
  });
  // Codex/text path: scoped slot first, then magpie account order; auth-row
  // accounts with expired tokens are already dropped by the ordering helper.
  const ordered = orderFailoverCandidates(accounts, { scopedSlot: preferredSlot });
  const failoverReauth = failoverReauthenticate(reauthenticate);
  const webTextAccounts = ordered.filter((a) => isWebOnlyToken(a?.accessToken));

  if (typeof webTextRunner === "function") {
    return executeWebTextGeneration(
      init?.body,
      webTextAccounts.length ? webTextAccounts : ordered,
      { reauthenticate: failoverReauth, signal: init?.signal, worker: webTextRunner, proxy },
    );
  }

  const codexAccounts = ordered.filter((a) => !isWebOnlyToken(a?.accessToken));
  if (!codexAccounts.length) {
    return executeWebTextGeneration(init?.body, ordered, {
      reauthenticate: failoverReauth,
      signal: init?.signal,
      proxy,
    });
  }

  let body;
  try { body = prepareCodexBody(init?.body); }
  catch { return new Response('{"error":{"message":"Invalid Responses request"}}', { status: 400, headers: { "content-type": "application/json" } }); }

  for (let idx = 0; idx < codexAccounts.length; idx++) {
    const original = codexAccounts[idx];
    let account;
    try { account = await candidate(original, { reauthenticate: failoverReauth }); }
    catch { continue; }
    if (isWebOnlyToken(account.accessToken)) {
      return executeWebTextGeneration(
        init?.body,
        [account, ...codexAccounts.slice(idx + 1), ...webTextAccounts],
        { reauthenticate: failoverReauth, signal: init?.signal, proxy },
      );
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      const headers = upstreamHeaders(account.accessToken, getAccountID(account.accessToken), true);
      const key = rawParsed?.prompt_cache_key;
      if (typeof key === "string" && key.length < 256) {
        headers.set("session-id", key);
        headers.set("thread-id", key);
      }
      let r;
      try {
        r = await fetcher(CODEX_BASE + "/responses", {
          method: "POST", body, headers, redirect: "error", signal: init?.signal,
        });
      } catch { break; }
      if (r.ok) return r;
      if (r.status === 401 && attempt === 0) {
        try {
          account = await failoverReauth(account);
          if (isWebOnlyToken(account.accessToken)) {
            return executeWebTextGeneration(
              init?.body,
              [account, ...codexAccounts.slice(idx + 1), ...webTextAccounts],
              { reauthenticate: failoverReauth, signal: init?.signal, proxy },
            );
          }
          continue;
        }
        catch { break; }
      }
      if (![401, 429, 500, 502, 503, 504].includes(r.status)) return r;
      break;
    }
  }
  if (webTextAccounts.length) {
    return executeWebTextGeneration(init?.body, webTextAccounts, {
      reauthenticate: failoverReauth,
      signal: init?.signal,
      proxy,
    });
  }
  return new Response('{"error":{"message":"所有 GPT Image Free 账号均不可用；请检查后台 HTTP 登录、目标模型授权及账号权限。"}}', {
    status: 503, headers: { "content-type": "application/json" },
  });
}

/**
 * Persist one renewed auth-row account into plugin-auth.json under the
 * host's lock. The row is located by its slot tag (metadata.poolSlot),
 * which never changes for an account; the merge happens against the row
 * as it is on disk at lock time, so fields magpie itself wrote meanwhile
 * (a usage read, another scope's renewal) survive. A row that vanished
 * mid-flight — the user removed the account — is left gone.
 *
 * Never throws: the renewal is already usable in memory for this request,
 * and the usage hook will retry persistence in-scope within 30s.
 *
 * @returns {Promise<{updated: boolean, total: number}>}
 */
async function persistAuthRowRecord(record) {
  try {
    const path = authFilePath();
    const slot = typeof record?.poolSlot === "string" ? record.poolSlot : "";
    if (!path || !slot) {
      return { updated: false, total: 0 };
    }
    const changed = await changeAuthFile(path, (all) => {
      const key = Object.keys(all).find((k) =>
        isPoolAuthRow(k) && all[k]?.metadata?.poolSlot === slot);
      if (!key) return false;
      all[key] = buildRowWriteback(all[key], record);
      return true;
    });
    return { updated: changed === true, total: changed === true ? 1 : 0 };
  } catch {
    return { updated: false, total: 0 };
  }
}
