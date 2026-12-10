/**
 * magpie native `auth.import` implementation for the GPT Image Free.
 *
 * magpie hands the hook the picked files' texts (`auth.import(texts, {signal})`)
 * and turns every `{type:"success"}` in the returned array into one account
 * row of its own (internal/plugin/host.js importFiles). The hook's contract:
 *
 *  - at most 100 accounts per batch (the host slices harder, but failing
 *    fast with a readable error beats silent truncation);
 *  - one failure never blocks the rest of the batch — every account gets its
 *    own success/failed entry;
 *  - the batch deliberately ignores the host's abort signal: it fires on
 *    browser disconnect (frontend timeout), not on a conscious cancel, and
 *    since every verified account is written to plugin-auth.json the moment
 *    it is proven (saveRowEarly) plus journaled to
 *    gptfree-import-journal.jsonl, finishing the batch in the background is
 *    strictly better than stranding the unverified half.
 *
 * 凭证存储（原生化的核心）：成功条目返回 oauth 型结果 ——
 * `{type:"success", refresh, access, expires, password, totp,
 *   sessionCookie?, sessionCookieAt?, sessionMeta?, metadata}`。
 * magpie 的 save()（host.js:2755-2757）对 oauth 型保留 refresh/access/
 * expires 之外的全部自定义字段（...extra），所以凭证随账号行落盘，
 * 「移除」即真删。TXT 导入没有 refresh_token，refresh 为空串 —
 * 空串 refresh 不会触发 magpie 的自动续期（host.js:2992 要求插件定义
 * auth.refresh 函数才会续期，本插件不定义）。网页 OAuth 授权走
 * provider-native-signin，refresh 是真实 refresh_token。
 *
 * 本模块不再写 vault：CLI（bin/import.mjs → lib/importer.mjs）是唯一的
 * vault 写入路径，面向无头服务器的高级/备用用法。
 */
import { accessClaims, parseAccounts, safeAccountName, validateProxyUrl } from "./credentials.mjs";
import { loginHTTPAccount } from "./dsh-http-auth.mjs";
import { probeAccountImageQuota, verifyAccessToken } from "./codex-pool.mjs";
import { trackImport } from "./importer.mjs";
import {
  accountSlotTag, formatAccountSlotLabel,
} from "./pool-connection.mjs";
import { resolvePoolProxy } from "./pool-settings.mjs";
import { clearAccountDead, clearRenewalFailures, defaultStatsFile } from "./pool-stats.mjs";
import { changeAuthFile } from "./auth-file-write.mjs";
import { authFilePath } from "./auth-file-read.mjs";
import { journalStart, journalWrite } from "./import-journal.mjs";
import { POOL_PROVIDER } from "./pool-connection.mjs";

const IMPORT_MOST = 100;

function sanitizeReason(err) {
  const message = String(err?.message || err || "");
  const known = /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|HTTP 登录|认证后端|停用|已取消|格式/.test(message);
  return (known ? message : "后台 HTTP 授权失败；请检查账号、TOTP、网络或代理").slice(0, 180);
}

/**
 * JWT exp（秒）→ ms；无法解析时为 0（永不触发 magpie 续期 —
 * 反正 magpie 不会续期没有 auth.refresh 钩子的账号）。
 */
function expiresMsOf(token) {
  const expSec = Number(accessClaims(token)?.exp);
  return Number.isFinite(expSec) && expSec > 0 ? expSec * 1000 : 0;
}

/**
 * 领域账号（含凭证）→ oauth 型 auth.import 成功结果。magpie save() 会把
 * 除 type/provider/refresh/access/expires 外的全部字段作为 ...extra 落盘。
 */
export function buildAuthRowResult(record) {
  const label = formatAccountSlotLabel(record.email);
  const slotTag = accountSlotTag(record.email);
  const result = {
    type: "success",
    refresh: typeof record.refreshToken === "string" ? record.refreshToken : "",
    access: record.accessToken,
    expires: expiresMsOf(record.accessToken),
    password: typeof record.password === "string" ? record.password : "",
    totp: typeof record.totp === "string" ? record.totp : "",
    email: record.email,
    metadata: { email: label, poolSlot: slotTag },
  };
  for (const k of ["sessionCookie", "sessionCookieAt", "sessionUA", "sessionMeta",
    "idToken", "authType", "kind", "planType"]) {
    if (typeof record[k] === "string" && record[k]) result[k] = record[k];
  }
  return result;
}

/**
 * One account end-to-end: token reuse when the line carries a live one,
 * else the DSH HTTP login; upstream model verification before admission;
 * SSO-relay session capture rides along when it happened.
 *
 * Both admission proofs (a verified reused token, a verified fresh login)
 * are the strongest possible proof of life, so a previously dead-marked
 * account is revived here — same semantics as renewAccount's noteAlive.
 * Without this the deadAt marker survived a successful re-import and the
 * account stayed locked out of usage/probe/failover forever.
 *
 * @returns {{record:object|null, reason:string}} record null on failure.
 */
export async function importOneAccount(account, {
  signal,
  proxy = "",
  login = loginHTTPAccount,
  verifyToken = verifyAccessToken,
  statsFile,
  statsStore,
} = {}) {
  const statsTarget = statsStore ? { statsStore }
    : typeof statsFile === "string" ? { statsFile }
    : statsFile === false || statsFile === null ? { statsFile: null }
    : { statsFile: defaultStatsFile() };
  // Cheap no-op for accounts that were never marked dead; never blocks the
  // import itself — a stats write failure must not eat a verified account.
  // Re-importing is the explicit user action that also resets the renewal
  // failure backoff / stop threshold: fresh credentials deserve fresh tries.
  const noteAlive = () => {
    void clearAccountDead(account.email, statsTarget).catch(() => {});
    void clearRenewalFailures(account.email, statsTarget).catch(() => {});
  };
  if (account.kind === "access_token" && account.tokenState === "unexpired_unverified") {
    const probe = await verifyToken(account.accessToken, { expectedEmail: account.email, signal });
    if (probe.accepted) {
      noteAlive();
      return {
        record: {
          email: account.email, password: account.password,
          totp: account.totp, accessToken: account.accessToken,
        },
        reason: "",
      };
    }
  }
  const { tokens } = await login(account, { signal, proxy });
  const probe = await verifyToken(tokens.access, { expectedEmail: account.email, signal });
  if (!probe.accepted) {
    throw new Error("DSH HTTP 登录成功，但 Platform Token 未通过 Magpie 模型访问验证");
  }
  const record = {
    email: account.email, password: account.password,
    totp: account.totp, accessToken: tokens.access,
  };
  if (typeof tokens.sessionCookie === "string" && tokens.sessionCookie) {
    record.sessionCookie = tokens.sessionCookie;
    record.sessionCookieAt = new Date().toISOString();
    record.sessionMeta = JSON.stringify({ source: "sso_relay", rotations: 0, failCount: 0 });
  }
  noteAlive();
  return { record, reason: "" };
}

/**
 * magpie's native file-import hook.
 *
 * @param {string[]} texts raw file contents the user picked or pasted.
 * @returns {Promise<Array>} one entry per account line, in input order.
 */
/**
 * Incremental save: write one verified account into plugin-auth.json the
 * moment it is proven, instead of relying on the host's batch-end save.
 *
 * Why: host.js importFiles awaits the whole import hook before saving the
 * first row. A slow batch (each DSH login takes tens of seconds) that is
 * cancelled or killed partway through used to lose EVERY account — even the
 * ones already verified. Rows saved here are simply re-saved by the host at
 * the end (save() overwrites the same key), so the end-of-batch pass is
 * idempotent, and a mid-batch abort keeps everything up to the failure.
 *
 * Key choice mirrors the host's own freshKey/signInKey logic: the bare
 * provider key first, then provider#suffix. A same-slot row already on disk
 * is updated in place (re-import of an existing account) rather than
 * duplicated under a fresh key.
 *
 * Never throws — worst case the host's batch-end save still lands the row.
 */
async function saveRowEarly(result) {
  try {
    if (!result || result.type !== "success") return;
    const path = authFilePath();
    const slot = result?.metadata?.poolSlot;
    if (!path || !slot) return;
    const { type: _t, ...row } = result;
    row.type = "oauth";
    await changeAuthFile(path, (all) => {
      // prefer the row already holding this account (re-import)
      let key = Object.keys(all).find((k) =>
        k.startsWith(POOL_PROVIDER) && all[k]?.metadata?.poolSlot === slot);
      if (!key) {
        key = POOL_PROVIDER in all ? `${POOL_PROVIDER}#${Math.random().toString(36).slice(2, 8)}` : POOL_PROVIDER;
      }
      all[key] = row;
      return true;
    });
  } catch {
    // the host's end-of-batch save is the fallback; nothing to report here
  }
}

export async function importAccountTexts(texts, {
  signal,
  proxy = "",
  login = loginHTTPAccount,
  verifyToken = verifyAccessToken,
  checkQuota = undefined,
  statsFile,
  statsStore,
  syncPool = null,
  resolveProxy = resolvePoolProxy,
} = {}) {
  return trackImport((async () => {
    const files = (Array.isArray(texts) ? texts : []).filter((t) => typeof t === "string" && t.trim());
    // One merged account list across files, input order preserved; parse
    // errors are reported per-line as failed entries rather than aborting
    // the whole batch — magpie shows every line as its own row.
    const accounts = [];
    const failures = [];
    let duplicates = 0;
    let truncated = false;
    for (const text of files) {
      let parsed;
      try {
        parsed = parseAccounts(text);
      } catch (err) {
        if (/单次最多导入/.test(String(err?.message || ""))) {
          // The parser throws when a file goes past the shared 100-account
          // cap — but it has already VALIDATED the first 100 lines. magpie's
          // own IMPORT_MOST slice would drop the rest anyway, so keep the
          // valid prefix by re-parsing its first 100 account lines and mark
          // the batch truncated rather than failing the whole file.
          const prefix = String(text).split(/\r?\n/)
            .filter((l) => l.trim() && !l.trim().startsWith("#") && !l.trim().startsWith("//"))
            .slice(0, IMPORT_MOST).join("\n");
          try {
            parsed = parseAccounts(prefix);
            truncated = true;
          } catch {
            failures.push({ user: "", error: sanitizeReason(err) });
            continue;
          }
        } else {
          // A file-level failure (size limit) fails every line of that file as
          // one entry rather than losing the reason entirely.
          failures.push({ user: "", error: sanitizeReason(err) });
          continue;
        }
      }
      for (const bad of parsed.errors) {
        failures.push({ user: "", error: `第 ${bad.line} 行：${String(bad.reason).slice(0, 120)}` });
      }
      duplicates += parsed.duplicates;
      for (const account of parsed.accounts) {
        if (accounts.length >= IMPORT_MOST) { truncated = true; break; }
        accounts.push(account);
      }
      if (truncated) break;
    }

    const safeProxy = validateProxyUrl(proxy).proxy ?? "";
    const probeQueue = [];
    const productionLogin = login === loginHTTPAccount && verifyToken === verifyAccessToken;

    // Bounded parallelism: each DSH login is tens of seconds of mostly idle
    // waiting (worker round-trips, SSO relay), so strictly sequential import
    // blew past every patient timeout at a handful of accounts. Three lanes
    // keep the batch inside a couple of minutes for a dozen accounts while
    // staying well under the upstream's risk-control radar — logins from one
    // IP in lockstep are what rate limits look like. Results keep input
    // order regardless of completion order.
    //
    // The batch deliberately DETACHES from the host's abort signal: that
    // signal fires when the browser closes the request (frontend timeout),
    // not when the user consciously cancels — and aborting mid-batch is pure
    // loss: verified accounts were already written row-by-row, so stopping
    // only strands the unverified ones. Running to completion costs at most
    // a few wasted logins; the outcomes all land in the auth file and the
    // journal regardless of whether anybody is still listening. One batch
    // at a time is already enforced by the host serializing import calls.
    const journal = journalStart(accounts.length);
    journalWrite({ kind: "start", batch: journal.batch, total: accounts.length });
    const CONCURRENCY = 3;
    const outcomes = new Array(accounts.length);
    let cursor = 0;
    const worker = async () => {
      for (;;) {
        const idx = cursor++;
        if (idx >= accounts.length) return;
        const account = accounts[idx];
        try {
          const { record } = await importOneAccount(account, {
            proxy: safeProxy, login, verifyToken,
            ...(statsFile !== undefined ? { statsFile } : {}),
            ...(statsStore !== undefined ? { statsStore } : {}),
          });
          const result = buildAuthRowResult(record);
          // Incremental save before the result is even queued: a cancelled
          // batch still keeps every account verified so far.
          await saveRowEarly(result);
          outcomes[idx] = { ok: true, result, record };
          journalWrite({ kind: "ok", batch: journal.batch, user: safeAccountName(account.email) });
        } catch (err) {
          const error = sanitizeReason(err);
          outcomes[idx] = { ok: false, error };
          journalWrite({ kind: "fail", batch: journal.batch, user: safeAccountName(account.email), error });
        }
      }
    };
    await Promise.all(
      Array.from({ length: Math.min(CONCURRENCY, accounts.length) }, () => worker()),
    );
    const results = [];
    journalWrite({
      kind: "end", batch: journal.batch,
      ok: outcomes.filter((o) => o?.ok).length,
      failed: outcomes.filter((o) => o && !o.ok).length,
    });
    for (let i = 0; i < accounts.length; i++) {
      const out = outcomes[i];
      if (!out) {
        // unreachable while the batch runs detached — kept as a guard so a
        // future cancellation path still reports every line
        results.push({ type: "failed", user: safeAccountName(accounts[i].email), error: "导入未执行" });
        continue;
      }
      if (out.ok) {
        results.push(out.result);
        if (out.record) probeQueue.push(out.record);
      } else {
        results.push({ type: "failed", user: safeAccountName(accounts[i].email), error: out.error });
      }
    }
    for (const bad of failures) {
      results.push({ type: "failed", user: bad.user || "格式错误行", error: bad.error });
    }
    if (truncated) {
      results.push({ type: "failed", user: "", error: `单次最多导入 ${IMPORT_MOST} 个账号；其余已跳过，请分批导入` });
    } else if (duplicates > 0) {
      results.push({ type: "failed", user: "", error: `${duplicates} 行与前面的账号重复，已自动跳过` });
    }

    if (typeof syncPool === "function") {
      try { await syncPool(); } catch {}
    }

    // Quota probes after the batch, detached: the import result must not
    // wait on chatgpt.com image-quota checks. They reuse the same proxy the
    // rest of the pool resolves at runtime. Freshly imported tokens are
    // unexpired by construction, so no reauthentication is needed here.
    const quotaProbe = checkQuota !== undefined ? checkQuota
      : (productionLogin ? probeAccountImageQuota : null);
    if (quotaProbe && probeQueue.length) {
      const target = (statsFile !== undefined || statsStore !== undefined)
        ? {
            ...(statsFile !== undefined ? { statsFile } : {}),
            ...(statsStore !== undefined ? { statsStore } : {}),
          }
        : { statsFile: defaultStatsFile() };
      void (async () => {
        let runtimeProxy = safeProxy;
        if (!runtimeProxy) {
          try { runtimeProxy = await resolveProxy(); } catch { runtimeProxy = ""; }
        }
        for (const record of probeQueue) {
          try {
            await quotaProbe(record, { proxy: runtimeProxy, ...target, reauthenticate: null });
          } catch {
            // Best-effort by design; the sweep catches up.
          }
        }
      })();
    }

    return results;
  })());
}
