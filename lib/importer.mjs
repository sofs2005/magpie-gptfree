import { readFile } from "node:fs/promises";
import { parseAccounts, safeAccountName, validateProxyUrl } from "./credentials.mjs";
import { loginHTTPAccount } from "./dsh-http-auth.mjs";
import { probeAccountImageQuota, verifyAccessToken } from "./codex-pool.mjs";
import { accountSlotTag, formatMaskedSlotLabel } from "./pool-connection.mjs";
import { clearAccountDead, clearRenewalFailures, defaultStatsFile } from "./pool-stats.mjs";
import { upsertPool } from "./pool-vault.mjs";

/**
 * DSH-style HTTP authentication with a separate Magpie token pool.
 * No Codex CLI command, no browser launch, no DSH service dependency.
 */

// Import batches in flight. The quota sweep pauses while any run is active
// (import + sweep probing chatgpt.com together doubles the risk-control
// exposure). Counter instead of boolean: the native auth.import hook and a
// CLI runBatch can overlap.
let importingCount = 0;
export function isImporting() {
  return importingCount > 0;
}
export function trackImport(promise) {
  importingCount++;
  return Promise.resolve(promise).finally(() => { importingCount = Math.max(0, importingCount - 1); });
}

export async function runBatch({
  file, consent = false, dryRun = false, proxy = "", skipInvalid = false,
  mode = "pool", onProgress = () => {}, signal,
  read = readFile, login = loginHTTPAccount,
  verifyToken = verifyAccessToken, savePool = upsertPool,
  checkQuota, statsFile, statsStore,
} = {}) {
  if (!file || typeof file !== "string") throw new Error("请指定 TXT 文件的完整路径");
  if (mode !== "pool") throw new Error("已移除 Codex CLI 原生导入，请使用 GPT Image Free");
  const raw = await read(file, "utf8");
  return trackImport(runImport(raw, {
    consent, dryRun, proxy, skipInvalid, mode, onProgress, signal,
    login, verifyToken, savePool, checkQuota, statsFile, statsStore,
  }));
}

/**
 * The import engine over raw text content — shared by the CLI (`runBatch`)
 * and magpie's native `auth.import` hook, which hands the picked files'
 * texts rather than paths.
 */
export async function runImport(raw, {
  consent = false, dryRun = false, proxy = "", skipInvalid = false,
  mode = "pool", onProgress = () => {}, signal,
  login = loginHTTPAccount,
  verifyToken = verifyAccessToken, savePool = upsertPool,
  checkQuota, statsFile, statsStore,
} = {}) {
  const parsed = parseAccounts(raw);
  if (dryRun) {
    return {
      total: parsed.accounts.length, duplicates: parsed.duplicates,
      invalid: parsed.errors, added: 0, failed: [], mode,
      ready: parsed.accounts.map((a) => ({
        line: a.line, email: safeAccountName(a.email),
        has2FA: !!a.totp, kind: a.kind,
        tokenState: a.kind === "access_token" ? a.tokenState : undefined,
      })),
    };
  }
  if (!consent) throw new Error("导入真实账号前必须确认账号的使用授权");
  if (!parsed.accounts.length) throw new Error("TXT 中没有有效账号");
  if (parsed.errors.length && !skipInvalid) throw new Error("账号列表存在格式错误，请先检查导入预览");
  const proxyCheck = validateProxyUrl(proxy);
  if (proxyCheck.error) throw new Error(proxyCheck.error);
  const safeProxy = proxyCheck.proxy;
  const quotaChecker = checkQuota !== undefined
    ? checkQuota
    : (savePool === upsertPool && verifyToken === verifyAccessToken && login === loginHTTPAccount
      ? probeAccountImageQuota
      : null);
  const quotaTarget = (statsFile !== undefined || statsStore !== undefined)
    ? {
        ...(statsFile !== undefined ? { statsFile } : {}),
        ...(statsStore !== undefined ? { statsStore } : {}),
      }
    : (savePool === upsertPool ? { statsFile: defaultStatsFile() } : { statsFile: null });
  // A verified token is the strongest proof of life: importing revives an
  // account previously marked dead, the same way renewAccount's paths do.
  // Fire-and-forget — a stats hiccup must never fail an import.
  const revive = (email) => {
    if (!quotaTarget.statsFile && !quotaTarget.statsStore) return;
    clearAccountDead(email, quotaTarget).catch(() => {});
    clearRenewalFailures(email, quotaTarget).catch(() => {});
  };
  const result = {
    total: parsed.accounts.length, added: 0, reused: 0,
    mode, failed: [], duplicates: parsed.duplicates,
    invalid: skipInvalid ? parsed.errors.slice(0, 100).map(({ line, reason }) => ({ line, reason })) : [],
    formats: { standard: 0, mail_link: 0, access_token: 0 },
    tokenNeedsOAuth: 0,
  };
  for (const account of parsed.accounts) {
    if (signal?.aborted) throw new Error("批量导入已取消");
    result.formats[account.kind]++;
    const safe = { email: safeAccountName(account.email), line: account.line };
    const slotMeta = { slotTag: accountSlotTag(account.email), accountLabel: formatMaskedSlotLabel(account.email) };
    if (account.kind === "mail_link") {
      // Additional mailbox URL is format metadata, not fetched by the importer.
      onProgress({ state: "mail_link_ignored", ...safe });
    }
    try {
      if (account.kind === "access_token") {
        if (account.tokenState === "unexpired_unverified") {
          const probe = await verifyToken(account.accessToken, { expectedEmail: account.email, signal });
          if (probe.accepted) {
            const savedRecord = {
              email: account.email, password: account.password,
              totp: account.totp, accessToken: account.accessToken,
            };
            await savePool(savedRecord);
            revive(account.email);
            result.added++;
            result.reused++;
            onProgress({ state: "token_reused", ...safe, ...slotMeta });
            if (typeof quotaChecker === "function") {
              await quotaChecker(savedRecord, {
                proxy: safeProxy, signal, ...quotaTarget, reauthenticate: null,
              }).catch(() => {});
            }
            continue;
          }
        }
        result.tokenNeedsOAuth++;
        onProgress({
          state: account.tokenState === "expired" ? "token_expired" : "token_needs_oauth",
          ...safe,
        });
      }
      onProgress({ state: "authorizing", ...safe });
      // DSH Platform HTTP OAuth login, not Codex CLI PKCE or Playwright.
      const { tokens } = await login(account, { signal, proxy: safeProxy });
      // Platform and Codex tokens are not automatically interchangeable.
      // Only a live Codex model response is sufficient for admission.
      const probe = await verifyToken(tokens.access, { expectedEmail: account.email, signal });
      if (!probe.accepted) throw new Error("DSH HTTP 登录成功，但 Platform Token 未通过 Magpie 模型访问验证");
      const savedRecord = {
        email: account.email, password: account.password,
        totp: account.totp, accessToken: tokens.access,
      };
      // SSO-relay session capture rides along with the login when it
      // succeeded; absence of the field simply means no session path.
      if (typeof tokens.sessionCookie === "string" && tokens.sessionCookie) {
        savedRecord.sessionCookie = tokens.sessionCookie;
        savedRecord.sessionCookieAt = new Date().toISOString();
        savedRecord.sessionMeta = JSON.stringify({ source: "sso_relay", rotations: 0, failCount: 0 });
      }
      await savePool(savedRecord);
      revive(account.email);
      result.added++;
      onProgress({ state: "added", ...safe, ...slotMeta });
      if (typeof quotaChecker === "function") {
        await quotaChecker(savedRecord, {
          proxy: safeProxy, signal, ...quotaTarget, reauthenticate: null,
        }).catch(() => {});
      }
    } catch (err) {
      if (signal?.aborted) throw new Error("批量导入已取消");
      // Do not relay arbitrary upstream exceptions that may contain auth data.
      const message = String(err?.message || "");
      const known = /DSH HTTP|Platform Token|没有返回可用|未找到可用 Python|HTTP 登录|认证后端|停用/.test(message);
      const reason = known ? message.slice(0, 180) :
        "后台 HTTP 授权失败；请检查账号、TOTP、网络或代理。不会自动打开登录网页";
      result.failed.push({ line: account.line, email: safeAccountName(account.email), reason });
      onProgress({ state: "failed", ...safe, reason });
    }
  }
  return result;
}
