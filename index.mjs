/**
 * GPT号池 — Magpie multi-account access-token pool provider plugin.
 *
 * The sidebar GUI is gone: batch TXT import rides magpie's native
 * `auth.import` hook (account page file picker / paste), rotation is
 * controlled by magpie's per-provider boolean switches (`auth.options`),
 * and the quota sweep runs on a process-internal timer started here at
 * plugin load. The browser PKCE sign-in stays the one plugin-side OAuth
 * method.
 */
import { CODEX_BASE, discoverPoolModels, poolFetch, probeAccountImageQuota } from "./lib/codex-pool.mjs";
import { accountSlotTag, createPoolConnector, POOL_MARKER, POOL_PROVIDER } from "./lib/pool-connection.mjs";
import { importAccountTexts } from "./lib/auth-import.mjs";
import { isImporting } from "./lib/importer.mjs";
import { startQuotaSweep } from "./lib/quota-sweep.mjs";
import { readPoolStats } from "./lib/pool-stats.mjs";
import {
  quotaSweepEnabled,
  readSettings,
  resolvePoolProxy,
  setMagpieOptionsApi,
} from "./lib/pool-settings.mjs";
import { listPool } from "./lib/pool-vault.mjs";
import { webOAuthMethod } from "./lib/provider-native-signin.mjs";

let sharedClient = null;
let sharedConnector = null;
let sharedActiveKey = null;
let sweepController = null;

function ensurePoolConnector(ctx) {
  if (typeof ctx?.magpie?.account === "function") {
    sharedActiveKey = () => String(ctx.magpie.account(POOL_PROVIDER) || "");
  }
  if (typeof ctx?.client?.auth?.set === "function" &&
      typeof ctx?.client?.auth?.remove === "function") {
    if (!sharedConnector || sharedClient !== ctx.client) {
      sharedClient = ctx.client;
      sharedConnector = createPoolConnector(ctx.client, {
        getActiveKey: () => (sharedActiveKey ? sharedActiveKey() : ""),
      });
    }
  }
  return sharedConnector;
}

function slotFromAuth(auth) {
  const slot = auth?.metadata?.poolSlot;
  return typeof slot === "string" && /^s[0-9a-f]{6,16}$/i.test(slot) ? slot : "";
}

/**
 * Start the in-process quota sweep once per host. Hard-coded cadence per
 * the migration design (stale after 120min, probe every 30min, pause while
 * an import is in flight); the magpie `quota-sweep` switch is the master
 * toggle. The first pass is delayed 90s so plugin-host startup does not
 * collide with it.
 */
function startPoolSweep(ctx) {
  if (sweepController) return sweepController;
  const logLine = (line) => {
    try {
      void sharedClient?.app?.log?.({
        body: { service: "gptfree", level: "info", message: line },
      });
    } catch {
      // Logging must never break the sweep.
    }
  };
  // startQuotaSweep reads a settings object per tick; the sweep shape it
  // expects now comes from hard-coded defaults plus the magpie switch, the
  // legacy file only still supplying the network proxy it resolves itself.
  const readSweepSettings = async () => {
    let network = { proxy: "" };
    try {
      const legacy = await readSettings();
      if (legacy?.network && typeof legacy.network === "object") network = legacy.network;
    } catch {
      // Unreadable legacy settings fall back to the environment proxy.
    }
    return {
      sweep: {
        enabled: quotaSweepEnabled(POOL_PROVIDER),
        intervalMinutes: 30,
        staleAfterMinutes: 120,
        pauseDuringImport: true,
      },
      network,
    };
  };
  sweepController = startQuotaSweep({
    readSettings: readSweepSettings,
    poolRead: () => listPool(),
    isBusy: () => isImporting(),
    initialDelayMs: 90_000,
    log: logLine,
  });
  return sweepController;
}

/**
 * Multi-account access-token pool provider.
 * Every admitted vault account is synchronized to its own Magpie Providers
 * account row, allowing individual selection, preferred routing, and failover.
 */
export const GPTFreePoolPlugin = async (ctx = {}) => {
  // Capture magpie's options API once: the pool fetch path reads rotation
  // switches through it at runtime, with no restart needed when they flip.
  if (ctx?.magpie && typeof ctx.magpie === "object") {
    setMagpieOptionsApi(ctx.magpie);
  }
  const connector = ensurePoolConnector(ctx);
  startPoolSweep(ctx);
  // Restore Magpie's per-account local-pool slots automatically after
  // restarting. A corrupt vault must not make the provider unloadable.
  try {
    await connector?.sync();
  } catch {
    await ctx?.client?.app?.log?.({
      body: { service: "gptfree", level: "warn",
        message: "Could not restore local account-pool state; inspect pool storage" },
    }).catch(() => {});
  }
  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      cfg.provider[POOL_PROVIDER] ??= {
        name: "GPT号池",
        npm: "@ai-sdk/openai",
        api: CODEX_BASE,
        models: {},
      };
    },
    auth: {
      provider: POOL_PROVIDER,
      maxConcurrency: 2,
      // Native per-provider switches, read through input.magpie.option at
      // runtime. Both rotation switches off is upstream's original
      // preferred-slot behaviour; quota-first wins when both are on.
      options: [
        {
          key: "round-robin",
          label: "轮询轮换（round-robin）",
          labels: { zh: "轮询轮换", "zh-TW": "輪詢輪換" },
          description: "每次请求切换到下一个账号；与「优先低用量账号」同开时后者优先",
          descriptions: { zh: "每次请求切换到下一个账号；与「优先低用量账号」同开时后者优先", "zh-TW": "每次請求切換到下一個帳號；與「優先低用量帳號」同開時後者優先" },
          default: false,
          placement: "top",
        },
        {
          key: "quota-first",
          label: "优先低用量账号（quota-first）",
          labels: { zh: "优先低用量账号", "zh-TW": "優先低用量帳號" },
          description: "优先使用剩余生图额度多的账号；与轮询同开时以此为准",
          descriptions: { zh: "优先使用剩余生图额度多的账号；与轮询同开时以此为准", "zh-TW": "優先使用剩餘生圖額度多的帳號；與輪詢同開時以此為準" },
          default: false,
          placement: "top",
        },
        {
          key: "skip-rate-limited",
          label: "跳过限流账号",
          labels: { zh: "跳过限流账号", "zh-TW": "跳過限流帳號" },
          description: "请求路由时跳过仍在限流冷却期内的账号",
          descriptions: { zh: "请求路由时跳过仍在限流冷却期内的账号", "zh-TW": "請求路由時跳過仍在限流冷卻期內的帳號" },
          default: true,
          placement: "top",
        },
        {
          key: "respect-preferred-slot",
          label: "优先当前选中账号",
          labels: { zh: "优先当前选中账号", "zh-TW": "優先當前選中帳號" },
          description: "在 Providers 中手动选中的账号优先于轮换顺序",
          descriptions: { zh: "在 Providers 中手动选中的账号优先于轮换顺序", "zh-TW": "在 Providers 中手動選中的帳號優先於輪換順序" },
          default: true,
          placement: "top",
        },
        {
          key: "quota-sweep",
          label: "定时额度巡检",
          labels: { zh: "定时额度巡检", "zh-TW": "定時額度巡檢" },
          description: "每 30 分钟复查各账号剩余生图额度（导入期间自动暂停）",
          descriptions: { zh: "每 30 分钟复查各账号剩余生图额度（导入期间自动暂停）", "zh-TW": "每 30 分鐘複查各帳號剩餘生圖額度（匯入期間自動暫停）" },
          default: true,
          placement: "top",
        },
      ],
      // magpie's native account-file import: the account page offers the
      // file picker and paste box itself; the hook parses, logs in and
      // admits each account, one result row per line.
      importFrom: "TXT 文件，每行一个账号：邮箱----密码----TOTP密钥（---- 为四个连字符）",
      importFroms: {
        zh: "TXT 文件，每行一个账号：邮箱----密码----TOTP密钥（---- 为四个连字符）",
        "zh-TW": "TXT 檔案，每行一個帳號：郵箱----密碼----TOTP金鑰（---- 為四個連字號）",
      },
      async import(texts, { signal } = {}) {
        return importAccountTexts(texts, {
          signal,
          syncPool: () => sharedConnector?.sync(),
        });
      },
      // Multi-account management stays enabled so every pooled account gets its
      // own toggleable row in Magpie Providers. Browser OAuth sign-in is the
      // one method magpie cannot provide natively.
      methods: [
        webOAuthMethod({
          syncPool: () => sharedConnector?.sync(),
          claimSlotKey: (slot, key) => sharedConnector?.claimKey(slot, key),
          activeKey: () => (sharedActiveKey ? sharedActiveKey() : ""),
        }),
      ],
      async loader(getAuth) {
        const auth = await getAuth();
        if (auth?.type !== "api") return {};
        const preferredSlot = slotFromAuth(auth);
        return {
          baseURL: CODEX_BASE,
          apiKey: POOL_MARKER,
          fetch: (input, init) => poolFetch(input, init, { preferredSlot }),
        };
      },
      // magpie's own hook (host.js `auth.usage`): what the account's image
      // allowance has left, shown beside the account the way a built-in
      // provider's balance is. The upstream reports only what remains, never a
      // total, so it goes as `balance` — a number with no share to invent.
      //
      // The pool keeps the number itself: every generation takes one off
      // (recordImageCall), and a refusal that says the allowance is gone pins
      // it at 0 until the reset. So magpie asking again — it asks at its own
      // pace, a card at most every 30 seconds — is answered from the pool's
      // stats, and upstream is read only twice: once when nothing is known
      // yet, and once after a reset has gone by. Never while a known reading
      // still holds, and never more often than that.
      async usage(getAuth, _provider, options = {}) {
        const auth = await getAuth();
        const slot = slotFromAuth(auth);
        if (!slot) return { windows: [], error: "账号没有号池槽位" };
        // Test seam: index.mjs has no DI surface of its own, so tests may
        // override the vault read / probe through options without changing
        // production behaviour.
        const readAccounts = typeof options?.listPool === "function" ? options.listPool : listPool;
        const probeFn = typeof options?.probeQuota === "function" ? options.probeQuota : probeAccountImageQuota;
        const proxyFn = typeof options?.resolveProxy === "function" ? options.resolveProxy : resolvePoolProxy;
        const statsOpts = options?.statsStore ? { statsStore: options.statsStore }
          : typeof options?.statsFile === "string" ? { statsFile: options.statsFile }
          : {};
        const accounts = await readAccounts().catch(() => []);
        const account = accounts.find((item) => accountSlotTag(item.email) === slot);
        if (!account?.accessToken) return { windows: [], error: "这个账号不在号池里" };

        const stats = await readPoolStats(statsOpts).catch(() => null);
        const cached = stats?.accounts?.[slot];
        // imageQuota null means "unknown / unlimited plan" — Number(null)
        // used to silently turn that into 0, displaying a fake "剩余 0 张".
        let quota = typeof cached?.imageQuota === "number" && Number.isFinite(cached.imageQuota)
          ? cached.imageQuota
          : null;
        let resetsAt = cached?.restoreAt || null;
        let plan = cached?.planType || "";
        const resetMs = Date.parse(cached?.limitedUntil || resetsAt || "");
        const checkedMs = cached?.quotaCheckedAt ? Date.parse(cached.quotaCheckedAt) : 0;
        // Whether the reset has been re-CONFIRMED since it passed keys off
        // `quotaRefreshedAt` (successful reads only), never `quotaCheckedAt`:
        // a failed attempt used to advance the check timestamp and freeze the
        // account on its stale number forever. Legacy rows written before the
        // field existed have no `quotaRefreshedAt` — treating them as
        // "never confirmed" is exactly what unfreezes them: the first usage
        // poll after the reset probes upstream again.
        const refreshedMs = cached?.quotaRefreshedAt ? Date.parse(cached.quotaRefreshedAt) : 0;

        const unknown = quota === null;
        const resetPassed = resetMs > 0 && Date.now() >= resetMs && !(refreshedMs >= resetMs);
        // Failure backoff: if the most recent ATTEMPT failed (there is a
        // quotaError and no successful confirmation after it) less than five
        // minutes ago, do not hammer upstream on magpie's 30-second poll
        // cadence — answer from cache plus the recorded error until the
        // backoff window expires, then allow one retry.
        const PROBE_FAILURE_BACKOFF_MS = 5 * 60 * 1000;
        const lastAttemptFailed = Boolean(cached?.quotaError) && refreshedMs < checkedMs;
        const backoffActive = lastAttemptFailed && checkedMs > 0
          && Date.now() - checkedMs < PROBE_FAILURE_BACKOFF_MS;
        // Terminally dead accounts are never probed upstream — the account
        // no longer exists, so the 30-second poll cadence would be pure
        // risk-control exposure. magpie marks the row lapsed: it shows
        //「需要重新登录」with its own re-sign-in / remove buttons, which is
        // exactly the action a dead account needs.
        const deadAt = typeof cached?.deadAt === "string" ? cached.deadAt : null;
        if (deadAt) {
          return {
            plan,
            user: account.email,
            windows: [],
            signIn: "expired",
            error: "账号已被 OpenAI 停用，建议移除后重新导入",
          };
        }
        let refreshError = null;
        if (backoffActive && (unknown || resetPassed)) {
          refreshError = "本次刷新失败：" + String(cached.quotaError || "额度查询失败").slice(0, 120);
        }
        if ((unknown || resetPassed) && !backoffActive) {
          // The probe needs the same network path the rest of the pool uses:
          // bare chatgpt.com is unreachable for users who must go through a
          // proxy, and an expired access token must be re-authorized before
          // asking, or the answer is a permanent 401. probeAccountImageQuota
          // is exactly that full path (proxy resolution, renewAccount, stats
          // recording), so reuse it rather than duplicating a parallel one.
          const proxy = await proxyFn().catch(() => "");
          const probe = await probeFn(account, {
            proxy,
            signal: options?.signal,
            ...statsOpts,
          }).catch((error) => ({ ok: false, error: String(error?.message || error) }));
          if (probe?.ok) {
            quota = typeof probe.imageQuota === "number" ? probe.imageQuota : null;
            resetsAt = probe.restoreAt || resetsAt;
            plan = probe.planType || plan;
          } else {
            // Never swallow a failed refresh behind stale numbers: keep the
            // cached windows (they may still be the best information) but
            // tell the caller the refresh itself did not happen.
            refreshError = "本次刷新失败：" + String(probe?.error || "额度查询失败").slice(0, 120);
            try {
              await sharedClient?.app?.log?.({
                body: {
                  service: "gptfree", level: "warn",
                  message: `usage refresh failed for slot ${slot}: ${String(probe?.error || "").slice(0, 160)}`,
                },
              });
            } catch {}
          }
        }

        const when = cached?.limitedUntil || resetsAt;
        return {
          plan,
          user: account.email,
          // A null quota (unlimited or never confirmed) renders no balance
          // window: inventing a number for it is how "剩余 25 张" froze.
          windows: typeof quota === "number" ? [{
            name: "生图额度",
            balance: quota,
            unit: "张",
            // Both image models spend this one allowance.
            model: "image",
            ...(when ? { resetsAt: when } : {}),
          }] : [],
          ...(refreshError ? { error: refreshError } : {}),
        };
      },
    },
    provider: {
      id: POOL_PROVIDER,
      async models(_provider, { auth } = {}) {
        if (auth?.type !== "api") return {};
        return discoverPoolModels({ preferredSlot: slotFromAuth(auth) });
      },
    },
  };
};

/** Test seam: stop the sweep a started host left running. */
export function stopPoolSweepForTests() {
  try { sweepController?.stop(); } catch {}
  sweepController = null;
}
