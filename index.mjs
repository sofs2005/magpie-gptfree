/**
 * Standalone Magpie GUI and token-pool providers (GPT号池).
 * GUI entry runs in the plugin-host and serves its own sandboxed page.
 * Primary import & management live in the left-sidebar page (GPT号池).
 */
import { CODEX_BASE, discoverPoolModels, poolFetch, probeAccountImageQuota } from "./lib/codex-pool.mjs";
import { GUI_PORT, startGuiServer } from "./lib/gui-service.mjs";
import { accountSlotTag, createPoolConnector, POOL_MARKER, POOL_PROVIDER } from "./lib/pool-connection.mjs";
import { readPoolStats } from "./lib/pool-stats.mjs";
import { resolvePoolProxy } from "./lib/pool-settings.mjs";
import { listPool } from "./lib/pool-vault.mjs";
import { nativeImportMethod, webOAuthMethod } from "./lib/provider-native-signin.mjs";

let sharedClient = null;
let sharedConnector = null;
let sharedActiveKey = null;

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

export const GPTFreeGuiPlugin = async (ctx, options) => {
  const raw = options?.port ?? GUI_PORT;
  const port = Number(raw);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535)
    throw new Error("GPT号池 GUI: invalid service port");
  const connection = ensurePoolConnector(ctx) || createPoolConnector(ctx.client);
  // The GUI port is normally held by the previous host, which is still
  // shutting down: a host restart overlaps the two for a moment.
  // startGuiServer waits for the port, so the plugin load does not: the
  // pool's provider side needs no GUI service and its models hook must
  // register at once ("GPT号池 has no endpoint configured" otherwise).
  startGuiServer({ port, onPoolChange: () => connection.sync() }).catch(async (error) => {
    const message = "GPT号池 GUI service could not start (" +
      String(error?.message || error) + "); the pool provider stays available, " +
      "the sidebar page is unavailable until the plugin host restarts";
    try {
      await ctx?.client?.app?.log?.({
        body: { service: "gptfree", level: "warn", message },
      });
    } catch {
      // A log that cannot be written must not stop the plugin from loading.
    }
  });
  // Restore Magpie's per-account local-pool slots automatically after
  // restarting. A corrupt vault must not make the GUI inaccessible.
  try {
    await connection.sync();
  } catch {
    await ctx.client.app.log({
      body: { service: "gptfree", level: "warn",
        message: "Could not restore local account-pool state; inspect GUI pool storage" },
    }).catch(() => {});
  }
  return {};
};

/**
 * Separate, multi-account access-token pool mode.
 * Every admitted vault account is synchronized to its own Magpie Providers
 * account row, allowing individual selection, preferred routing, and failover.
 */
export const GPTFreePoolPlugin = async (ctx = {}) => {
  const connector = ensurePoolConnector(ctx);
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
      // Multi-account management stays enabled so every pooled account gets its
      // own toggleable row in Magpie Providers. Supports both browser OAuth
      // sign-in (open or copy link) and native TXT batch file import.
      methods: [
        webOAuthMethod({
          syncPool: () => sharedConnector?.sync(),
          claimSlotKey: (slot, key) => sharedConnector?.claimKey(slot, key),
          activeKey: () => (sharedActiveKey ? sharedActiveKey() : ""),
        }),
        nativeImportMethod({
          ...(connector ? { server: () => startGuiServer({ port: GUI_PORT, onPoolChange: () => sharedConnector?.sync() }) } : {}),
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
        // risk-control exposure. The GUI manual refresh (forceProbe) is the
        // only re-verification path; a successful probe revives the account.
        const deadAt = typeof cached?.deadAt === "string" ? cached.deadAt : null;
        let refreshError = null;
        if (deadAt) {
          const reason = typeof cached?.deadReason === "string" ? cached.deadReason : "account_deactivated";
          refreshError = "账号已被停用（" + reason + "），已停止自动探测；请在 GPT号池 页面手动检测/刷新复核";
        } else if (backoffActive && (unknown || resetPassed)) {
          refreshError = "本次刷新失败：" + String(cached.quotaError || "额度查询失败").slice(0, 120);
        }
        if ((unknown || resetPassed) && !backoffActive && !deadAt) {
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
