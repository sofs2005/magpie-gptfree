/**
 * GPT Image Free — Magpie multi-account pool provider plugin（原生化架构）.
 *
 * 凭证的单一事实来源是 magpie 的账号行（plugin-auth.json，oauth 型）：
 * auth.import 返回的行把 password/totp/sessionCookie 作为自定义字段随
 * 行落盘，「移除」即真删。账号选择由 magpie 原生路由统一调度；插件的
 * fetch 闭包只做可用性过滤 + 固定顺序 failover（poolSlot 邮箱哈希序，
 * 稳定但不跟随用户拖拽）。
 *
 * token 续期发生在 usage hook（magpie 每 30s 轮询一次，总在账号 scope
 * 内运行，client.auth.set 写回正确账号）；quota sweep 在 scope 外运行，
 * 只探测额度并把过期账号标记 needsRenewal，等 usage 轮询续期。
 *
 * 存量 vault（pool.enc.json）保留为只读凭证兜底，账号全部有对应 auth
 * row 后自动归档为 .migrated。
 */
import { CODEX_BASE, discoverPoolModels, poolFetch, probeAccountImageQuota, readPoolAccounts, renewAccount } from "./lib/codex-pool.mjs";
import { POOL_MARKER, POOL_PROVIDER, accountSlotTag } from "./lib/pool-connection.mjs";
import { importAccountTexts } from "./lib/auth-import.mjs";
import { isImporting } from "./lib/importer.mjs";
import { latestBatchSummary } from "./lib/import-journal.mjs";
import { startQuotaSweep } from "./lib/quota-sweep.mjs";
import {
  clearRenewalFailures,
  markNeedsRenewal,
  readPoolStats,
  recordRenewalFailure,
  renewalBackoffState,
} from "./lib/pool-stats.mjs";
import { isTerminalAuthError } from "./lib/dsh-http-auth.mjs";
import {
  quotaSweepEnabled,
  readSettings,
  resolvePoolProxy,
  setMagpieOptionsApi,
} from "./lib/pool-settings.mjs";
import { listPool } from "./lib/pool-vault.mjs";
import {
  archiveVaultIfMigrated,
  decodeRowEmail,
  makeAccountPersist,
  rowToAccount,
} from "./lib/pool-accounts.mjs";
import { renewalDue } from "./lib/credentials.mjs";
import { readAuthFileRows } from "./lib/auth-file-read.mjs";
import { webOAuthMethod } from "./lib/provider-native-signin.mjs";

let sharedClient = null;
let sharedGetAuth = null;
let migrationChecked = false;
let sweepController = null;

/**
 * authCopy() 无参返回全部行（host.js:1024,3207）——loader/usage 都在
 * 账号 scope 内运行，捕获到的 getAuth 无参调用是跨账号枚举的唯一途径。
 */
async function readAllAuthRows() {
  const fromDisk = await readAuthFileRows();
  if (fromDisk) return fromDisk;
  if (typeof sharedGetAuth !== "function") return null;
  try {
    const rows = await sharedGetAuth();
    if (!rows || typeof rows !== "object" || Array.isArray(rows)) return null;
    // host.js passes the loader `async () => authCopy(key)`: even called
    // with no argument, getAuth() resolves to THIS account's single row
    // (a bare row object, not keyed). The keyed shape {key: row} never
    // actually happens in production — a row is recognized by its type
    // field, and wrapped under its own metadata.poolSlot so keying checks
    // (isPoolAuthRow: provider or provider#…) still pass. Cross-account
    // enumeration was never available this way; the pool operates on
    // the scoped row plus whatever vault rows remain (until migration).
    if (rows.type === "oauth" || rows.type === "api") {
      const key = `gptfree-pool#${rows.metadata?.poolSlot || "scoped"}`;
      return { [key]: rows };
    }
    return rows;
  } catch {
    return null;
  }
}

/** getAuth() 在 scope 内返回的是本账号单行；无参语义由 host 决定。 */
async function scopedRow(getAuth) {
  try {
    return await getAuth();
  } catch {
    return null;
  }
}

function slotFromAuth(auth) {
  const slot = auth?.metadata?.poolSlot;
  return typeof slot === "string" && /^s[0-9a-f]{6,16}$/i.test(slot) ? slot : "";
}

/**
 * 迁移检测（首次 loader 时执行一次，此刻已有可用的 getAuth）：
 * vault 里每个账号都已有同 email 的 auth row → 归档 vault。
 * 永不抛错 —— 归档失败只是下次再试。
 */
async function checkVaultMigration() {
  if (migrationChecked) return;
  migrationChecked = true;
  try {
    const authRows = await readAllAuthRows();
    await archiveVaultIfMigrated({
      authRows,
      log: (line) => {
        void sharedClient?.app?.log?.({
          body: { service: "gptfree", level: "info", message: line },
        }).catch(() => {});
      },
    });
  } catch {
    // Migration housekeeping must never break a request path.
  }
}

/**
 * Start the in-process quota sweep once per host. Hard-coded cadence per
 * the migration design (stale after 120min, probe every 30min, pause while
 * an import is in flight); the magpie `quota-sweep` switch is the master
 * toggle. The first pass is delayed 90s so plugin-host startup does not
 * collide with it.
 *
 * The sweep enumerates magpie auth rows (authCopy no-arg) plus the vault
 * fallback — it runs outside every account scope, so it CANNOT write
 * renewed tokens back; accounts with expired tokens are probed only when
 * their token still lives, and expired ones are flagged needsRenewal for
 * the usage hook to renew in-scope.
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
    poolRead: () => readPoolAccounts({ readAuthRows: readAllAuthRows, readVault: listPool }),
    isBusy: () => isImporting(),
    initialDelayMs: 90_000,
    log: logLine,
    // Out-of-scope token expiry handling: never renew here (the writeback
    // would hit the wrong account). Flag and let the usage hook renew.
    onAccount: async (row, outcome) => {
      try {
        // Flag a token that is expired or close enough to be replaced; the
        // usage hook does the renewal itself (in scope, so the writeback
        // lands on the right account).
        if (row?.source === "auth-row" && renewalDue(row?.accessToken).due) {
          await markNeedsRenewal(row.email, true, {});
        } else if (outcome?.ok === true && row?.email) {
          await markNeedsRenewal(row.email, false, {});
        }
      } catch {
        // Bookkeeping must never break the sweep.
      }
    },
  });
  return sweepController;
}

/**
 * Multi-account access-token pool provider.
 * Every imported account is its own magpie account row; magpie's native
 * routing picks one, the fetch closure fails over along the account list
 * when that one is unusable.
 */
export const GPTFreePoolPlugin = async (ctx = {}) => {
  if (ctx?.magpie && typeof ctx.magpie === "object") {
    setMagpieOptionsApi(ctx.magpie);
  }
  if (ctx?.client && typeof ctx.client === "object") {
    sharedClient = ctx.client;
  }
  startPoolSweep(ctx);
  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      cfg.provider[POOL_PROVIDER] ??= {
        name: "GPT Image Free",
        npm: "@ai-sdk/openai",
        api: CODEX_BASE,
        models: {},
      };
    },
    auth: {
      provider: POOL_PROVIDER,
      maxConcurrency: 2,
      // 轮换开关已全部删除（round-robin / quota-first / skip-rate-limited /
      // respect-preferred-slot）：账号选择是 magpie 原生路由的职责，quota
      // 数据经 usage hook 的 windows[].balance 喂给它。只保留额度巡检开关。
      options: [
        {
          key: "quota-sweep",
          label: "定时额度巡检",
          labels: { zh: "定时额度巡检", "zh-TW": "定時額度巡檢" },
          description: "每 30 分钟复查各账号剩余生图额度（导入期间自动暂停）",
          descriptions: { zh: "每 30 分钟复查各账号剩余生图额度（导入期间自动暂停）", "zh-TW": "每 30 分鐘複查各帳號剩餘生圖額度（匯入期間自動暫停）" },
          default: true,
          placement: "top",
        },
        // 单次生图张数上限：magpie 的 provider option 在宿主层面只有布尔
        // 开关（settings 存的是 map[string]bool），没有数字输入控件。
        // 实践上只有「默认 4 张」和「批量多画」两种场景，精确档位没有意义,
        // 因此只暴露一个放宽开关：开 → 16，关 → 4。需要精确值的少数用户
        // 可以走环境变量 MAGPIE_GPTFREE_IMAGE_MAX_N（优先级最高）。
        {
          key: "image-max-n-16",
          label: "放宽单次生图上限到 16 张",
          labels: { zh: "放宽单次生图上限到 16 张", "zh-TW": "放寬單次生圖上限到 16 張" },
          description: "开启后一次请求最多可生成 16 张图（默认 4 张）。注意：超出上游账号实际能力的部分会以失败告终",
          descriptions: {
            zh: "开启后一次请求最多可生成 16 张图（默认 4 张）。注意：超出上游账号实际能力的部分会以失败告终",
            "zh-TW": "開啟後一次請求最多可生成 16 張圖（預設 4 張）。注意：超出上游帳號實際能力的部分會以失敗告終",
          },
          default: false,
          placement: "top",
        },
      ],
      importFrom: "TXT 文件，每行一个账号：邮箱----密码----TOTP密钥（---- 为四个连字符）",
      importFroms: {
        zh: "TXT 文件，每行一个账号：邮箱----密码----TOTP密钥（---- 为四个连字符）",
        "zh-TW": "TXT 檔案，每行一個帳號：郵箱----密碼----TOTP金鑰（---- 為四個連字號）",
      },
      // Dedupe by the pool slot tag, not the display label: the label is
      // metadata.email, and rows imported before the unmasking carry the
      // masked form — matching on it would split one account in two. The
      // slot is a hash of the raw email, stable across label styles.
      same(a, b) {
        const sa = a?.metadata?.poolSlot, sb = b?.metadata?.poolSlot;
        if (typeof sa === "string" && sa && typeof sb === "string" && sb) return sa === sb;
        return undefined;
      },
      async import(texts, { signal } = {}) {
        return importAccountTexts(texts, { signal });
      },
      methods: [
        webOAuthMethod(),
      ],
      async loader(getAuth) {
        // 捕获 getAuth：authCopy() 无参枚举全部行是 failover / sweep /
        // 迁移检测的唯一跨账号途径（host.js:1024）。每个账号第一次被
        // loader 时刷新一次即可。
        if (typeof getAuth === "function") sharedGetAuth = getAuth;
        void checkVaultMigration();
        const auth = await scopedRow(getAuth);
        if (!auth || (auth.type !== "oauth" && auth.type !== "api")) return {};
        const scopedSlot = slotFromAuth(auth);
        return {
          baseURL: CODEX_BASE,
          // oauth 型行的 key 字段为空：loader 必须显式给一个非空 apiKey
          // （host.js:3209 的自动 apiKey 只对 type:api 生效）。
          apiKey: POOL_MARKER,
          fetch: (input, init) => poolFetch(input, init, {
            readAuthRows: readAllAuthRows,
            readVault: listPool,
            preferredSlot: scopedSlot,
          }),
        };
      },
      // magpie's own hook (host.js `auth.usage`): what the account's image
      // allowance has left, shown beside the account the way a built-in
      // provider's balance is — and, critically, what magpie's native
      // quota-aware routing reads when it picks among accounts of one
      // provider. The upstream reports only what remains, never a total,
      // so it goes as `balance`.
      //
      // 续期在这里发生：usage 总在账号 scope 内运行，续期写回
      // client.auth.set 命中的就是正确账号。写回必须全字段 spread
      // （host.js 不合并）——makeAccountPersist/buildRowWriteback 是唯一
      // 构造入口。token 过期或 stats.needsRenewal 置位时先续期再探测。
      async usage(getAuth, _provider, options = {}) {
        if (typeof getAuth === "function") sharedGetAuth = getAuth;
        const auth = await scopedRow(getAuth);
        const slot = slotFromAuth(auth);
        if (!slot) return { windows: [], error: "账号没有号池槽位" };
        // Test seam: index.mjs has no DI surface of its own, so tests may
        // override the reads / probe / renewal through options without
        // changing production behaviour.
        const probeFn = typeof options?.probeQuota === "function" ? options.probeQuota : probeAccountImageQuota;
        const proxyFn = typeof options?.resolveProxy === "function" ? options.resolveProxy : resolvePoolProxy;
        const renewFn = typeof options?.renewAccount === "function" ? options.renewAccount : renewAccount;
        const statsOpts = options?.statsStore ? { statsStore: options.statsStore }
          : typeof options?.statsFile === "string" ? { statsFile: options.statsFile }
          : {};

        // 账号对象：auth row 优先；vault 兜底（迁移期 —— 用户还没重新导入）。
        // options.listPool 是测试注入点；生产走真实 vault 读取。
        const vaultReader = typeof options?.listPool === "function" ? options.listPool : listPool;
        let account = rowToAccount(auth, "");
        if (!account?.accessToken) {
          const vaultRows = await vaultReader().catch(() => []);
          // 邮箱识别：优先 access token 的 email claim；行上没有可用 token
          // 时（迁移期 row 还没写入凭证、或 token 已过期被清空）退回按
          // metadata.poolSlot 匹配 vault —— 槽位本来就是邮箱的哈希。
          const email = decodeRowEmail(auth);
          const hit = Array.isArray(vaultRows)
            ? vaultRows.find((r) => {
                const norm = String(r?.email || "").trim().toLowerCase();
                if (email && norm === email) return true;
                return slot && norm.includes("@") && accountSlotTag(norm) === slot;
              })
            : null;
          if (!hit?.accessToken) return { windows: [], error: "这个账号不在号池里" };
          account = { ...hit, source: "vault", authRowKey: "" };
        }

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
        const refreshedMs = cached?.quotaRefreshedAt ? Date.parse(cached.quotaRefreshedAt) : 0;

        const unknown = quota === null;
        const resetPassed = resetMs > 0 && Date.now() >= resetMs && !(refreshedMs >= resetMs);
        const PROBE_FAILURE_BACKOFF_MS = 5 * 60 * 1000;
        const lastAttemptFailed = Boolean(cached?.quotaError) && refreshedMs < checkedMs;
        const backoffActive = lastAttemptFailed && checkedMs > 0
          && Date.now() - checkedMs < PROBE_FAILURE_BACKOFF_MS;
        // Terminally dead accounts are never probed upstream — the account
        // no longer exists. magpie marks the row lapsed: it shows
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

        // —— token 续期（usage hook 是唯一正确的写回场所）——
        //
        // 风控退避：usage 每 30 秒轮询一次，密码错/网络故障的账号若无退避
        // 会无限撞 auth.openai.com。失败计数与退避状态存在 pool-stats
        // （跨进程共享）：第 1 次失败 5 分钟、第 2 次 30 分钟、之后 2 小时
        // 封顶；连续 5 次失败彻底停手，只有用户重新导入才复位。终态错误
        // （账号被停用）由 renewAccount 内部的 markAccountDead 原路径处理，
        // 不计入这里的失败计数 —— 死账号提前在上面已被拦下。
        // Renewal runs ahead of the expiry, not after it: a token with less
        // than RENEW_AHEAD_SECS left is replaced now, so the request that
        // would have been the first to notice is never refused.
        const renewal = renewalDue(account.accessToken);
        const tokenExpired = renewal.due;
        const flagged = cached?.needsRenewal === true;
        const backoff = renewalBackoffState(account.email, stats);
        if ((tokenExpired || flagged) && account.source === "auth-row") {
          if (backoff.blocked) {
            if (backoff.reason === "stopped") {
              refreshError = "重登持续失败，请检查账号或重新导入";
            }
            // backoff 期内静默跳过：30 秒一轮的 usage 轮询不该每次都刷屏，
            // 冷却结束后下一次轮询自然重试。
          } else {
            const persist = makeAccountPersist({
              client: sharedClient,
              provider: POOL_PROVIDER,
              oldRow: auth,
            });
            try {
              const renewed = await renewFn(account, {
                save: persist,
                proxy: await proxyFn().catch(() => ""),
                ...statsOpts,
              });
              if (renewed?.accessToken) account = { ...renewed, source: "auth-row" };
              await markNeedsRenewal(account.email, false, statsOpts).catch(() => {});
              await clearRenewalFailures(account.email, statsOpts).catch(() => {});
            } catch (err) {
              if (!isTerminalAuthError(err)) {
                await recordRenewalFailure(account.email, statsOpts).catch(() => {});
              }
              try {
                await sharedClient?.app?.log?.({
                  body: {
                    service: "gptfree", level: "warn",
                    message: `token renewal failed for slot ${slot}: ${String(err?.message || err).slice(0, 160)}`,
                  },
                });
              } catch {}
              refreshError = "Token 续期失败：" + String(err?.message || err).slice(0, 120);
            }
          }
        } else if ((tokenExpired || flagged) && account.source === "vault") {
          // 迁移期 vault 账号：vault 写回是 scope-free 的，直接续期。
          if (backoff.blocked) {
            if (backoff.reason === "stopped") {
              refreshError = "重登持续失败，请检查账号或重新导入";
            }
          } else {
            try {
              const renewed = await renewFn(account, {
                proxy: await proxyFn().catch(() => ""),
                ...statsOpts,
              });
              if (renewed?.accessToken) account = renewed;
              await markNeedsRenewal(account.email, false, statsOpts).catch(() => {});
              await clearRenewalFailures(account.email, statsOpts).catch(() => {});
            } catch (err) {
              if (!isTerminalAuthError(err)) {
                await recordRenewalFailure(account.email, statsOpts).catch(() => {});
              }
              refreshError = "Token 续期失败：" + String(err?.message || err).slice(0, 120);
            }
          }
        }

        if ((unknown || resetPassed) && !backoffActive) {
          // 续期已在上面独立完成 —— probe 内不再做第二次 renewAccount
          // （reauthenticate: null），避免双密码登录的风险控制暴露。
          const proxy = await proxyFn().catch(() => "");
          const probe = await probeFn(account, {
            proxy,
            signal: options?.signal,
            reauthenticate: null,
            ...statsOpts,
          }).catch((error) => ({ ok: false, error: String(error?.message || error) }));
          if (probe?.ok) {
            quota = typeof probe.imageQuota === "number" ? probe.imageQuota : null;
            resetsAt = probe.restoreAt || resetsAt;
            plan = probe.planType || plan;
          } else {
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
        // Import progress surfaced in the account view: magpie's frontend
        // gives up on the import request when the reverse proxy times out,
        // so the batch result never reaches the screen. The journal is the
        // durable record — attach its live summary here, where the 30s
        // usage poll already refreshes, so the user can watch a batch
        // finish instead of staring at a frozen dialog.
        const windows = typeof quota === "number" ? [{
          name: "生图额度",
          balance: quota,
          unit: "张",
          // Both image models spend this one allowance.
          model: "image",
          ...(when ? { resetsAt: when } : {}),
        }] : [];
        try {
          const summary = latestBatchSummary();
          const active = isImporting();
          if (summary && (active || !summary.finished || Date.now() - new Date(summary.at).getTime() < 30 * 60 * 1000)) {
            const state = active && !summary.finished
              ? `进行中 ${summary.done}/${summary.total}`
              : `完成 ✓${summary.ok} ✗${summary.failed}`;
            windows.push({
              name: `最近导入 ${state}`,
              balance: summary.done,
              unit: `/${summary.total} 个`,
              model: "image",
              detail: summary.entries
                .map((e) => `${e.ok ? "✓" : "✗"} ${e.user}${e.error ? ` — ${String(e.error).slice(0, 60)}` : ""}`)
                .join("\n"),
            });
          }
        } catch {}
        return {
          plan,
          user: account.email,
          windows,
          ...(refreshError ? { error: refreshError } : {}),
        };
      },
    },
    provider: {
      id: POOL_PROVIDER,
      async models(_provider, { auth } = {}) {
        if (!auth || (auth.type !== "oauth" && auth.type !== "api")) return {};
        // The listing runs before any loader ever did (cold start, or an
        // account no request has touched), so sharedGetAuth is routinely
        // null and readAllAuthRows yields nothing. The models hook itself
        // is handed the scoped row in `auth` — that one is always real,
        // and one healthy account is all discovery needs. Merge both
        // sources; the scoped row wins the key either way.
        const scopedKey = `gptfree-pool#${auth.metadata?.poolSlot || "scoped"}`;
        const readRows = async () => {
          const all = await readAllAuthRows();
          return { ...(all && typeof all === "object" ? all : {}), [scopedKey]: auth };
        };
        return discoverPoolModels({
          readAuthRows: readRows,
          readVault: listPool,
          preferredSlot: slotFromAuth(auth),
        });
      },
    },
  };
};

/** Test seam: stop the sweep a started host left running. */
export function stopPoolSweepForTests() {
  try { sweepController?.stop(); } catch {}
  sweepController = null;
}

/** Test seam: reset the one-shot migration check. */
export function resetMigrationCheckForTests() {
  migrationChecked = false;
}
