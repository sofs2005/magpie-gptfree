/**
 * 号池账号来源层（auth row 优先 + vault 兜底）。
 *
 * 凭证的单一事实来源是 magpie 的 plugin-auth.json 账号行（oauth 型，
 * refresh 放真实 refresh_token 或空串，password/totp/sessionCookie 等
 * 自定义字段经 save() 的 ...extra 原样落盘，host.js:2755-2757）。
 *
 * 存量用户的 vault（pool.enc.json）保留为只读凭证源：迁移期内账号的
 * 凭证读取是双层 —— 存在同 email 的 auth row 时以 row 为准（用户重新
 * 导入后新凭证生效），否则用 vault。vault 中所有账号都有对应 auth row
 * 后归档为 .migrated，彻底退役。
 *
 * 写回约束（host.js:1348-1365）：client.auth.set 整个 body 覆盖、不合并，
 * 所以 writeback 必须从旧 row 全字段 spread 构造 —— makeRowWriteback 是
 * 唯一实现，测试锁定。
 */
import { rename } from "node:fs/promises";
import { join } from "node:path";
import { listPool, poolDir } from "./pool-vault.mjs";
import { POOL_PROVIDER } from "./pool-connection.mjs";
import { accessClaims } from "./credentials.mjs";

/** 判断一个 auth row 是否属于本 provider。 */
export function isPoolAuthRow(key) {
  return typeof key === "string" &&
    (key === POOL_PROVIDER || key.startsWith(POOL_PROVIDER + "#"));
}

/**
 * auth row → 号池领域账号对象（与历史 vault record 同形，供
 * codex-pool / chatgpt-web-* / renewal 全部下游路径无差别消费）。
 * access 字段与 JWT exp 对齐：row.expires 缺失时从 token 解析。
 *
 * @param {object} row plugin-auth.json 里的一行
 * @param {string} key 行 key（gptfree-pool / gptfree-pool#xxxxxx）
 */
export function rowToAccount(row, key = "") {
  if (!row || typeof row !== "object") return null;
  const md = row.metadata && typeof row.metadata === "object" ? row.metadata : {};
  const slot = typeof md.poolSlot === "string" ? md.poolSlot : "";
  const accessToken = typeof row.access === "string" ? row.access : "";
  if (!accessToken) return null;
  const email = decodeRowEmail(row, accessToken);
  const account = {
    email,
    password: typeof row.password === "string" ? row.password : "",
    totp: typeof row.totp === "string" ? row.totp : "",
    accessToken,
    // oauth 行的 refresh 字段就是真实 refresh_token（TXT 导入为空串；
    // 网页 OAuth 授权为 Codex refresh_token）。
    refreshToken: typeof row.refresh === "string" ? row.refresh : "",
    poolSlot: slot,
    authRowKey: key,
    source: "auth-row",
  };
  if (typeof row.expires === "number" && Number.isFinite(row.expires)) {
    account.expiresAt = row.expires;
  }
  for (const k of ["idToken", "authType", "kind", "planType",
    "chatgptAccountId",
    "sessionCookie", "sessionCookieAt", "sessionUA", "sessionMeta"]) {
    if (typeof row[k] === "string" && row[k]) account[k] = row[k];
  }
  return account;
}

/** row 的可读邮箱：优先 JWT 的 email claim，其次 metadata 里的完整邮箱。 */
export function decodeRowEmail(row, accessToken = "") {
  const claims = accessClaims(accessToken || row?.access || "");
  // OpenAI's access tokens keep the address in the profile claim, not at
  // the top level ("https://api.openai.com/profile".email) — reading only
  // claims.email was the bug that orphaned every oauth row in the wild.
  const who = String(
    claims?.email ||
    claims?.["https://api.openai.com/profile"]?.email ||
    ""
  ).trim().toLowerCase();
  if (who.includes("@")) return who;
  // Top-level email written by v0.15.1+ rows — survives even a masked label.
  if (typeof row?.email === "string" && row.email.includes("@")) {
    return row.email.trim().toLowerCase();
  }
  const md = row?.metadata;
  if (typeof md?.emailRaw === "string" && md.emailRaw.includes("@")) {
    return md.emailRaw.trim().toLowerCase();
  }
  // Rows built before the masking was lifted store the label in
  // metadata.email; when the label itself carries the full address
  // ("name@host · slothex") the email part is recoverable. A masked label
  // ("na***@host · slothex") is not — those rows need metadata.emailRaw.
  if (typeof md?.email === "string") {
    const head = md.email.split("·")[0].trim().toLowerCase();
    if (head.includes("@") && !head.includes("*")) return head;
  }
  return who;
}

/**
 * vault record → 补齐完整字段的领域账号对象（source: "vault"）。
 * vault 是扁平结构，直接透传并标记来源。
 */
export function vaultRowToAccount(record) {
  if (!record || typeof record.email !== "string") return null;
  return {
    ...record,
    email: record.email.trim().toLowerCase(),
    source: "vault",
    authRowKey: "",
  };
}

/**
 * 枚举号池全部账号：auth rows（按 metadata.poolSlot —— 邮箱哈希 —
 * 排序，稳定但任意，与用户拖拽顺序无关：authCopy() 的行序是文件插入
 * 序、键序是字母序，拖拽态对插件不可见）优先，vault 中无对应 auth row
 * （按 email 去重）的兜底在后。
 *
 * @param {object} opts
 * @param {object} opts.authRows authCopy() 无参返回的全量 rows（可空）
 * @param {object[]} opts.vaultRows listPool() 返回的 vault 行（可空）
 * @returns {{accounts: object[], rowKeys: Map<string,string>}}
 *   rowKeys: email → auth row key（仅 auth-row 来源）
 */
export function mergePoolAccounts({ authRows = null, vaultRows = null } = {}) {
  const accounts = [];
  const rowKeys = new Map();
  const seen = new Set();
  const rows = [];
  if (authRows && typeof authRows === "object") {
    for (const [key, row] of Object.entries(authRows)) {
      if (!isPoolAuthRow(key)) continue;
      if (row?.type !== "oauth" && row?.type !== "api") continue;
      const account = rowToAccount(row, key);
      if (!account || !account.email.includes("@")) continue;
      // metadata.poolSlot 缺失或格式不对的行排在最后。
      const slot = account.poolSlot || "\uffff" + key;
      rows.push([slot, key, account]);
    }
    rows.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    for (const [, key, account] of rows) {
      if (seen.has(account.email)) continue;
      seen.add(account.email);
      rowKeys.set(account.email, key);
      accounts.push(account);
    }
  }
  if (Array.isArray(vaultRows)) {
    for (const record of vaultRows) {
      const account = vaultRowToAccount(record);
      if (!account || !account.email.includes("@")) continue;
      if (seen.has(account.email)) continue;
      seen.add(account.email);
      accounts.push(account);
    }
  }
  return { accounts, rowKeys };
}

/**
 * 构建 auth row 回写 body：旧 row 全字段 spread + 领域账号字段覆盖。
 * host.js 不合并，任何遗漏的自定义字段都会丢 —— 这是唯一构造入口。
 *
 * @param {object} oldRow 当前 plugin-auth.json 行（深拷贝）
 * @param {object} account 领域账号对象（renewal 后的新状态）
 */
export function buildRowWriteback(oldRow, account) {
  const base = oldRow && typeof oldRow === "object" ? { ...oldRow } : { type: "oauth" };
  base.type = "oauth";
  base.refresh = typeof account.refreshToken === "string" ? account.refreshToken
    : (typeof base.refresh === "string" ? base.refresh : "");
  base.access = account.accessToken;
  // JWT exp（秒）→ ms。expires 缺省宁可留旧值也不写 NaN。
  const claims = accessClaims(account.accessToken || "");
  const expSec = Number(claims?.exp);
  if (Number.isFinite(expSec) && expSec > 0) {
    base.expires = expSec * 1000;
  } else if (typeof base.expires !== "number") {
    base.expires = 0;
  }
  base.password = typeof account.password === "string" ? account.password : "";
  base.totp = typeof account.totp === "string" ? account.totp : "";
  for (const k of ["idToken", "authType", "kind", "planType",
    "chatgptAccountId",
    "sessionCookie", "sessionCookieAt", "sessionUA", "sessionMeta"]) {
    const value = account[k];
    if (typeof value === "string" && value) base[k] = value;
    else delete base[k];
  }
  // metadata 必须保留（magpie 的 whoOf/settle 认 metadata.email，loader
  // 认 metadata.poolSlot）——spread 里已在，这里仅防御缺失。
  if (!base.metadata || typeof base.metadata !== "object") {
    base.metadata = oldRow?.metadata && typeof oldRow.metadata === "object"
      ? { ...oldRow.metadata } : {};
  }
  return base;
}

/**
 * 构造一个注入到 renewAccount 的 save 回调：
 *  - vault 来源账号：写回 vault（upsertPool），迁移期行为不变；
 *  - auth-row 来源账号：经 client.auth.set 写回（仅当 scope 对得上 —
 *    调用方负责在 usage hook 内使用；failover 路径不能用它，见
 *    codex-pool 的 failover 注释）。
 *
 * @param {object} opts
 * @param {object} opts.client magpie ctx.client（auth.set）
 * @param {string} opts.provider provider id（POOL_PROVIDER）
 * @param {object} opts.oldRow 当前 scope 行的深拷贝
 * @param {function} [opts.saveVault] vault 写回（默认 upsertPool）
 */
export function makeAccountPersist({ client = null, provider = POOL_PROVIDER, oldRow = null, saveVault = null } = {}) {
  return async (record) => {
    if (record?.source === "auth-row" && client?.auth?.set && oldRow) {
      const body = buildRowWriteback(oldRow, record);
      await client.auth.set({ path: { id: provider }, body });
      return { updated: true, total: 1 };
    }
    if (typeof saveVault === "function") {
      return saveVault(record);
    }
    // 默认静默丢弃 —— 跨 scope 写回会写错账号，宁可不持久化。
    return { updated: false, total: 0 };
  };
}

/**
 * vault 归档检测：vault 非空且每个 vault 账号都有对应 auth row 时，
 * 把 pool.enc.json 改名为 pool.enc.json.migrated（不删除 —— 回滚保险）。
 * 返回 { archived, remaining, total }；never throws。
 */
export async function archiveVaultIfMigrated({ authRows = null, root = poolDir(), log = () => {} } = {}) {
  const out = { archived: false, remaining: 0, total: 0 };
  try {
    let vaultRows = [];
    try { vaultRows = await listPool({ root }); } catch { return out; }
    if (!Array.isArray(vaultRows) || !vaultRows.length) return out;
    out.total = vaultRows.length;
    if (!authRows || typeof authRows !== "object") {
      out.remaining = vaultRows.length;
      return out;
    }
    const rowEmails = new Set();
    for (const [key, row] of Object.entries(authRows)) {
      if (!isPoolAuthRow(key)) continue;
      const email = decodeRowEmail(row);
      if (email) rowEmails.add(email);
    }
    const unmigrated = vaultRows.filter((r) => {
      const email = String(r?.email || "").trim().toLowerCase();
      return email && !rowEmails.has(email);
    });
    out.remaining = unmigrated.length;
    if (unmigrated.length) return out;
    const src = join(root, "pool.enc.json");
    await rename(src, src + ".migrated");
    out.archived = true;
    log(`vault 已全部迁移到 magpie 账号行，pool.enc.json 归档为 .migrated（可手动删除）`);
    return out;
  } catch {
    return out;
  }
}
