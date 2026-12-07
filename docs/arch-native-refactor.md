# 全面原生化重构 — 架构设计

> 主理人产出（架构师 subagent 两次超时，契约已由主理人在 magpie-src 逐行核实）
> 输入：docs/prd-native-architecture.md

## 1. 宿主契约核实结论（host.js 实证，带行号）

| # | 契约 | 结论 | 出处 |
|---|---|---|---|
| 1 | auth row 存储 | `plugin-auth.json`，**明文 JSON**（与其他插件 oauth token 同等暴露）。`save()` 对 oauth 型结果保留 `refresh/access/expires` + **所有其他顶层自定义字段**（spread `...extra`）；api 型只保留 `key` + `metadata` | host.js:2752-2763 |
| 2 | **凭证放 auth row 的正确方式**：`auth.import` 返回 `{type:"success", refresh, access, expires, password, totp, sessionCookie, sessionCookieAt, sessionMeta, metadata:{email,poolSlot}}`——走 oauth 分支，自定义字段全部落盘 | host.js:2755-2757 |
| 3 | 插件读凭证 | 每个钩子（loader/usage/models/checkin）的 `getAuth()` → `authCopy(key)` 返回本 scope 账号的**完整 row 深拷贝**（含自定义字段）。`authCopy()` 无参调用返回**全部**行（跨账号访问的唯一途径） | host.js:1024,3207,3276 |
| 4 | scope 内拿当前账号 key | `input.magpie.account(provider)` → `keyFor(provider)` → scope 的 key。插件初始化时捕获该函数 | host.js:1227-1233,1485 |
| 5 | `client.auth.set` 续期回写 | 写**当前 scope 账号**，整个 body 覆盖、不合并（自定义字段必须在写回对象里原样带上，否则丢失！）；账号被删后写入被抑制 | host.js:1348-1365 |
| 6 | 账号行 key 由宿主生成 | `freshKey()` = `provider` 或 `provider#xxxxxx` 随机，**插件不能选择 key**。去重靠 `settle()` 匹配 `whoOf`（= `metadata.email`）——同 email 重复导入复用同一行 | host.js:1245,1267,2913 |
| 7 | fetch 无 failover 钩子 | magpie 选中账号 A 后调 `loader` 返回的 `fetch`，插件只有一个 fetch 闭包。跨账号 failover 只能在闭包内自己做：读全部 auth rows（authCopy 无参）、按 stats 过滤、换 token 重发。**failover 账号的 token 续期不能 auth.set**（会写错 scope 账号）——续期统一交给 sweep/usage 路径，fetch failover 只用现有 token，过期即跳过该账号 | host.js:3438,fetchAs |
| 8 | usage windows 喂原生路由 | `windows[].balance`（无 used 的预付余额语义）会让原生 Smart/usage/pace 路由在同 provider 同 unit 账号间"剩多者优先"（#3950）。`used`(0-100) 百分比也参与。**usage hook 返回什么，原生路由就用什么** | host.js:3232-3260 |
| 9 | apiKey 型 loader 特殊逻辑 | `if (!opts.apiKey && stored?.type === "api") opts.apiKey = stored.key`——type api 的 key 自动变 apiKey。我们用 oauth 型，`key` 字段就是我们的 POOL_MARKER 语义需要 loader 自己处理 | host.js:3209 |

## 2. 目标架构

```
┌─ magpie 原生层 ────────────────────────────────────────┐
│ plugin-auth.json: 每个账号一行                          │
│   gptfree#ab12cd: {                                    │
│     type:"oauth", refresh:"", access:"<jwt>", expires, │
│     password, totp, sessionCookie?, sessionCookieAt?,  │
│     sessionMeta?,                                      │
│     metadata:{ email, poolSlot }                       │
│   }                                                    │
│ 原生路由（额度优先/轮流/亲和性/rest）调度这些行          │
└────────────────────────────────────────────────────────┘
┌─ 插件层（纯执行 + 领域状态）──────────────────────────┐
│ stats（pool-stats.json，不变）：quota/dead/429冷却/用量  │
│   —— quota 经 usage hook 喂给原生路由                    │
│ fetch 闭包：scope 账号可用→直接用；不可用→failover       │
│   到下一个可用账号行（按 magpie 账号顺序）               │
│ sweep：遍历 auth rows 刷新 quota + 续期 token（auth.set  │
│   写回，scope=该账号——sweep 怎么进 scope 见 §4.3）       │
└────────────────────────────────────────────────────────┘
vault：退役（迁移后归档 .migrated）
```

## 3. 删除清单

| 删除 | 说明 |
|---|---|
| rotation 四开关（round-robin/quota-first/skip-rate-limited/respect-preferred-slot） | 原生路由替代；quota-sweep 开关保留 |
| codex-pool.mjs 内全部主动轮换逻辑（pickSlot/rotate/preferredSlot 排序） | 退化为"可用性过滤 + magpie 顺序 failover" |
| lib/pool-vault.mjs 读写路径 | 迁移后只读归档 |
| lib/pool-connection.mjs sync/claimSlotKey 机制 | 账号行由 auth.import 原生创建，不再需要"同步 vault→行" |
| bin/import.mjs remove 子命令 | magpie 移除即真删（CLI import 改为引导用原生导入，见 §6） |
| pool-settings.mjs rotation 映射 | legacy 死代码一并清 |

## 4. 核心设计

### 4.1 auth.import 改造（lib/auth-import.mjs）

返回结构改为 oauth 型：
```js
{
  type: "success",          // host 识别用
  refresh: "",              // 无 refresh token 概念，置空串走 oauth 分支
  access: tokens.access,
  expires: <jwt exp ms>,
  email, password, totp,    // 自定义字段，save() 全保留
  sessionCookie?, sessionCookieAt?, sessionMeta?,
  metadata: { email, poolSlot }
}
```
注意：`refresh:""` 空串——`"refresh" in r` 为真即走 oauth 分支。风险：magpie 的 staleAccess/oauth 自动续期逻辑看到 oauth 型可能尝试 `auth.refresh`——我们没有 refresh 钩子则跳过（需核实 auth.refresh 缺失时行为；若 magpie 报错则改走 api 分支 + key 放 access token，credentials 全进 metadata）。**工程师实现第一步先实证这条**。

### 4.2 loader + fetch 闭包（index.mjs + lib/codex-pool.mjs）

```js
async loader(getAuth) {
  const auth = await getAuth();           // scope 账号完整 row
  if (!auth?.access) return {};
  return {
    baseURL: CODEX_BASE, apiKey: POOL_MARKER,
    fetch: (input, init) => poolFetch(input, init, {
      getAuth,                            // ★传入，failover 时 authCopy() 枚举全部行
      scopedAuth: auth,                   // magpie 选中的账号
    }),
  };
}
```

poolFetch 新逻辑（替代全部轮换）：
```
1. candidates = [scoped slot] + 其他行按 magpie 账号顺序
   （authCopy() 全量 → filter provider 前缀 → metadata.poolSlot 排序）
   —— 顺序即用户在 Providers 里拖拽的顺序，原生语义
2. 过滤：stats deadAt / quota===0 / rateLimitedUntil 未过 → 跳过
3. 逐个尝试：token 未过期直接用；过期 → 跳过（不在这里续期，见 §1#7）
4. 首个成功即返回；记录 stats（用量/429/quota 扣减）照旧
```

### 4.3 token 续期的新家

现状 renewal 在 probeAccountImageQuota/renewAccount 内，依赖 vault 读凭证+写 vault。改造：
- 凭证读：改从 auth row（usage/probe 钩子内 getAuth 或 authCopy）
- 写回：**usage hook 在 scope 内运行，续期发生在 usage 探测时**，`client.auth.set`（loader 无此 API——loader 的写回走 OpenCode 原生 token 保存："Run in the account's scope, a token it renews is saved to that account"，host.js:3268 注释指 usage hook 场景）。实现：usage hook 内若 token 过期，先 loginHTTPAccount 续期，再把新 row 通过 captured `ctx.client.auth.set` 写回（**必须带全部自定义字段**，host.js 不合并！）
- sweep 进程内遍历：authCopy() 拿全部行，对每个过期账号……**问题**：sweep 不在任何账号 scope 内，auth.set 会写到 `provider` 裸 key！解决方案：sweep 不直接写 token，而是**把过期账号标记进 stats.needsRenewal**，等 magpie 下次轮询该账号 usage 时（30s cadence，必进 scope）在 usage hook 内完成续期+写回。sweep 只负责 quota 探测（用现有 token，不过期即可用）

### 4.4 vault 迁移（首次启动）

```
插件加载时（GPTFreePoolPlugin）：
1. listPool() 读 vault；空→跳过
2. authCopy()（经捕获的 getAuth 无参调用——插件加载时无 scope，
   需核实能否调用；不能则用 client.auth 相关 API 或延迟到首次 loader）
3. 对每个 vault 账号：若已存在同 email 行（whoOf 匹配）→跳过；
   否则**无法直接建行**（插件无跨 scope 写账号 API！keyFor 无 scope 时返回
   provider 裸 id，写 set 会互相覆盖）
```

**★ 关键约束**：插件没有"创建账号行"的 API（host.js 只有 sign-in 流程建行）。所以 vault 迁移**不能自动建行**。替代方案：
```
迁移路径改为"导入即用"：
- auth.import 不再写 vault，直接返回 auth row（magpie 建行）✓ 新用户无 vault
- 存量用户：插件启动时检测 vault 非空且无对应 auth 行 → 在 magpie 日志/
  Usage 错误里提示"请重新导入账号"太粗暴。更好：vault 保留为只读凭证源，
  loader/usage 对新旧两种来源都兼容（auth row 优先，vault 兜底），用户在
  magpie 界面重新导入一次即完成迁移（email 幂等，复用同一行）。vault 在
  所有账号都有对应 auth 行后自动归档 .migrated
```
这样无数据丢失、无静默迁移风险、用户操作成本是一次重新粘贴导入。

### 4.5 usage hook 改造

基本不变（仍按 slot 查 stats），改动点：
- 账号信息来源：auth row（getAuth）优先；vault 兜底（迁移期）
- 续期触发：token 过期且 stats 无 deadAt → loginHTTPAccount 续期 → auth.set 写回全字段 → 用新 token 探测
- signIn expired 逻辑不变

### 4.6 sweep 改造

- 遍历来源改为 authCopy() 全部行（迁移期+vault 兜底）
- 只探测 quota，不续期 token（写回难题 §4.3）
- token 过期账号标记 stats.needsRenewal，usage 轮询时续期

## 5. CLI 适配（bin/import.mjs）

- `import`：改为输出提示"请使用 magpie 账号页的原生导入（粘贴或选文件）"？——不好，CLI 对无头服务器有价值。**保留 CLI import**：写 vault 照旧（vault 兜底机制仍在），插件启动时 vault 账号经 loader 可用，用户下次在界面任意导入后归档。remove/list 保留操作 vault。**简化决策：CLI 行为不变**，只是定位变为"高级/无头备用路径"，README 说明

## 6. stats 不变

pool-stats.json 按 slot key，与存储搬迁无关。dead/quota/429/事件日志全部保留。

## 7. 时序（mermaid 省略细节，工程师按上述文字实现）

- 导入：粘贴 TXT → auth.import → loginHTTPAccount → 返回 oauth 型 row → magpie 建行（auth.set 语义自动）→ quota probe 后台
- 请求：magpie 原生路由选账号 → loader(scope) → fetch 闭包 → scoped 可用?用:failover → 上游
- 续期：usage 轮询(30s) 发现 token 过期 → 密码+TOTP 重登 → auth.set 全字段写回 → 探测 quota 返回 windows
- 移除：magpie 删行 → 凭证随 plugin-auth.json 删除 → stats 残留条目无碍（sweep 遍历行而非 stats，孤儿 stats 定期清理可 P2）

## 8. 风险

| 风险 | 缓解 |
|---|---|
| oauth 型空 refresh 触发 magpie 自动续期异常 | 工程师第一步实证；备选 api 型 + metadata 全量 |
| auth.set 覆盖丢自定义字段 | 写回工具函数统一从旧 row spread 构造，测试锁定 |
| 插件加载时无 scope 无法枚举 auth rows | 实证 authCopy() 无参在 loader/usage 内可用即可（都在 scope 内运行，authCopy() 无参本来就能用）；迁移检测放首次 loader |
| sweep 不能写 token | needsRenewal 标记 + usage hook 内续期（§4.3） |
| 版本回滚 | README 写明 0.13 数据不向后兼容（0.12 读 vault 仍在，回滚其实可用——vault 归档前）。归档后回滚需手动恢复 |
| failover 账号 token 过期被跳过导致池子缩小 | usage 30s 轮询会逐个续期，自愈 |

## 9. 任务列表

| 序 | 任务 | 依赖 |
|---|---|---|
| T1 | 实证：oauth 型空 refresh 的 magpie 行为 + authCopy() 无参可用性（小脚本/spike） | — |
| T2 | auth.import 返回 oauth 型 row + 凭证字段；不再写 vault | T1 |
| T3 | 凭证读取层抽象（auth row 优先/vault 兜底）替换 codex-pool/quota-sweep/provider-native-signin 的 listPool 依赖 | T2 |
| T4 | poolFetch 轮换删除 → 可用性过滤 + magpie 顺序 failover | T3 |
| T5 | usage hook 续期 + auth.set 写回工具（全字段 spread）+ needsRenewal | T3 |
| T6 | sweep 遍历 auth rows；不续期只标记 | T3 |
| T7 | 删除：四开关、轮换逻辑、sync/claimSlotKey、vault 写路径、remove CLI；迁移检测+归档 | T4-T6 |
| T8 | web-oauth.mjs 适配（oauth 行直接建行，不再 vault+sync） | T3 |
| T9 | 测试 + README | 全部 |
