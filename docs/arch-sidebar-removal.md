# 去除侧边栏 GUI、迁入 magpie 原生机制 — 迁移设计

> 主理人（齐活林）直接产出，宿主契约已对照 magpie-src 源码核实
> 状态：待工程师实现

## 1. 宿主契约核实结论（magpie-src 实证）

| 契约 | 结论 | 出处 |
|---|---|---|
| `auth.import` | 插件实现 `auth.import(texts, {signal})`，magpie 账号页出现原生导入入口，文案"Choose or paste"——**支持文件选择和粘贴**；返回数组每项 `{type:"success"/"failed", user, error/...}`，上限 IMPORT_MOST=100；每个账号独立成行，失败逐个展示 | internal/plugin/host.js importFiles/importOf、app.js:12603 |
| `auth.options` | 布尔开关数组 `[{key,label,description?,default?,confirm?,labels?,descriptions?,placement?}]`，key `[a-z0-9_-]{1,40}`，最多 16 个；插件运行时经 `input.magpie.option(provider, key)` 读取，变更即时生效无需重启；`placement:"top"` 显示在账号区下方 Routing 上方 | host.js optionsOf/1485 行 |
| usage `signIn` 字段 | 合法值 `expired/kept/renewed`；返回 `expired` → magpie 标记账号 lapsed，显示「需要重新登录」+重新登录/移除按钮；`renewed`/干净读取解除；error 匹配 `/(?i)sign-in has (expired|lapsed)|sign in again/` 也触发 lapsed | plugin_usage.go signInGone、host.js:3292 |
| OAuth method | web-oauth.mjs 走 loopback 127.0.0.1:1455 独立监听，**不依赖 gui-service**，不受影响 | lib/web-oauth.mjs |
| magpie.page/actions | package.json `magpie.page` + `magpie.actions` 声明侧边栏，删除即下线 | package.json |

## 2. 迁移映射

| 旧（侧边栏） | 新 |
|---|---|
| TXT 批量导入 wizard | `auth.import` 原生钩子（支持粘贴） |
| strategy 三枚举 | 两个布尔 options：`round-robin`、`quota-first`（都关 = 原 preferred 行为；互斥校验插件内做，同开时 quota-first 优先并在 description 写明） |
| skipRateLimited | option `skip-rate-limited`（默认开） |
| respectPreferredSlot | option `respect-preferred-slot`（默认开） |
| prioritySlots | **删除**。magpie 账号顺序+开关即路由；升级时丢弃该数据 |
| sweep 设置 | **简化为硬编码默认**（enabled、30min、stale 120min、pauseDuringImport）+ 一个 option `quota-sweep`（默认开）控制总开关；pool-settings.json 中 sweep 段废弃 |
| 死账号徽章 | usage hook 返回 `signIn:"expired"` + error 写明"账号已被 OpenAI 停用，建议移除后重新导入" |
| 成功/失败统计、logs 页、stats 页 | **删除**（magpie Usage 页有按账号统计；pool-events.jsonl 文件保留） |
| network.proxy 输入框 | **无 UI 替代**（options 只有布尔）。proxy 解析顺序保持：HTTPS_PROXY 等环境变量。在 plugin README 说明。pool-settings.json 的 network.proxy 仍读（向后兼容）但不再有写入入口 |

## 3. settings 迁移逻辑

```
resolveRotationSettings 新优先级：
  magpie option（input.magpie.option 可读到时）
    → 旧 pool-settings.json 值映射（strategy:"roundRobin"→round-robin=on 等）
    → 默认
首次启动时若读到旧 pool-settings.json rotation 段，映射后用后即弃（json 文件保留但不写回）
```

> **已知限制（QA 实证，接受现实）**：magpie host 的 `optionValue` 永远返回 boolean——用户从未设置过时回退到 option 声明的 `default`，插件**无法区分**「用户没设过」和「用户显式设了 false」。因此在 magpie 宿主内运行时，legacy pool-settings.json 的 rotation 映射分支实际是**不可达的**：magpie option 总是先命中，升级用户旧的 strategy 选择会**静默重置为开关默认值**，需要在供应商编辑页手动重配（四个布尔开关，成本极低）。该限制已在 README 升级说明中写明。
>
> legacy 映射代码**保留**：在 magpie 之外的环境（openCode、独立脚本、单元测试等没有 `input.magpie` 的宿主）中 `magpieOption()` 返回 undefined，fallback 仍然生效，旧文件里的 rotation 配置在那条路径上依然有意义。

## 4. 文件清单

**删除**：
- `gui/` 整个目录（app.js/dashboard.html/entry.html/entry.js/style.css/icon.svg——icon.svg 注意 magpie.page.icon 引用它，插件主 icon 用根目录 icon.svg）
- `lib/gui-service.mjs`
- `lib/native-file-dialog.mjs`（仅 file picker 用）
- package.json `magpie.page`、`magpie.actions`、files 里 "gui"、check 里 gui 相关

**修改**：
- `index.mjs`：删除 GPTFreeGuiPlugin 导出（或改为 no-op？——**决策：直接删除**，插件清单里没有 page 就不会被加载）；`auth` 增加 `import` 钩子 + `options` 声明；usage hook 死账号返回 signIn:"expired"
- `lib/codex-pool.mjs`：rotation 设置读取改为 options 优先；prioritySlots 逻辑删除
- `lib/pool-settings.mjs`：简化或废弃（评估后：保留读取向后兼容，不再写入）
- `lib/quota-sweep.mjs`：改为进程内定时器驱动（检查现在是否经 HTTP 调 gui-service——`startSweeper` 的宿主），定时器直接在插件 host 启动
- `lib/provider-native-signin.mjs`：nativeImportMethod 重写为 `auth.import` 契约；webOAuthMethod 检查 gui-service 依赖解除
- `README.md` 更新

**新增**：
- 测试：import 钩子、options 读取、迁移映射、死账号 signIn expired

## 5. auth.import 实现设计

```
auth.import(texts, { signal }):
  for each text:
    解析行（email----password----totp 格式，复用 importer.mjs 解析）
    批量登录复用现有 loginHTTPAccount（python auth_worker，含 SSO 接力捕获）
    每个账号 upsertPool + probe quota（异步可接受，复用现有逻辑）
    返回 [{type:"success", user: email, ...} / {type:"failed", user, error}]
  注意 100 上限、signal 取消、单账号失败不阻塞整批（现有 importer 已是这个语义）
  magpie 侧每个 success 成为独立账号行 → 需要与 pool-connection.mjs 的 slot 机制对齐：
  现有 claimSlotKey/sync 机制是把 vault 账号同步为 magpie 账号行。
  auth.import 原生路径下 magpie 自己创建账号行——需要研究返回结构里如何携带
  key/metadata（poolSlot！），使 loader 的 slotFromAuth 能识别。
  ★这是唯一的技术风险点：host.js keptAs(r) 保留了什么字段，metadata 能否透传。
  工程师实现时先读 host.js 2900-2960 行确认，必要时用最小字段验证。
```

## 6. sweep 进程内驱动

```
index.mjs 插件初始化时启动 setInterval（30min）+ 启动时立即跑一次（延迟 1-2min 避让启动高峰）
直接调 runQuotaSweep（in-process），不再经 HTTP
pauseDuringImport：导入进行中跳过（importer 暴露 isImporting() 标志）
```

## 7. 风险

1. auth.import 返回结构与 poolSlot metadata 透传——实现前必须先核实（见 §5★）
2. 用户失去粘贴外的 GUI 批量进度展示（magpie 原生有自己的进度展示，可接受）
3. proxy 失去 UI 输入入口——README 写清环境变量用法；GUI 输入过的旧值因 pool-settings.json 保留读取而继续生效
4. 升级后旧 settings 平滑映射，用户无感

## 8. 任务列表

| 序 | 任务 | 依赖 |
|---|---|---|
| T1 | 核实 host.js auth.import 返回结构 metadata 透传（读 magpie-src host.js keptAs/signInKey） | 无 |
| T2 | auth.import 钩子 + 批量登录复用 + 账号行/vault 同步 | T1 |
| T3 | auth.options 声明 + rotation 读取改造 + 旧设置映射 + prioritySlots 删除 | 无 |
| T4 | usage 死账号 signIn expired | 无 |
| T5 | sweep 进程内定时器 | 无 |
| T6 | 删除 GUI：gui/、gui-service.mjs、native-file-dialog.mjs、GPTFreeGuiPlugin、package.json 声明、webOAuth/nativeImport 的 server 依赖解除 | T2-T5 |
| T7 | 测试 + README + 收尾 | T6 |
