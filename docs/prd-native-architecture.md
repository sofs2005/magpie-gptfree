# PRD: magpie-gptfree 全面原生化重构

## 1. 项目信息

- **Language**: 中文
- **Programming Language**: Node.js（magpie 插件，ESM）
- **Project Name**: magpie_gptfree_native_architecture
- **版本基线**: v0.12.0（侧边栏 GUI 已退役，迁入 magpie 原生 auth.import/options/usage）

### 原始需求复述

当前架构存在两个核心问题：

1. **凭证双存储导致"移除是假的"**：插件自建 vault（`pool-vault.mjs`）加密存储凭证，magpie 删除账号行只删 `plugin-auth.json`，vault 残留凭证会在下次 sync 时重建账号行，用户在 magpie 界面点"移除"永远删不掉账号。
2. **插件内轮换与 magpie 原生路由重复**：每个 vault 账号在 magpie 里都是独立账号行，原生路由本可调度，但插件 fetch 内部又有自己的 round-robin/quotaFirst/preferred 轮换，双层路由互相打架。

解决方案：**凭证迁入 magpie auth row、删除自建 vault；插件放弃主动轮换，退化为"可用性过滤器"**，由 magpie 原生路由统一调度。

## 2. 产品定义

### Product Goals

1. **单一事实来源**：凭证只存于 magpie auth row，账号行的增删改即凭证的增删改，消除双存储不一致问题。
2. **路由归一**：账号选择完全交给 magpie 原生路由（额度优先/轮流/权重/速度 + 会话亲和 + 429 rest），插件只做可用性过滤与 failover，消除双层路由冲突。
3. **零数据丢失迁移**：vault 存量用户首次启动自动迁入 auth rows，不丢号、不需要用户手工干预。

### User Stories

1. As a **magpie 用户**，I want 在 magpie 界面点"移除"账号后凭证被真正删除，so that 账号不会在下次 sync 时死灰复燃。
2. As a **magpie 用户**，I want 图像生成请求的账号调度由 magpie 原生路由统一决定，so that 路由行为与其他插件一致、可预期，不会出现双层打架。
3. As a **存量用户**，I want 升级后 vault 里的账号自动迁移到新存储且全部可用，so that 我不需要重新导入任何账号。
4. As a **运维用户**，I want CLI（list/remove/import）继续可用且操作的是新存储，so that 批量管理和排障 workflow 不中断。
5. As a **magpie 用户**，I want 死账号被标记后能通过重新导入复活，so that 凭证过期有明确的修复路径。

## 3. 技术规范

### Requirements Pool

#### P0（Must have）

| # | 需求 | 验收标准 |
|---|------|----------|
| P0-1 | **凭证存储迁入 auth row**：password/totp/sessionCookie 作为自定义字段存放于 magpie 账号行 auth 对象；删除自建 vault 的读写路径 | magpie auth.import 返回的对象原样落库；代码中不存在对 `pool-vault.mjs` 存储的读取依赖 |
| P0-2 | **移除即真删**：magpie 界面删除账号行后，凭证随之消失，sync 不再重建该账号 | 删除账号行 → 重启/触发 sync → 账号不出现；vault 中无残留副本被用于重建 |
| P0-3 | **token/cookie 续期回写**：续期后的新 access token / sessionCookie 通过 `client.auth.set` 回写账号行 | 续期后 auth row 内字段更新；账号已被删除时写入被抑制、不报错、不重建 |
| P0-4 | **vault → auth rows 自动迁移**：首次启动检测 vault 存量数据，逐条迁入 auth rows，完成后 vault 停用/归档 | 迁移后账号数一致；每个账号的凭证字段完整；迁移幂等（重复启动不重复导入）；迁移失败有日志且不丢原数据 |
| P0-5 | **删除插件内主动轮换**：移除 round-robin/quotaFirst/preferred 轮换逻辑及对应开关（round-robin / quota-first / skip-rate-limited / respect-preferred-slot） | fetch 路径中无主动选号逻辑；配置项从 options schema 中移除 |
| P0-6 | **插件退化为可用性过滤器**：magpie 原生路由选定账号（scope）后，插件仅在该账号不可用（死/quota=0/429 冷却）时按 magpie 账号列表顺序 failover 到下一个可用账号 | 正常情况使用 magpie 选定账号；scope 账号不可用时自动 failover；全部不可用时报明确错误 |
| P0-7 | **usage hook 喂数**：quota/balance 数据继续通过 usage hook 上报，供原生路由权重使用 | 原生路由能观察到各账号额度差异并据此调度 |

#### P1（Should have）

| # | 需求 | 验收标准 |
|---|------|----------|
| P1-1 | **CLI 适配新存储**：`bin/import.mjs` 的 list/remove/import 操作 auth rows 而非 vault | list 显示与 magpie 界面一致；remove 与界面删除效果一致；import 走 auth.import 通道 |
| P1-2 | **死账号复活逻辑适配**：signIn expired 的死账号标记写入 auth row metadata，重新导入同 email 时复用/更新原账号行而非新建 | 重新导入后死标记清除，不产生重复账号行 |
| P1-3 | **保留 quota-sweep 开关**：定时刷新 quota 数据喂给原生路由（magpie 原生不具备的能力） | 开关默认可配置；sweep 结果反映到 usage 上报 |
| P1-4 | **sessionCookie SSO 接力迁移**：SSO 接力逻辑保留，读写目标改为 auth row | SSO 流程端到端可用 |
| P1-5 | **429 限流 rest 标记**：账号级 429 冷却状态对 failover 逻辑可见 | 冷却中的账号被 failover 跳过，冷却后恢复可用 |

#### P2（Nice to have）

| # | 需求 | 验收标准 |
|---|------|----------|
| P2-1 | vault 归档文件清理命令/文档指引 | 文档说明归档文件位置及手动删除方法 |
| P2-2 | 迁移报告（成功/跳过/失败计数）输出到日志或 CLI | 迁移后可见汇总信息 |
| P2-3 | 配置迁移：旧轮换开关存在时启动警告并忽略 | 用户旧配置不导致启动失败 |

### UI Design Draft

无新增 UI。沿用 magpie 原生界面：

- 账号管理：magpie 账号列表（每账号一行，含 quota/状态）
- 插件配置：options schema 仅保留 quota-sweep 等必要开关，轮换相关开关移除

### Open Questions

1. **vault 加密密钥处理**：迁移后 vault 文件是就地删除还是归档保留？归档保留多久、是否需用户确认？（建议：重命名为 `.migrated` 归档，不自动删）
2. **sessionCookie 等敏感字段在 auth row 中的暴露面**：magpie 界面/API 是否会明文展示 auth 对象自定义字段？是否需要标记为 secret 或由 magpie 侧脱敏？
3. **failover 顺序细节**："按 magpie 账号列表顺序"是否足够，还是需要按 quota 降序？（倾向：简单按列表顺序，额度感知交给原生路由）
4. **并发请求下的 failover 一致性**：同一 scope 账号被并发判死时是否需要短期缓存判定结果避免重复探测？
5. **迁移期间版本回滚**：若用户升级后回滚到 v0.12.0，已迁入 auth rows 的凭证旧版本读不到，是否需要文档说明回滚风险？
6. **import 幂等键**：auth.import 以什么作为账号唯一键（email？）以避免重复导入产生重复账号行？
