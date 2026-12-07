# PRD：magpie-gptfree Web Session 续期能力

## 1. 项目信息

- Language: 中文
- 仓库: `magpie-gptfree`（Magpie 的 ChatGPT 号池插件）
- Project Name: `session_renewal`
- 原始需求复述：为插件号池增加基于 chatgpt.com web session cookie 的 access_token 续期链路，参考 g2a 项目做法——过期时 GET `https://chatgpt.com/api/auth/session` 换新 access_token 并回写轮换后的 session cookie，从而减少对密码重登录路径的依赖，降低风控触发概率；session 失效后回退现有密码重登录路径。

## 2. 产品定义

### Product Goals

1. **降低续期成本与风控暴露**：access_token 过期时优先走 web session 换票，全程不碰密码，减少 auth.openai.com 密码重登录的频次与账号风控概率。
2. **维持号池可用率**：session cookie 寿命（数周~数月）远长于 access_token（小时级），使 TXT 批量导入的账号在密码路径之外有一条低摩擦续期主链路，降低人工重新授权的发生率。
3. **凭证一致性与安全性**：cookie 轮换必须原子回写，cf_clearance 与出口 IP/代理绑定，浏览器指纹与现有 worker 保持一致；session cookie 按密码同等级的加密与脱敏标准存储处理。

### User Stories

1. As a 插件运维者，I want TXT 导入的账号在 access_token 过期后自动用 session cookie 换票，so that 账号可连续使用数周而无需重新登录、无需人工干预。
2. As a 插件运维者，I want session 换票失败/失效时自动回退到现有密码重登录路径，so that 单点失效不会导致账号掉线。
3. As a 插件运维者，I want OAuth 导入的账号"顺便"利用其天然存在的 session cookie 走同一续期链路，so that 两类账号享受一致的低风控续期体验。
4. As a 安全负责人，I want session cookie 在 vault 中加密存储、日志中脱敏输出，so that 凭证泄露风险不因为新增存储而扩大。
5. As a 插件运维者，I want 换票时复用账号绑定的代理与一致的浏览器指纹，so that 不因 IP/指纹漂移触发 Cloudflare 或 OpenAI 风控。

## 3. 技术规范

### Requirements Pool

#### P0 — Must have（TXT 导入账号 session 续期主链路）

- **R0.1 Session 建立/捕获（TXT 账号）**：TXT 导入走 auth.openai.com Platform OAuth 登录，全程不碰 chatgpt.com 网页会话，因此必须在登录流程中补充"建立/捕获 chatgpt.com web session"的步骤。候选方向（具体方案由架构师定，本 PRD 不限定）：
  - a) 密码登录成功拿到 access_token 后，追加一次 chatgpt.com 会话引导，在 chatgpt.com 域建立 session 并捕获 `__Secure-next-auth.session-token`；
  - b) 改用 chatgpt.com 的 OAuth client_id 登录流，天然产出 web session；
  - c) 架构师提出的其它等价方案。
  - 验收：任一 TXT 账号完成首次登录后，vault 中即存有可用 session cookie，且能用其成功调用 `/api/auth/session` 换取 access_token。
- **R0.2 Session 换票续期**：`renewAccount` 增加新的优先路径——存在 session cookie 时，python worker（curl_cffi）GET `https://chatgpt.com/api/auth/session`，解析返回的 access_token（及过期时间）写回号池。该路径优先级高于密码重登录，低于/平行于 refreshToken OAuth 刷新（具体顺序由架构师定，建议：refreshToken → session → 密码）。
- **R0.3 Cookie 轮换原子回写**：`/api/auth/session` 响应中的 `Set-Cookie` 轮换必须解析并**原子写回** vault，换票与回写视为一个事务；任何情况下不得出现"Bearer 用新 token、cookie 是旧值"的凭证不一致状态（g2a 已验证会导致 401）。并发换票受现有串行队列 + 同账号去重保护。
- **R0.4 Vault 存储扩展**：`lib/pool-vault.mjs` 白名单扩展 session cookie 字段（含 cookie 值、获取时间、可选的过期/轮换元数据），沿用 AES-256-GCM 加密。**session cookie 与密码同等级对待**：加密存储、内存中不留存超出必要时长、禁止写入明文备份/导出。
- **R0.5 代理绑定**：换票请求必须走该账号绑定的出口代理（与 cf_clearance/会话 IP 绑定一致），不得裸连或随机代理。
- **R0.6 失败回退**：session 换票返回 401/403 或 session 明确失效时，自动降级到现有密码重登录路径；密码路径也失败才报"需人工重新授权"。回退过程对调用方透明。
- **R0.7 日志脱敏**：所有日志中 session cookie、access_token 一律脱敏（仅保留前 6/后 4 或 hash 前缀），包括错误日志与 debug 输出。

#### P1 — Should have

- **R1.1 OAuth 导入账号顺手支持**：OAuth 导入走真实浏览器，天然有 session cookie，登录导入时一并捕获存入 vault，复用 R0.2 换票链路。捕获成本应低，不为此引入重型浏览器自动化。
- **R1.2 浏览器指纹一致性**：换票请求沿用 python worker 现有方案（curl_cffi impersonate + 固定 UA/sec-ch-ua），同一账号的指纹在各次请求间保持一致；不引入新的指纹生成逻辑。
- **R1.3 cf_clearance 处理**：如账号上下文中已有 cf_clearance，换票请求须携带且与出口 IP 匹配；记录 cf_clearance 失效场景供 P2 兜底使用。
- **R1.4 续期可观测性**：记录每次续期走了哪条路径（refreshToken/session/密码）、成功失败原因，供运维统计 session 链路命中率。

#### P2 — Nice to have

- **R2.1 CF 挑战兜底**：session 换票遇 Cloudflare 挑战（403/1020 等）时的识别、冷却重试与标记策略。
- **R2.2 Session 健康巡检**：低频后台任务用 `/api/auth/session` 探测 session 活性，提前发现失效账号。
- **R2.3 Session 寿命统计**：统计各账号 session 存活时长分布，为号池运营提供数据。

### UI Design Draft

无独立 UI 需求。如 Magpie 宿主有账号管理界面，建议（P2）在账号条目上展示"续期方式/最近续期路径/session 状态"标识；本期不强制。

### 安全要求汇总（贯穿 P0）

| 项 | 要求 |
|---|---|
| 存储 | session cookie 必须 AES-256-GCM 加密落盘（vault），与密码同级 |
| 传输 | 仅发往 chatgpt.com 域，必须走账号绑定代理 |
| 日志 | 全链路脱敏，禁止明文输出 cookie/token |
| 内存 | 使用后及时释放，不长期驻留明文 |
| 一致性 | 换票+回写原子化，禁止新旧凭证混用 |

### Open Questions

1. TXT 账号 session 建立具体选哪条路线（引导 vs chatgpt.com OAuth 流）？——架构师决策，PRD 不限定。
2. refreshToken、session、密码三条路径的精确优先级与冷却/去重策略？
3. session cookie 是否需要存全部 `Set-Cookie` 还是仅 `__Secure-next-auth.session-token`（g2a 做法需确认）？
4. cf_clearance 在现有 TXT 登录流程中是否已产生/可捕获，还是本期仅透传不主动获取？
5. 换票失败的熔断与重试间隔（避免对 chatgpt.com 高频请求触发风控）？
6. 多账号并发时代理池与 IP 绑定关系是否已有现成抽象可复用？
