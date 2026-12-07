# magpie-gptfree Web Session 续期 — 系统架构设计

> 作者：Bob（架构师） · 基于 PRD `docs/prd-session-renewal.md`
> 状态：已实现；VT-01/VT-02 均实测通过（2026-12-07 第二轮，真实账号端到端，见 §5.x）

---

## Part A：系统设计

### 1. 实现方案总述

#### 1.1 核心结论（对甲方「SSO 接力」方向的评估）

**采纳甲方方向作为首选方案（方案 A：SSO 接力建立 web session）**，理由：

1. 现有 `python/auth_worker.py` 的登录流程完成后，curl_cffi session 中已持有 auth.openai.com 域的 SSO 会话 cookie（密码 verify / MFA verify 均通过同一 session 完成，`__Secure-authjs.session-token` 类 cookie 随 200 响应种下）。**此时 auth.openai.com 域的登录态是热的**。
2. OpenAI 的统一认证（auth0-spa 风格）支持一次 SSO 会话服务多个 client_id。紧跟第二次 `/api/accounts/authorize`（chatgpt.com web 应用的 client_id），SSO 会话存在时应免密 302 跳转回 `redirect_uri`，在 chatgpt.com 域种下 `__Secure-next-auth.session-token`。
3. 成本极低：复用同一 curl_cffi Session（指纹、代理、TLS 完全一致），只加一次 GET authorize + 跟随重定向，不碰密码、不引入新依赖。
4. **关键参数修正**：现有第一次 authorize 带 `max_age=0`（强制本次必须重新输密码）。第二次 authorize **绝不能带 `max_age=0`**，否则 SSO 会话被视为过期、强制重新认证，接力失败。第二次 authorize 省略 `max_age`（或等效地不传），让 SSO 会话直接生效。

**风险与不确定性**（诚实声明）：chatgpt.com web 端当前使用的 OAuth client_id / redirect_uri / scope 的精确取值，仓库内无现成证据，公开资料（chatgpt2api、g2a 同源社区、next-auth 配置泄露）指向如下候选，但 OpenAI 可能已轮换。因此设为 **VT-01 技术验证任务**：

- 候选 client_id：`DRivsnm2Mu42T3KOpqdtwB3NYviHYzwD`（历史上 chatgpt.com web next-auth 使用的 Auth0 client，多个开源项目引用）
- 备选探测法：用任一有效账号浏览器登录 chatgpt.com，DevTools 观察 `https://auth.openai.com/authorize?client_id=...` 跳转链，直接抄取真实参数（工程师实测 10 分钟可确证）
- redirect_uri 候选：`https://chatgpt.com/api/auth/callback/openai`（next-auth 约定）或观测所得真实值
- scope：`openid profile email offline_access`

**降级方案（方案 B，如 VT-01 证明 SSO 接力不可行）**：登录拿到 platform token 后，用同一 curl_cffi session 直接 GET `https://chatgpt.com/`（浏览器导航语义 headers，复用 image_worker `_bootstrap_headers()`），携带 `Authorization` 不可用——web 站不接纳 Bearer 建立会话，所以方案 B 实际是「**用第一次 authorize 的 authorize code 换 web session**」不可行，真正的备选是：

- 方案 B1：第一次 authorize 时就把 `client_id` 换成 chatgpt.com web client（即 PRD 候选 b），一次登录同时产出 web session + web access_token，放弃 platform client。需 VT-02 验证 web token 能否被 `verifyAccessToken`（`/backend-api/codex/models`）与生图 worker 接受。
- 方案 B2：第二次 authorize 若遇 `interaction_required`（SSO 不接力），回退为不传 `max_age` 重放账号密码 verify 一次（session 已有 partial state，成本仍低于完整重登录）。

**最终架构决策**：

```
首次登录（TXT 账号）：
  auth_worker 新增 capture_session=true 参数
    → 现有密码登录流程（不变，max_age=0 保留）
    → 拿到 platform access_token 后
    → 同一 session 发起第二次 authorize（web client_id，无 max_age）
    → 成功：捕获 chatgpt.com 域 cookie，随 stdout JSON 返回
    → 失败/VT 未通过：仅记录 warning，不阻塞登录主链路（session 为增强，非必需）

续期（renewAccount）：
  优先级：refreshToken OAuth 刷新 → session cookie 换票 → 密码重登录
  session 换票：python image-style worker 新 action "refresh_session"
    → curl_cffi GET https://chatgpt.com/api/auth/session（带 cookie + 代理 + 指纹）
    → 解析 accessToken + Set-Cookie 轮换
    → 原子回写 vault（token 与 cookie 同一条 upsertPool 记录）
```

token 等价性：web session 换出的 access_token 是 chatgpt.com web 生态原生 token，与 image_worker 现有 `Authorization: Bearer` 用法同源（image worker 本来就是 web 客户端模拟）。`verifyAccessToken` 打的是 `/backend-api/codex/models`——web token 通常带有 `chatgpt_account_id` claim 即可通过；VT-02 验证，若不通过则 verify 对 session 换票路径降级为仅检查 JWT exp + 直接生图探测。

#### 1.2 框架与库选择

| 需求 | 选择 | 理由 |
|---|---|---|
| HTTP/TLS 指纹 | curl_cffi（已用） | 已有 IMPERSONATE 指纹，零新依赖 |
| Cookie 解析 | `http.cookies.SimpleCookie` / 手工解析 Set-Cookie | 标准库 |
| 加密存储 | 现有 pool-vault AES-256-GCM | 不改动加密层，只扩白名单 |
| 并发控制 | 现有 `authQueue`（串行）+ `pendingAuth`（同账号去重）+ vault `exclusive` | 足够：续期已全局串行，session 换票复用同一队列即可保证原子性 |
| IPC | 沿用 stdin/stdout JSON 单发进程模式 | 与 auth_worker/image_worker 一致 |

**不引入任何新的第三方依赖。**

### 2. 文件清单（新增 ✚ / 修改 ✎）

```
python/
  auth_worker.py              ✎ 登录后追加 SSO 接力捕获 web session
  session_worker.py           ✚ 新 worker：action=refresh_session / bootstrap_session
  utils/browser_profile.py    （不改，仅引用）
lib/
  session-renewal.mjs         ✚ JS 侧封装：runSessionRefresh / cookie 解析与序列化 / 熔断
  codex-pool.mjs              ✎ renewAccount 插入 session 路径 + 路径统计事件
  pool-vault.mjs              ✎ upsertPool 白名单扩展 session 字段
  dsh-http-auth.mjs           ✎ normalizeWorkerResult 透传 session cookie 字段
  importer.mjs                ✎ TXT 导入后落库时携带 session cookie
  web-oauth.mjs               ✎ OAuth 导入路径顺手从浏览器回调侧不可行时跳过（见 §5 说明）
  pool-stats.mjs              ✎ 续期路径命中率统计字段（轻量扩展）
docs/
  arch-session-renewal.md     ✚ 本文档
tests/ 或 test/               ✎ 按现有测试目录结构补充单测
```

### 3. 数据结构与接口

#### 3.1 Vault 记录 schema 扩展（pool-vault.mjs）

```mermaid
classDiagram
    class PoolRecord {
        +string email
        +string password
        +string totp
        +string accessToken
        +string refreshToken?
        +string idToken?
        +string authType?
        +string planType?
        +string sessionCookie?   "新增：chatgpt.com 域 cookie 串（加密存储）"
        +string sessionCookieAt? "新增：ISO8601 获取/轮换时间"
        +string sessionUA?       "新增：捕获时 UA（指纹一致性锚点）"
        +string sessionMeta?     "新增：JSON 字符串 {source,rotations,failCount}"
        +string updatedAt
    }
    class SessionWorkerInput {
        +string action  "refresh_session"
        +string session_cookie
        +string proxy
        +string user_agent?
    }
    class SessionWorkerOutput {
        +bool ok
        +string access_token
        +number expires_in?
        +string rotated_cookie  "完整重建的 cookie 串"
        +bool cookie_rotated
        +string error?
        +string error_kind?  "unauthorized|cf_challenge|network|invalid"
    }
    class AuthWorkerOutput {
        +bool ok
        +string access_token
        +string refresh_token
        +string session_cookie?  "新增"
        +string session_capture? "ok|skipped|failed:<reason>"
    }
    class SessionRenewalJS {
        +refreshSessionToken(account, opts) Promise~result~
        +parseSetCookies(headers) object
        +mergeCookieString(oldStr, setCookies) string
        +recordRenewalPath(email, path, ok) void
    }
    PoolRecord --> SessionWorkerInput : 输入派生
    SessionWorkerOutput --> PoolRecord : 原子回写
    SessionRenewalJS ..> SessionWorkerInput : spawn worker
```

#### 3.2 cookie 串格式约定

- 存 **完整 cookie header 串**：`__Secure-next-auth.session-token.0=xxx; __Secure-next-auth.session-token.1=yyy; cf_clearance=zzz`（分片按原名原样存储——HTTP 层面分片就是独立 cookie 名，服务端自行拼接；若服务端未分片则是裸名 `__Secure-next-auth.session-token=xxx`），分号空格分隔，与 curl_cffi `session.cookies` 导出格式一致。
- python worker 侧用简单解析重建 cookie jar，仅对 `.chatgpt.com` / `chatgpt.com` 域生效。
- **不持久化 oai-sc、oai-did 等 auth.openai.com 域 cookie**——换票链路用不到，减少存储面。
- `cf_clearance` 若响应中带出必须保留（与 IP 绑定）；单独存 `cf_clearance` 字段不必要，并入 cookie 串即可。

#### 3.3 renewAccount 优先级与熔断

```
1. refreshToken 存在 → OAuth refresh（现状不变）
2. sessionCookie 存在且 sessionFailCount < 3 → session 换票
   - 401/403 (unauthorized)：session 失效标记 failCount+=1（连续），回退路径 3
   - cf_challenge/网络错误：不计入 failCount，指数退避（1min/5min/15min），回退路径 3
   - 连续 3 次 unauthorized → 熔断 session 路径 24h，直接走密码
3. password 存在 → 现有密码重登录；成功后**顺带重新捕获 session**（auth_worker 本就做）
```

#### 3.4 IPC 契约（session_worker.py）

stdin（单行 JSON）：
```json
{"action":"refresh_session","session_cookie":"...","proxy":"http://...","user_agent":"..."}
```
stdout：
```json
{"ok":true,"access_token":"...","expires_in":3600,"rotated_cookie":"...","cookie_rotated":true}
```
错误：`{"ok":false,"error":"unauthorized","error_kind":"unauthorized"}`，error 不超过 120 字符，绝不泄漏 cookie/token 明文。

### 4. 程序调用时序

#### 4.1 首次 TXT 导入 + SSO 接力捕获

```mermaid
sequenceDiagram
    participant IMP as importer.mjs
    participant DSH as dsh-http-auth.mjs
    participant AW as auth_worker.py
    participant AUTH as auth.openai.com
    participant CGPT as chatgpt.com
    participant VAULT as pool-vault.mjs

    IMP->>DSH: loginHTTPAccount(account)
    DSH->>AW: spawn stdin {action:authenticate,...}
    AW->>AUTH: GET authorize (platform client, max_age=0)
    AW->>AUTH: POST password/verify (+MFA)
    AUTH-->>AW: continue_url + auth_code (SSO cookie 已种)
    AW->>AUTH: POST oauth/token
    AUTH-->>AW: platform access_token
    Note over AW: —— SSO 接力（新增）——
    AW->>AUTH: GET authorize (web client_id, 无 max_age)
    AUTH-->>AW: 302 → chatgpt.com/api/auth/callback (免密)
    AW->>CGPT: 跟随重定向链
    CGPT-->>AW: Set-Cookie __Secure-next-auth.session-token
    AW-->>DSH: stdout {ok, access_token, session_cookie}
    DSH-->>IMP: tokens + session_cookie
    IMP->>VAULT: upsertPool(含 sessionCookie/sessionCookieAt)
```

#### 4.2 过期续期换票 + 轮换回写 + 失败回退

```mermaid
sequenceDiagram
    participant POOL as codex-pool.mjs
    participant SR as session-renewal.mjs
    participant SW as session_worker.py
    participant CGPT as chatgpt.com
    participant VAULT as pool-vault.mjs
    participant DSH as 密码路径(dsh-http-auth)

    POOL->>POOL: renewAccount: accessToken 过期
    alt refreshToken 存在
        POOL->>POOL: refreshCodexToken（现状）
    else sessionCookie 存在且未熔断
        POOL->>SR: refreshSessionToken(account)
        SR->>SW: spawn {action:refresh_session, session_cookie, proxy}
        SW->>CGPT: GET /api/auth/session (cookie+指纹+代理)
        alt 200 + accessToken
            CGPT-->>SW: accessToken + Set-Cookie 轮换
            SW-->>SR: {ok, access_token, rotated_cookie}
            SR->>VAULT: upsertPool(同一记录原子写入 token+cookie)
            SR-->>POOL: 新 accessToken
        else 401/403 session 失效
            SR-->>POOL: unauthorized（failCount+1）
            POOL->>DSH: 回退密码重登录
            DSH-->>POOL: 新 token + 新 session_cookie（顺带重捕）
            POOL->>VAULT: upsertPool
        else CF 挑战/网络错误
            SR-->>POOL: cf_challenge（退避，不计 failCount）
            POOL->>DSH: 回退密码路径
        end
    else 仅密码
        POOL->>DSH: 密码重登录（现状）
    end
```

### 5. 待明确事项 / 假设

1. **VT-01（必修）**：chatgpt.com web OAuth client 参数确证。步骤：浏览器登录 chatgpt.com，DevTools Network 过滤 `authorize`，记录 client_id / redirect_uri / scope / 是否 PKCE；再用一个测试账号在 curl_cffi 中重放第二次 authorize，验证是否免密 302。预期产出：三组参数的确切值写入 `session_worker.py` 常量。若 SSO 不接力（返回登录页 HTML 而非 302），则采用方案 B1/B2（见 §1.1）。
2. **VT-02（必修）**：web session 换出的 token 与 platform token 等价性。步骤：手工用浏览器 session cookie 调 `/api/auth/session` 取 token → 用 `verifyAccessToken`（`/backend-api/codex/models`）探测 → 再用 image_worker `check_image_quota` 探测。若 codex models 拒绝，则 session 换票 token 仅用于 web 链路（生图/文本），verify 改为 `probeAccountImageQuota` 探测。

#### 5.x 技术验证结论（工程师 Alex 实测回填，2026-12-07，第二轮更新）

**VT-01 — 参数确证 + SSO 接力免密链路：✅ 完整确证（真实账号端到端实测通过）**。

第二轮实测（真实账号，密码+TOTP 均有效）推翻了第一轮的两个假设，务必以下列为准：

1. **自拼 authorize URL 不可行**：按文档原方案向 `/api/accounts/authorize` 拼 issuer+nonce+response_mode+state+PKCE 返回 **400 invalid_authorize_request**。web 端真实端点是 `https://auth.openai.com/oauth/authorize`，且 state/code_challenge 必须由 chatgpt.com next-auth 服务端签发并绑定 cookie——**正确链路是复刻 next-auth 握手**：
   ```
   GET  chatgpt.com/                          （浏览器导航语义 warm-up，否则 csrf 间歇性 CF 403）
   GET  chatgpt.com/api/auth/csrf             → csrfToken（同时种 cookie）
   POST chatgpt.com/api/auth/signin/openai    （form: csrfToken/callbackUrl/json=true）
        → {"url": "<服务端签发的 authorize url，含 state+code_challenge>"}
   GET  <url>&login_hint=<email>              → 307 直跳 callback → 302 落地 chatgpt.com
   ```
   实测 authorize 精确参数集：`audience=https://api.openai.com/v1`、`ccaps=login_methods chatgpt_login_finalizer_v1`、`client_id=app_X8zY6vW2pQ9tR3dE7nK1jL5gH`、`code_challenge(+S256)`、`device_id`、`redirect_uri=https://chatgpt.com/api/auth/callback/openai`、`response_type=code`、`scope=openid email profile offline_access model.request model.read organization.read organization.write`、`state`。**无 nonce、无 response_mode、无 issuer**。
2. **`login_hint=<email>` 必加**：不加则 302 到 `/choose-an-account` HTML 账户选择页，HTTP 客户端无法继续；加上后热 SSO session **307 直接跳 `chatgpt.com/api/auth/callback/openai` 带 code**——SSO 免密接力实锤成立。实现方式：握手拿到服务端 url 后直接 querystring 补丁 login_hint，实测有效。
3. **session cookie 是分片的**：实际种下 `__Secure-next-auth.session-token.0` / `.1`（next-auth 超长 cookie 分片）。收集/存储/发送/轮换全部按分片原名处理——HTTP cookie header 里分片就是独立 cookie 名，服务端自行拼接，所以存储串原样保存 `name.0=v0; name.1=v1` 即可。**轮换合并语义：服务端下发某分片家族的任意成员（或裸名）时，该家族全部旧分片必须整体被新集合替换**——否则旧 `name.2` 残留会使服务端拼接错位（已在 `session_worker.apply_set_cookies` 实现并测试）。
4. curl_cffi 注意点：`session.cookies` 无 `.list()` 方法，须迭代 `session.cookies.jar`；`cookies.set(name, value, domain=..., path=...)` 支持 domain/path kwargs。

**VT-02 — token 等价性：✅ 通过（同一真实账号端到端）**。实测链路全绿：

- 登录 + 捕获：`session_capture=ok`，cookie 串约 4.9KB，含 `__Secure-next-auth.session-token.0/.1` 分片。
- `session_worker refresh_session`：`ok=true`，返回新 access_token（JWT，含 `chatgpt_account_id` claim），`expires_in≈7776000`（90 天），`cookie_rotated=true`（服务端确实轮换，验证分片合并必要性）。
- `verifyAccessToken` 等价探测 `GET /backend-api/codex/models?client_version=0.164.0`（Bearer + chatgpt-account-id 头）：**200**，返回正常 models catalog——web 换票 token 与 platform token 在 codex 链路等价。
- `image_worker check_image_quota`：**ok=true**，返回 quota/restore_at/plan_type——生图链路等价。

第一轮备注（保留供溯源）：当时测试账号返回 `account_deactivated` 系账号本身问题，非链路问题；「自拼 authorize 400」当时未被识别，导致 B2 降级设计——现 B2 密码重放兜底保留但适配新握手流程（interaction_required 时重放密码验证后重跑握手链）。

**网络环境备注**：实测本机**直连** chatgpt.com / auth.openai.com 可达（200），甲方所述 socks5h://…:2260 代理实测不通（超时）；验证脚本均在 /tmp，未入库，报告中不出现 cookie/token 明文。
3. **OAuth 导入捕获简化决策**：web-oauth.mjs 走的是用户真实浏览器 + loopback 回调，插件侧拿不到浏览器 cookie jar。P1 简化方案：OAuth 导入成功后，若用户浏览器 jump链已结束，**用 password 路径没有、但 OAuth 有 refreshToken**——OAuth 账号本来就有 refreshToken 主链路，session 仅作备份。因此本期 P1 降级为：OAuth 账号**不主动捕获**，当 refreshToken 失效需密码重登且无密码时维持现状报错。若未来需要，可在回调页面注入 JS 读取（涉及用户浏览器，不推荐）。**此偏离 PRD R1.1 的字面要求，但作为架构师判断：OAuth 账号的 session 价值远低于 TXT 账号，捕获成本（浏览器自动化）远高于收益。已在风险节标注，供甲方复议。**
4. 假设：`upsertPool` 的进程内串行队列 + `authQueue` 全局串行已足够保证原子性（单进程宿主）。多进程并发仍是既有风险（README 已声明不支持），不在本期扩大。
5. 假设：cookie 轮换时 chatgpt.com 总会下发完整新 cookie 集；分片家族（`name.0/.1/…`）按家族整体替换（已实测验证，`session_worker.apply_set_cookies` 实现），其余名字按名覆盖合并。

### 6. 风险

| 风险 | 缓解 |
|---|---|
| OpenAI 轮换 web client 参数 / 关闭 SSO 接力 | VT-01 实测；session 捕获失败不阻塞登录；保留密码兜底 |
| cf_clearance 与 IP 绑定，代理漂移导致 403 | 换票强制走账号绑定代理（resolve_proxy 一致）；失败退避不轰炸 |
| cookie 串包含敏感字段泄露 | vault 加密；日志统一 `redactCookie()` 仅留键名+值前6后4 |
| session 换票 token 与 codex 不兼容 | VT-02 验证；不兼容时限定用途或回退 |

---

## Part B：任务分解

### 7. 依赖包

```
# 无新增第三方依赖。python 侧 curl_cffi 已在 requirements.txt。
# JS 侧全部 node 标准库 + 现有模块。
```

### 8. 任务列表（有序、按依赖）

| Task ID | 任务名 | 源文件 | 依赖 | 优先级 |
|---|---|---|---|---|
| T01 | 技术验证 VT-01/VT-02 + 参数固化 | docs/arch-session-renewal.md（补充验证结论）、python/session_worker.py（常量骨架）、python/utils/browser_profile.py（核对） | 无 | P0 |
| T02 | session_worker + JS 封装层 | python/session_worker.py、lib/session-renewal.mjs、lib/pool-vault.mjs（白名单扩展） | T01 | P0 |
| T03 | auth_worker SSO 接力捕获 + 导入链路贯通 | python/auth_worker.py、lib/dsh-http-auth.mjs、lib/importer.mjs | T01（可与 T02 并行） | P0 |
| T04 | renewAccount 三路优先级 + 熔断退避 + 统计 | lib/codex-pool.mjs、lib/pool-stats.mjs | T02、T03 | P0 |
| T05 | 测试 + 脱敏审计 + 文档收尾 | tests（session 相关单测）、docs/arch-session-renewal.md（更新实测结论）、README 补充 | T04 | P1 |

### 9. 共享知识（工程师必读）

```
- cookie 字段命名统一：vault 字段 sessionCookie（JS camelCase）/ worker IPC session_cookie（snake_case）
- 日志脱敏规范：cookie/token 输出 format `key=abcdef…wxyz`（前6后4）或 `[redacted]`；error 字符串超过 120 字符截断；worker stdout 不得包含上游 HTML body
- 指纹约定：所有 chatgpt.com 请求必须使用 utils/browser_profile.py 的 IMPERSONATE + USER_AGENT + SEC_CH_UA 三件套；session_cookie 捕获时的 UA 存入 sessionUA，换票时优先复用
- 代理约定：换票/捕获必须显式传账号 proxy，禁止依赖 resolve_proxy 的环境变量兜底漂移（除非账号本身无代理配置）
- 原子性：token 与 rotated cookie 必须同一次 upsertPool 写入，禁止分两次调用
- 熔断参数：连续 unauthorized 3 次熔断 session 路径 24h；cf/网络错误退避 1/5/15 分钟，不计 failCount
- IPC 契约：单发进程、stdin JSON ≤ 64KB、stdout 单行 JSON、进程不驻留
```

### 10. 任务依赖图

```mermaid
graph TD
    T01[T01 技术验证 VT-01/VT-02] --> T02[T02 session_worker + JS 封装]
    T01 --> T03[T03 SSO 接力捕获 + 导入贯通]
    T02 --> T04[T04 renewAccount 三路优先级]
    T03 --> T04
    T04 --> T05[T05 测试 + 脱敏审计 + 收尾]
```
