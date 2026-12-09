# magpie-gptfree（GPT Image Free）

[![license](https://img.shields.io/badge/license-MIT-16845c)](./package.json)
[![version](https://img.shields.io/badge/version-0.15.5-a36207)](./package.json)

[magpie](https://github.com/yetone/magpie) 插件：把一批 ChatGPT 账号批量导入成号池，提供聊天与 **GPT Image 2 / 2.6 系列生图**（含 GIF）。账号是 magpie 供应商页的原生账号行——移除即真删、路由用原生策略（额度优先/轮流/亲和性）、剩余生图额度直接显示在行旁边。

## 安装

magpie → 插件 → 发现 → 输入：

```
github:sofs2005/magpie-gptfree
```

## 导入账号

供应商（Providers）页 → GPT Image Free → 账号区的**文件导入**（支持选 TXT 或直接粘贴），每行一个账号：

```
邮箱----密码----TOTP密钥
```

分隔符 `----` / `---` 均可；可选第四段 access token、第五段 refresh token。单次最多 100 个，逐行显示成败。也可以走「网页登录授权」单个添加。

## 行为说明

- **路由**：magpie 原生策略全权调度；插件只在选中账号限流/无额度/死亡时故障转移到下一个可用账号。
- **Token 续期**：剩余寿命不足 10 分钟自动用密码+TOTP（或会话 Cookie / refresh_token）重登写回；失败指数退避（5min→30min→2h，连败 5 次停手）。
- **额度**：每 30 分钟后台巡检一次（供应商页「定时额度巡检」开关可关），生图按实际扣减，归零后重置时间前不再探测。
- **死账号**：被 OpenAI 停用的显示「需要重新登录」，建议移除；重新导入可复活误标账号。
- **代理**：读环境变量 `HTTPS_PROXY` / `HTTP_PROXY`（无认证 http(s) 代理）。

## CLI（无头服务器备用）

```bash
node bin/import.mjs list              # 列出账号
node bin/import.mjs remove <email>    # 删除账号
```

界面移除即真删（凭证随账号行一起删除），一般不需要 CLI。

## 免责声明

个人自用工具，与 OpenAI 无关。仅保存你本人有权使用的账号凭证，遵守服务条款；违规使用导致的封号等后果自负。凭证存于 magpie 本机 `plugin-auth.json`（与平台其他插件凭证同级）。

MIT License.
