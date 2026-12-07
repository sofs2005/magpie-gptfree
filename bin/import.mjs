#!/usr/bin/env node
import { runBatch } from "../lib/importer.mjs";
import { listPool, removePool } from "../lib/pool-vault.mjs";
import { removeAccountStats, defaultStatsFile } from "../lib/pool-stats.mjs";
import { formatAccountSlotLabel } from "../lib/pool-connection.mjs";

const args = process.argv.slice(2);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const showHelp = () => {
  console.log(`Magpie GPTFree standalone batch importer

用法：
  npx magpie-gptfree --file accounts.txt --dry-run
  npx magpie-gptfree --file accounts.txt --i-own-these-accounts --mode pool
  node bin/import.mjs --file accounts.txt --i-own-these-accounts

账号管理（CLI 是无头服务器的高级/备用路径：写入 vault。凭证的单一事实
来源是 magpie 账号行 —— 在 magpie 账号页重新导入一次即完成迁移，
vault 中全部账号都有对应账号行后自动归档退役）：
  node bin/import.mjs list                      列出 vault 里的账号（邮箱打码）
  node bin/import.mjs remove <email> [more...]  删除 vault 凭证与统计数据

可选：
  --proxy http://127.0.0.1:7890        指定可信的 HTTP(S) 代理
  --dry-run                            只检查 TXT 格式（不登录）
  --skip-invalid                       跳过格式错误行，仅导入有效账号
  --mode pool                          仅支持独立 HTTP Token 号池（默认）
  --i-own-these-accounts               确认账号归属/管理权
  --help                               查看帮助

TXT 格式：邮箱----密码----TOTP密钥[----邮箱链接/Token][----RefreshToken]；没有 2FA 可仅填邮箱----密码。
注：本版本沿用 DSH 后台 HTTP 密码 + TOTP 授权，不打开登录浏览器；额外上游验证可能导致该账号授权失败。
`);
};

if (args.includes("--help") || args.includes("-h")) { showHelp(); process.exit(0); }

const sub = args[0];

if (sub === "list") {
  const rows = await listPool();
  if (!rows.length) {
    console.log("vault 为空，没有已导入的账号。");
    process.exit(0);
  }
  console.log(`vault 共 ${rows.length} 个账号（本机 CLI，邮箱完整显示以便复制删除）：`);
  for (const row of rows) {
    const auth = row.refreshToken ? "网页授权" : row.sessionCookie ? "会话续期" : "密码登录";
    console.log(`  ${row.email}  (${formatAccountSlotLabel(row.email)}, ${auth})`);
  }
  console.log(`\n要彻底删除某个账号：node bin/import.mjs remove <完整邮箱>`);
  process.exit(0);
}

if (sub === "remove") {
  const emails = args.slice(1).filter((x) => !x.startsWith("-"));
  if (!emails.length) {
    console.error("用法：node bin/import.mjs remove <email> [more...]");
    process.exit(2);
  }
  let failed = 0;
  for (const raw of emails) {
    const email = String(raw).trim().toLowerCase();
    if (!EMAIL_RE.test(email)) {
      console.error(`跳过 ${raw}：不是合法邮箱格式`);
      failed++;
      continue;
    }
    try {
      const result = await removePool(email);
      await removeAccountStats(email, { statsFile: defaultStatsFile() }).catch(() => {});
      if (result.removed > 0) {
        console.log(`已删除 ${formatAccountSlotLabel(email)}（凭证 + 统计；剩余 ${result.total} 个账号）。下次 sync 不会再重建该行。`);
      } else {
        console.log(`${formatAccountSlotLabel(email)} 不在 vault 中，无需删除。`);
      }
    } catch (err) {
      console.error(`删除 ${formatAccountSlotLabel(email)} 失败：${String(err?.message || err).slice(0, 160)}`);
      failed++;
    }
  }
  if (failed) process.exitCode = 1;
  process.exit(0);
}

const get = (key) => { const i = args.indexOf(key); return i >= 0 ? args[i + 1] : ""; };
const file = get("--file") || args.find((x) => !x.startsWith("-") && !args[args.indexOf(x) - 1]?.startsWith("--"));
if (!file) { showHelp(); process.exitCode = 2; }
else {
  try {
    const result = await runBatch({
      file,
      mode: get("--mode") || "pool",
      proxy: get("--proxy") || "",
      skipInvalid: args.includes("--skip-invalid"),
      dryRun: args.includes("--dry-run"),
      consent: args.includes("--i-own-these-accounts"),
      onProgress: ({ state, email, line, reason }) => {
        console.log(`第 ${line} 行 ${email}: ${state}${reason ? " (" + reason + ")" : ""}`);
      },
    });
    if (args.includes("--dry-run")) {
      for (const item of result.ready) console.log(`第 ${item.line} 行 ${item.email} · ${item.has2FA ? "TOTP" : "无 TOTP"}`);
      for (const err of result.invalid) console.log(`第 ${err.line} 行：${err.reason}`);
      console.log(`有效 ${result.total}，重复 ${result.duplicates}，错误 ${result.invalid.length}`);
      if (result.invalid.length) process.exitCode = 2;
    } else {
      console.log(`模式: ${result.mode}; 成功: ${result.added}/${result.total}; 复用有效 Token: ${result.reused}; 失败: ${result.failed.length}，重复: ${result.duplicates}`);
      if (result.failed.length) process.exitCode = 1;
    }
  } catch (err) {
    console.error(String(err?.message || "导入失败"));
    process.exitCode = 2;
  }
}
