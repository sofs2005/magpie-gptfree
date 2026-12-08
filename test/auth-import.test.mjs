import assert from "node:assert/strict";
import { test } from "node:test";
import { importAccountTexts } from "../lib/auth-import.mjs";
import { isImporting } from "../lib/importer.mjs";
import { GPTFreePoolPlugin, stopPoolSweepForTests } from "../index.mjs";
import { accountSlotTag, formatAccountSlotLabel, POOL_MARKER } from "../lib/pool-connection.mjs";

const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const line = (email) => `${email}----pass----${seed}`;

function jwt(exp) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify({ exp })).toString("base64url");
  return `${header}.${body}.sig`;
}

function stubs(overrides = {}) {
  const saved = [];
  return {
    saved,
    login: async (account) => ({ tokens: { access: jwt(Math.floor(Date.now() / 1000) + 3600) } }),
    verifyToken: async () => ({ accepted: true }),
    savePool: async (rec) => { saved.push(rec); },
    checkQuota: null,
    statsFile: null,
    resolveProxy: async () => "",
    ...overrides,
  };
}

test("auth.import admits parsed accounts as magpie success rows with poolSlot metadata", async () => {
  const s = stubs();
  const out = await importAccountTexts([line("one@example.com") + "\n" + line("two@example.com")], s);
  assert.equal(out.length, 2);
  for (const [i, email] of ["one@example.com", "two@example.com"].entries()) {
    const row = out[i];
    assert.equal(row.type, "success");
    // 原生化的 oauth 型行：凭证（access/refresh/expires/password/totp）随
    // 行落盘 —— magpie save() 的 ...extra 全保留；不再有 user/key 字段，
    // 也不再写 vault。
    assert.equal(typeof row.access, "string");
    assert.ok(row.access.length > 0);
    assert.equal(row.refresh, "");
    assert.equal(row.password, "pass");
    assert.equal(row.totp, seed);
    assert.equal(row.metadata.poolSlot, accountSlotTag(email));
    assert.equal(row.metadata.email, formatAccountSlotLabel(email));
    // magpie dedups rows by metadata.email — never the raw email.
    assert.ok(row.metadata.email.includes(email), "row metadata keeps the full email — masking is magpie UI's job");
  }
  assert.equal(s.saved.length, 0, "auth.import never writes the vault any more");
});

test("auth.import reports parse errors and login failures per line without blocking the batch", async () => {
  const s = stubs({
    login: async (account) => {
      if (account.email === "bad@example.com") throw new Error("DSH HTTP 登录失败：凭证无效");
      return { tokens: { access: jwt(Math.floor(Date.now() / 1000) + 3600) } };
    },
  });
  const text = [line("good@example.com"), line("bad@example.com"), "not-an-email-line"].join("\n");
  const out = await importAccountTexts([text], s);
  const successes = out.filter((r) => r.type === "success");
  const failures = out.filter((r) => r.type === "failed");
  assert.equal(successes.length, 1);
  assert.ok(failures.length >= 2, JSON.stringify(out));
  assert.ok(failures.some((r) => /凭证无效/.test(r.error)));
  assert.ok(failures.some((r) => /第 \d+ 行/.test(r.error)));
});

test("auth.import honours the 100-account cap and the abort signal", async () => {
  const s = stubs();
  const many = Array.from({ length: 120 }, (_, i) => line(`u${i}@example.com`)).join("\n");
  const out = await importAccountTexts([many], s);
  assert.equal(out.filter((r) => r.type === "success").length, 100);
  assert.ok(out.some((r) => /最多导入 100/.test(r.error || "")));

  const controller = new AbortController();
  controller.abort();
  const cancelled = await importAccountTexts([line("x@example.com")], { ...stubs(), signal: controller.signal });
  assert.equal(cancelled[0].type, "failed");
  assert.match(cancelled[0].error, /取消/);
});

test("an in-flight import exposes isImporting() so the sweep pauses", async () => {
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  const s = stubs({
    login: async () => {
      await gate;
      return { tokens: { access: jwt(Math.floor(Date.now() / 1000) + 3600) } };
    },
  });
  const running = importAccountTexts([line("slow@example.com")], s);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(isImporting(), true);
  release();
  await running;
  assert.equal(isImporting(), false);
});

test("the pool plugin declares auth.options switches and the native import hook", async () => {
  const plugin = await GPTFreePoolPlugin();
  try {
    assert.equal(typeof plugin.auth.import, "function");
    assert.ok(Array.isArray(plugin.auth.options));
    const keys = plugin.auth.options.map((o) => o.key);
    // 轮换四开关已删除（账号选择是 magpie 原生路由的职责）—— 额度巡检 +
    // 单次生图上限的预设开关组（magpie option 只有布尔类型，数字上限用
    // 互斥开关表达，最高勾选档生效）。
    assert.deepEqual(keys.sort(), [
      "image-max-n-12",
      "image-max-n-16",
      "image-max-n-4",
      "image-max-n-6",
      "image-max-n-8",
      "quota-sweep",
    ]);
    for (const option of plugin.auth.options) {
      assert.match(option.key, /^[a-z0-9_-]{1,40}$/);
      assert.equal(typeof option.label, "string");
    }
    assert.match(plugin.auth.importFrom, /TXT/);
  } finally {
    stopPoolSweepForTests();
  }
});

test("usage hook marks dead accounts with signIn expired instead of probing upstream", async () => {
  const plugin = await GPTFreePoolPlugin();
  try {
    const email = "dead@example.com";
    const slot = accountSlotTag(email);
    const statsStore = (await import("../lib/pool-stats.mjs")).createInMemoryStatsStore();
    const { markAccountDead } = await import("../lib/pool-stats.mjs");
    await markAccountDead(email, "account_deactivated", { statsStore });
    let probed = 0;
    const auth = { type: "api", metadata: { poolSlot: slot } };
    const result = await plugin.auth.usage(async () => auth, "gptfree-pool", {
      listPool: async () => [{ email, accessToken: "token" }],
      probeQuota: async () => { probed++; return { ok: true, imageQuota: 5 }; },
      statsStore,
    });
    assert.equal(result.signIn, "expired");
    assert.equal(result.error, "账号已被 OpenAI 停用，建议移除后重新导入");
    assert.deepEqual(result.windows, []);
    assert.equal(probed, 0, "dead accounts are never probed upstream");
  } finally {
    stopPoolSweepForTests();
  }
});
