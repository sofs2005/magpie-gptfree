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

test("auth.import honours the 100-account cap and ignores the abort signal", async () => {
  const s = stubs();
  const many = Array.from({ length: 120 }, (_, i) => line(`u${i}@example.com`)).join("\n");
  const out = await importAccountTexts([many], s);
  assert.equal(out.filter((r) => r.type === "success").length, 100);
  assert.ok(out.some((r) => /最多导入 100/.test(r.error || "")));

  // The host's abort signal fires on browser disconnect (frontend timeout),
  // not on a conscious cancel — so the batch must run to completion anyway.
  // Every verified account is already on disk by then (saveRowEarly).
  const controller = new AbortController();
  controller.abort();
  const finished = await importAccountTexts([line("x@example.com")], { ...stubs(), signal: controller.signal });
  assert.equal(finished[0].type, "success");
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
    // 一个放宽生图上限的开关（magpie option 宿主层只支持布尔，数字上限
    // 用单开关表达：开 → 16，关 → 默认 4；精确值走环境变量）。
    assert.deepEqual(keys.sort(), [
      "image-max-n-16",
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

test("import runs accounts concurrently but reports them in input order", async () => {
  const slow = (ms) => new Promise((r) => setTimeout(r, ms));
  const started = [];
  const login = async (account) => {
    started.push(account.email);
    // the second account is slower than the first: a serial implementation
    // would report a@ before b@; a concurrent one still must ORDER the
    // results by input, not completion.
    await slow(account.email.startsWith("a@") ? 120 : 10);
    return { tokens: { access: "tok-" + account.email } };
  };
  const verifyToken = async () => ({ accepted: true });
  const texts = ["a@x.com----pw----JBSWY3DPEHPK3PXP\nb@x.com----pw----JBSWY3DPEHPK3PXP\nc@x.com----pw----JBSWY3DPEHPK3PXP"];
  const t0 = Date.now();
  const results = await importAccountTexts(texts, { login, verifyToken, statsFile: null });
  const elapsed = Date.now() - t0;
  assert.equal(results.filter((r) => r.type === "success").length, 3);
  // input order preserved even though c finished before a
  assert.deepEqual(
    results.filter((r) => r.type === "success").map((r) => r.email),
    ["a@x.com", "b@x.com", "c@x.com"],
  );
  // three lanes ran in parallel: wall time is close to the slowest single
  // login, not the sum (serial would be 10+120+10 ≈ 140+ms plus overhead)
  assert.ok(elapsed < 400, `expected parallel completion, took ${elapsed}ms`);
});

test("a disconnected client still gets the whole batch imported", async () => {
  const login = async (account) => {
    await new Promise((r) => setTimeout(r, 80));
    return { tokens: { access: "tok-" + account.email } };
  };
  const verifyToken = async () => ({ accepted: true });
  const ctl = new AbortController();
  const accounts = Array.from({ length: 8 }, (_, i) => `u${i}@x.com----pw----JBSWY3DPEHPK3PXP`).join("\n");
  // simulate the frontend timeout: the request dies 30ms into the batch
  setTimeout(() => ctl.abort(), 30);
  const results = await importAccountTexts([accounts], {
    login, verifyToken, statsFile: null, signal: ctl.signal,
  });
  assert.equal(results.length, 8);
  // nothing is cancelled or dropped: every account is verified and saved
  assert.equal(results.filter((r) => r.type === "success").length, 8);
  assert.ok(!results.some((r) => /取消/.test(r.error || "")), "no account may be cancelled by client disconnect");
});
