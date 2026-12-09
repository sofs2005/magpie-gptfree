import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  archiveVaultIfMigrated,
  buildRowWriteback,
  decodeRowEmail,
  isPoolAuthRow,
  makeAccountPersist,
  mergePoolAccounts,
  rowToAccount,
  vaultRowToAccount,
} from "../lib/pool-accounts.mjs";
import { upsertPool } from "../lib/pool-vault.mjs";
import { orderFailoverCandidates } from "../lib/codex-pool.mjs";
import { accountSlotTag } from "../lib/pool-connection.mjs";
import { GPTFreePoolPlugin, resetMigrationCheckForTests, stopPoolSweepForTests } from "../index.mjs";

const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
function jwt(delta, email = "a@example.com") {
  return [
    Buffer.from('{"alg":"RS256","typ":"JWT"}').toString("base64url"),
    Buffer.from(JSON.stringify({
      exp: Math.floor(Date.now() / 1000) + delta, email,
      "https://api.openai.com/auth": { chatgpt_account_id: "acct123" },
    })).toString("base64url"),
    "signature",
  ].join(".");
}

/** Build a magpie oauth auth row the way host.js save() would persist it. */
function authRow(email, { delta = 3600, slot = true, extra = {} } = {}) {
  return {
    type: "oauth",
    refresh: "",
    access: jwt(3600, email),
    expires: Math.floor(Date.now() / 1000) * 1000 + delta * 1000,
    password: "row-password",
    totp: seed,
    metadata: slot ? { email: "masked · abc12345", poolSlot: accountSlotTag(email) } : {},
    ...extra,
  };
}

// --- rowToAccount / mergePoolAccounts: auth-row first, vault fallback ----

test("rowToAccount maps an auth row into the domain account shape", () => {
  const row = authRow("map@example.com", {
    extra: { sessionCookie: "cookie-value", sessionCookieAt: "2026-01-01T00:00:00Z", planType: "free" },
  });
  const account = rowToAccount(row, "gptfree-pool#ab12cd");
  assert.equal(account.email, "map@example.com");
  assert.equal(account.password, "row-password");
  assert.equal(account.totp, seed);
  assert.equal(account.refreshToken, "");
  assert.equal(account.poolSlot, accountSlotTag("map@example.com"));
  assert.equal(account.authRowKey, "gptfree-pool#ab12cd");
  assert.equal(account.source, "auth-row");
  assert.equal(account.sessionCookie, "cookie-value");
  assert.equal(account.planType, "free");
  assert.ok(account.expiresAt > Date.now());
});

test("isPoolAuthRow accepts only this provider's rows", () => {
  assert.equal(isPoolAuthRow("gptfree-pool"), true);
  assert.equal(isPoolAuthRow("gptfree-pool#ab12cd"), true);
  assert.equal(isPoolAuthRow("openai"), false);
  assert.equal(isPoolAuthRow("other#gptfree-pool"), false);
  assert.equal(isPoolAuthRow(""), false);
});

test("mergePoolAccounts: auth rows in poolSlot order first, vault-only accounts after", () => {
  const rows = {
    "gptfree-pool#b": authRow("bravo@example.com"),
    "gptfree-pool#a": authRow("alpha@example.com"),
    "openai": { type: "oauth", access: "foreign" }, // other provider: ignored
  };
  // Vault duplicates alpha (must be deduped away) plus one vault-only account.
  const vaultRows = [
    vaultRowToAccount({ email: "alpha@example.com", password: "old", totp: seed, accessToken: jwt(3600, "alpha@example.com") }),
    vaultRowToAccount({ email: "vault-only@example.com", password: "v", totp: seed, accessToken: jwt(3600, "vault-only@example.com") }),
  ];
  const { accounts, rowKeys } = mergePoolAccounts({ authRows: rows, vaultRows });
  // Auth rows come first (poolSlot-ordered), vault-only leftovers last; the
  // vault duplicate of alpha is deduped away in favour of the auth row.
  const emails = accounts.map((a) => a.email);
  assert.equal(emails.length, 3);
  assert.ok(emails.includes("alpha@example.com") && emails.includes("bravo@example.com"));
  assert.equal(emails[2], "vault-only@example.com");
  assert.deepEqual([...emails.slice(0, 2)].sort(), ["alpha@example.com", "bravo@example.com"]);
  assert.equal(accounts.find((a) => a.email === "alpha@example.com").source, "auth-row");
  assert.equal(accounts[2].source, "vault");
  assert.equal(rowKeys.get("alpha@example.com"), "gptfree-pool#a");
});

test("decodeRowEmail falls back to metadata.emailRaw when the token has no email", () => {
  const tokenless = { type: "oauth", access: "", metadata: { emailRaw: "Manual@Example.com" } };
  assert.equal(decodeRowEmail(tokenless), "manual@example.com");
  assert.equal(decodeRowEmail(authRow("claim@example.com")), "claim@example.com");
});

// --- failover order: magpie account order, scoped first ------------------

test("failover order is scoped-first then magpie account-list order", () => {
  const accounts = [
    { email: "one@example.com", accessToken: jwt(3600, "one@example.com"), source: "auth-row" },
    { email: "two@example.com", accessToken: jwt(3600, "two@example.com"), source: "auth-row" },
    { email: "three@example.com", accessToken: jwt(3600, "three@example.com"), source: "auth-row" },
  ];
  const scoped = orderFailoverCandidates(accounts, { scopedSlot: accountSlotTag("two@example.com") });
  assert.deepEqual(scoped.map((a) => a.email), ["two@example.com", "one@example.com", "three@example.com"]);
  // Unknown / missing scoped slot: input order preserved.
  const unscoped = orderFailoverCandidates(accounts, { scopedSlot: accountSlotTag("nobody@example.com") });
  assert.deepEqual(unscoped.map((a) => a.email), ["one@example.com", "two@example.com", "three@example.com"]);
  // And it is STABLE across calls — no rotation state exists any more.
  for (let i = 0; i < 3; i++) {
    assert.equal(
      orderFailoverCandidates(accounts, { scopedSlot: accountSlotTag("two@example.com") })[0].email,
      "two@example.com",
    );
  }
});

// --- buildRowWriteback: auth.set 全字段写回（host.js 不合并）---------------

test("buildRowWriteback preserves every custom field while replacing tokens", () => {
  const oldRow = {
    type: "oauth",
    refresh: "",
    access: "old-token",
    expires: 111,
    password: "keep-me",
    totp: seed,
    sessionCookie: "session-abc",
    sessionCookieAt: "2026-01-01T00:00:00Z",
    sessionMeta: '{"source":"sso_relay"}',
    metadata: { email: "masked · abc12345", poolSlot: accountSlotTag("writeback@example.com") },
    // A future magpie/host or plugin field we don't even know about must
    // survive the writeback — spread-first construction is the only way.
    unknownFutureField: "still-here",
  };
  const account = {
    email: "writeback@example.com",
    accessToken: jwt(3600, "writeback@example.com"),
    refreshToken: "",
    password: "keep-me",
    totp: seed,
    sessionCookie: "rotated-cookie",
    sessionCookieAt: "2026-02-02T00:00:00Z",
  };
  const body = buildRowWriteback(oldRow, account);
  assert.equal(body.type, "oauth");
  assert.equal(body.access, account.accessToken);
  assert.ok(body.expires > Date.now(), "JWT exp drives expires, in milliseconds");
  assert.equal(body.password, "keep-me");
  assert.equal(body.totp, seed);
  assert.equal(body.sessionCookie, "rotated-cookie");
  assert.equal(body.sessionCookieAt, "2026-02-02T00:00:00Z");
  // sessionMeta is NOT in the renewed account → deleted, not left stale.
  assert.equal("sessionMeta" in body, false);
  // metadata must survive untouched: whoOf/settle and the loader need it.
  assert.deepEqual(body.metadata, oldRow.metadata);
  // The point of the spread-first contract: unknown fields never dropped.
  assert.equal(body.unknownFutureField, "still-here");
});

test("makeAccountPersist writes auth-row accounts through client.auth.set", async () => {
  const writes = [];
  const client = {
    auth: {
      set: async (payload) => { writes.push(payload); },
    },
  };
  const oldRow = authRow("persist@example.com");
  const persist = makeAccountPersist({ client, provider: "gptfree-pool", oldRow });
  const record = {
    email: "persist@example.com",
    source: "auth-row",
    accessToken: jwt(3600, "persist@example.com"),
    password: "p", totp: seed, refreshToken: "",
  };
  const result = await persist(record);
  assert.equal(result.updated, true);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].path.id, "gptfree-pool");
  assert.equal(writes[0].body.access, record.accessToken);
  assert.equal(writes[0].body.totp, seed, "custom fields ride along in full");
  assert.deepEqual(writes[0].body.metadata, oldRow.metadata);
});

test("makeAccountPersist never silently writes auth rows when no scope client is present", async () => {
  const persist = makeAccountPersist({ client: null, provider: "gptfree-pool", oldRow: null });
  const record = { email: "x@example.com", source: "auth-row", accessToken: "tok" };
  const result = await persist(record);
  // Dropping the write is the correct failure mode: a scope-free auth.set
  // would hit the bare provider key and corrupt a random account.
  assert.equal(result.updated, false);
});

// --- usage hook: vault fallback + needsRenewal 续期写回 --------------------

test("usage hook serves vault accounts during the migration window", async () => {
  resetMigrationCheckForTests();
  stopPoolSweepForTests();
  const plugin = await GPTFreePoolPlugin();
  const email = "legacy@example.com";
  const slot = accountSlotTag(email);
  // The magpie row exists but carries no credentials yet (user has not
  // re-imported); the vault copy must be used instead.
  const row = { type: "oauth", access: "", metadata: { poolSlot: slot } };
  const vaultAccount = {
    email, password: "vault-pass", totp: seed,
    accessToken: jwt(3600, email),
  };
  let probedWith = null;
  const out = await plugin.auth.usage(async () => row, null, {
    listPool: async () => [vaultAccount],
    resolveProxy: async () => "",
    probeQuota: async (account) => {
      probedWith = account;
      return { ok: true, imageQuota: 9, restoreAt: null, planType: "free" };
    },
    statsStore: null,
  });
  assert.equal(probedWith?.email, email);
  assert.equal(probedWith?.source, "vault", "migration-window reads come from the vault");
  assert.equal(out.windows.length, 1);
  assert.equal(out.windows[0].balance, 9);
});

test("usage hook renews an expired auth-row token and writes back the full row", async () => {
  resetMigrationCheckForTests();
  stopPoolSweepForTests();
  const writes = [];
  const plugin = await GPTFreePoolPlugin({
    client: {
      auth: { set: async (payload) => { writes.push(payload); } },
      app: { log: async () => {} },
    },
  });
  const email = "renewme@example.com";
  const slot = accountSlotTag(email);
  const row = {
    type: "oauth",
    refresh: "",
    access: jwt(-3600, email), // expired!
    password: "row-pass",
    totp: seed,
    sessionCookie: "old-cookie",
    metadata: { email: "masked", poolSlot: slot },
  };
  const freshToken = jwt(3600, email);
  let renewCalls = 0;
  const out = await plugin.auth.usage(async () => row, null, {
    listPool: async () => [],
    resolveProxy: async () => "",
    renewAccount: async (account, opts) => {
      renewCalls++;
      assert.equal(account.source, "auth-row");
      const renewed = { ...account, accessToken: freshToken };
      // The production renewAccount calls save() itself; mimic that.
      await opts.save(renewed);
      return renewed;
    },
    probeQuota: async () => ({ ok: true, imageQuota: 4, restoreAt: null, planType: "free" }),
    statsStore: null,
  });
  assert.equal(renewCalls, 1, "expired auth-row tokens are renewed in the usage hook");
  assert.equal(writes.length, 1, "the renewal is written back through client.auth.set");
  const body = writes[0].body;
  assert.equal(body.access, freshToken);
  // host.js overwrites without merging: every original custom field must
  // survive in the writeback body or it is lost forever.
  assert.equal(body.password, "row-pass");
  assert.equal(body.totp, seed);
  assert.equal(body.sessionCookie, "old-cookie");
  assert.deepEqual(body.metadata, row.metadata);
  assert.equal(out.windows[0]?.balance, 4);
});

// --- vault 归档（迁移完成检测）-----------------------------------------------

test("archiveVaultIfMigrated archives only when every vault account has an auth row", async () => {
  const root = await mkdtemp(join(tmpdir(), "gptfree-archive-"));
  try {
    await upsertPool({
      email: "migrated@example.com", password: "p", totp: seed,
      accessToken: jwt(3600, "migrated@example.com"),
    }, { root });
    await upsertPool({
      email: "straggler@example.com", password: "p", totp: seed,
      accessToken: jwt(3600, "straggler@example.com"),
    }, { root });

    // Only one of the two vault accounts has an auth row: no archive.
    const partial = await archiveVaultIfMigrated({
      authRows: { "gptfree-pool#aa": authRow("migrated@example.com") },
      root,
    });
    assert.equal(partial.archived, false);
    assert.equal(partial.remaining, 1);
    const stillThere = await readFile(join(root, "pool.enc.json"), "utf8");
    assert.ok(stillThere.length > 0);

    // Both present → the vault file is renamed, never deleted.
    const done = await archiveVaultIfMigrated({
      authRows: {
        "gptfree-pool#aa": authRow("migrated@example.com"),
        "gptfree-pool#bb": authRow("straggler@example.com"),
      },
      root,
    });
    assert.equal(done.archived, true);
    const archived = await readFile(join(root, "pool.enc.json.migrated"), "utf8");
    assert.ok(archived.length > 0);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("decodeRowEmail recovers the address from a full label and from row.email", () => {
  // rows built after the unmasking: metadata.email is the full label
  const labeled = {
    type: "oauth", access: "",
    metadata: { email: "untying-size-kudos@duck.com · 4f64a1a5", poolSlot: "s4f64a1a579" },
  };
  assert.equal(decodeRowEmail(labeled), "untying-size-kudos@duck.com");
  // rows built by v0.15.1+: a top-level email survives masked or renamed labels
  const fresh = {
    type: "oauth", access: "", email: "ps-direct@duck.com",
    metadata: { email: "ps***@duck.com · 34c4c399", poolSlot: "s34c4c399e0" },
  };
  assert.equal(decodeRowEmail(fresh), "ps-direct@duck.com");
  // a masked label alone is unrecoverable — that is what the server-side
  // repair writes metadata.emailRaw for
  const maskedOnly = {
    type: "oauth", access: "",
    metadata: { email: "ps***@duck.com · 34c4c399", poolSlot: "s34c4c399e0" },
  };
  assert.equal(decodeRowEmail(maskedOnly), "");
  // emailRaw wins over the label fallback when both exist
  const both = {
    type: "oauth", access: "",
    metadata: { email: "a@b.com · deadbeef", emailRaw: "real@b.com", poolSlot: "sx" },
  };
  assert.equal(decodeRowEmail(both), "real@b.com");
});

test("decodeRowEmail reads the nested profile email OpenAI actually uses", () => {
  const payload = {
    exp: Math.floor(Date.now() / 1000) + 3600,
    "https://api.openai.com/profile": { email: "psychic-ritzy-ipod@duck.com" },
  };
  const jwt = [
    Buffer.from(JSON.stringify({ alg: "RS256" })).toString("base64url"),
    Buffer.from(JSON.stringify(payload)).toString("base64url"),
    "sig",
  ].join(".");
  // no top-level email claim at all — the real-world shape
  assert.equal(decodeRowEmail({ type: "oauth", access: jwt, metadata: {} }), "psychic-ritzy-ipod@duck.com");
});

import { changeAuthFile } from "../lib/auth-file-write.mjs";

test("changeAuthFile merges under lock and rewrites the file atomically", async () => {
  const dir = await mkdtemp(join(tmpdir(), "authfile-"));
  const p = join(dir, "plugin-auth.json");
  await writeFile(p, JSON.stringify({
    "gptfree-pool#x": { type: "oauth", access: "old", metadata: { poolSlot: "sabc123def" } },
    "other-provider": { type: "api", key: "untouched" },
  }));
  const changed = await changeAuthFile(p, (all) => {
    const key = Object.keys(all).find((k) => all[k]?.metadata?.poolSlot === "sabc123def");
    if (!key) return false;
    all[key] = { ...all[key], access: "new" };
    return true;
  });
  assert.equal(changed, true);
  const after = JSON.parse(await readFile(p, "utf8"));
  assert.equal(after["gptfree-pool#x"].access, "new");
  assert.equal(after["other-provider"].key, "untouched");
  // no change → no write
  const again = await changeAuthFile(p, () => false);
  assert.equal(again, false);
});

test("changeAuthFile never creates a missing file", async () => {
  const dir = await mkdtemp(join(tmpdir(), "authfile-"));
  const p = join(dir, "plugin-auth.json");
  const changed = await changeAuthFile(p, (all) => { all.x = 1; return true; });
  assert.equal(changed, false);
});
