import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  parseAccounts, splitAccountLine, accessTokenState, renewalDue, RENEW_AHEAD_SECS, totpCode,
  safeAccountName, validateProxyUrl,
} from "../lib/credentials.mjs";

const SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const jwt = (exp) => [
  Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url"),
  Buffer.from(JSON.stringify({ exp, sub: "test" })).toString("base64url"),
  "signature",
].join(".");

test("format 1: three fields, both separators, and TOTP", () => {
  const a = parseAccounts(`user1@example.com----abc-123----${SEED}\nuser2@example.com---p2---${SEED}`);
  assert.equal(a.accounts.length, 2);
  assert.equal(a.errors.length, 0);
  assert.equal(a.accounts[0].kind, "standard");
  assert.equal(a.accounts[0].password, "abc-123");
  assert.equal(a.accounts[0].totp, SEED);
  assert.equal(a.accounts[1].kind, "standard");
  assert.equal(totpCode(SEED, 59000), "287082"); // RFC 6238 / 6 digits
});

test("format 2: 4th field is a mail link and the URL is never split or auto-used", () => {
  const url = "https://mail.xxx.store/abc---def?ticket=foo----bar";
  const a = parseAccounts(`user1@example.com----secret----${SEED}----${url}`);
  assert.equal(a.accounts.length, 1);
  assert.equal(a.accounts[0].mailUrl, url);
  assert.equal(a.accounts[0].kind, "mail_link");
  assert.equal(a.accounts[0].accessToken, undefined);
  assert.equal(splitAccountLine(`u---p---seed---${url}`).length, 4);
});

test("format 3: JWT is parsed as a candidate, never cryptographically trusted", () => {
  const future = jwt(Math.floor(Date.now() / 1000) + 3600);
  const old = jwt(Math.floor(Date.now() / 1000) - 3600);
  const a = parseAccounts(`user1@example.com----p1----${SEED}----${future}
user2@example.com---p2---${SEED}---${old}`);
  assert.equal(a.accounts.length, 2);
  assert.equal(a.accounts[0].kind, "access_token");
  assert.equal(a.accounts[0].accessToken, future);
  assert.equal(a.accounts[0].tokenState, "unexpired_unverified");
  assert.equal(a.accounts[1].tokenState, "expired");
  assert.equal(accessTokenState(future).state, "unexpired_unverified");
  assert.equal(accessTokenState(old).state, "expired");
  assert.equal(accessTokenState("eyJhbGci-no-dot").state, "invalid");
});

test("format 4: 5-column lines with JWT access_token and refresh_token or mail link", () => {
  const future = jwt(Math.floor(Date.now() / 1000) + 3600);
  const a = parseAccounts([
    `u1@example.com----p1----${SEED}----${future}----rt_secret_token_123`,
    `u2@example.com---p2---${SEED}---Bearer ${future}---https://mail.example.store/inbox`,
  ].join("\n"));
  assert.equal(a.errors.length, 0);
  assert.equal(a.accounts.length, 2);
  assert.equal(a.accounts[0].kind, "access_token");
  assert.equal(a.accounts[0].accessToken, future);
  assert.equal(a.accounts[0].hasRefreshToken, true);
  assert.equal(a.accounts[1].kind, "access_token");
  assert.equal(a.accounts[1].mailUrl, "https://mail.example.store/inbox");
});

test("invalid and duplicate records are reported without secrets", () => {
  const raw = `bademail----secret123----${SEED}
user1@example.com----p1----${SEED}----not-a-token
USER2@EXAMPLE.COM----p2----${SEED}
user2@example.com----p3----${SEED}
`;
  const parsed = parseAccounts(raw);
  assert.equal(parsed.accounts.length, 1);
  assert.equal(parsed.duplicates, 1);
  assert.equal(parsed.errors.length, 2);
  assert.equal(JSON.stringify(parsed.errors).includes("secret123"), false);
  assert.equal(JSON.stringify(parsed.errors).includes("not-a-token"), false);
  assert.equal(safeAccountName("alex@example.com"), "al***@example.com");
});

test("rejects malformed JWT and mail-link credentials in fourth or fifth field", () => {
  const future = jwt(Math.floor(Date.now() / 1000) + 3600);
  const bad = parseAccounts(`a@example.com----p----${SEED}----eyJhbGci
b@example.com----p----${SEED}----https://u:p@mail.example/test
c@example.com----p----${SEED}----
d@example.com----p----${SEED}----${future}----
e@example.com----p----${SEED}----${future}----https://u:p@mail.example/x
`);
  assert.equal(bad.accounts.length, 0);
  assert.equal(bad.errors.length, 5);
});

test("validates optional http(s) proxy URLs safely", () => {
  assert.deepEqual(validateProxyUrl(""), { ok: true, proxy: "" });
  assert.deepEqual(validateProxyUrl("  http://127.0.0.1:7890 "), { ok: true, proxy: "http://127.0.0.1:7890" });
  assert.ok(validateProxyUrl("socks5://127.0.0.1:1080").error);
  assert.ok(validateProxyUrl("http://user:pass@127.0.0.1:7890").error);
  assert.ok(validateProxyUrl("not-a-url").error);
});

test("supports two fields as legacy input but never mistakes a link for TOTP", () => {
  assert.equal(parseAccounts("x@example.com----pw").accounts[0].totp, "");
  assert.equal(parseAccounts("x@example.com----pw----https://mail.test").errors.length, 1);
});

test("caps total account count to avoid unbounded batch", () => {
  const raw = Array.from({ length: 101 }, (_, i) => `a${i}@example.com----p----${SEED}`).join("\n");
  assert.throws(() => parseAccounts(raw), /100/);
});

test("renewalDue asks for renewal ahead of the expiry, not after it", () => {
  const now = Date.now();
  const at = (secsFromNow) => jwt(Math.floor(now / 1000) + secsFromNow);
  // A token with an hour left is left alone.
  assert.equal(renewalDue(at(3600), { now }).due, false);
  // Less than RENEW_AHEAD_SECS left: replaced now, while it still works.
  assert.equal(renewalDue(at(RENEW_AHEAD_SECS - 60), { now }).due, true);
  assert.equal(renewalDue(at(RENEW_AHEAD_SECS - 60), { now }).reason, "expiring");
  // Just outside the window: still not due, so a token is spent for its life.
  assert.equal(renewalDue(at(RENEW_AHEAD_SECS + 60), { now }).due, false);
  // Already gone: due, as it always was.
  assert.equal(renewalDue(at(-60), { now }).due, true);
  // Nothing to count down (unreadable or no exp): only an unreadable token is
  // renewed blind, and events decides that — this one is not.
  assert.equal(renewalDue("eyJhbGci-no-dot", { now }).due, true);
  const noExp = [
    Buffer.from(JSON.stringify({ alg: "RS256" })).toString("base64url"),
    Buffer.from(JSON.stringify({ sub: "test" })).toString("base64url"),
    "signature",
  ].join(".");
  assert.equal(renewalDue(noExp, { now }).due, false);
  assert.equal(renewalDue(noExp, { now }).leftSecs, null);
});

test("renewalDue does not weaken accessTokenState for the callers that judge by state", () => {
  const now = Date.now();
  const soon = jwt(Math.floor(now / 1000) + RENEW_AHEAD_SECS - 60);
  // The old rule still calls it usable; only the new one renews early.
  assert.equal(accessTokenState(soon, now).state, "unexpired_unverified");
  assert.equal(renewalDue(soon, { now }).due, true);
});
