/**
 * GPT Image Free provider 常量与槽位标签工具。
 *
 * 原生化的核心变化：账号行不再由插件同步 —— magpie 的 `auth.import`
 * 直接创建 oauth 型账号行（凭证随行落盘），`signInKey`/`freshKey`/
 * `settle()` 全由宿主管理（host.js:1245,1267,2913）。旧的
 * createPoolConnector / sync / claimKey / magpie-slots.json 机制已删除。
 *
 * 保留的：
 *  - POOL_PROVIDER / POOL_MARKER 常量；
 *  - accountSlotTag / formatAccountSlotLabel —— stats 键与账号 label 的
 *    唯一来源（usage hook、failover 过滤、CLI 都按它识别账号）。
 */
import { createHash } from "node:crypto";
import { safeAccountName } from "./credentials.mjs";

export const POOL_PROVIDER = "gptfree-pool";
export const POOL_MARKER = "gptfree-local-pool-v1";
const SLOT_TAG_RE = /^s[0-9a-f]{10}$/;

export function isPoolRecord(item) {
  return typeof item?.email === "string" && item.email.trim().includes("@") &&
    typeof item?.accessToken === "string" && item.accessToken.length > 0 &&
    typeof item?.password === "string" &&
    typeof item?.totp === "string";
}

export function normalizePoolEmail(email) {
  return String(email || "").trim().toLowerCase();
}

export function accountSlotTag(email) {
  const norm = normalizePoolEmail(email);
  return "s" + createHash("sha256").update(norm).digest("hex").slice(0, 10);
}

export function formatAccountSlotLabel(email) {
  // The full email, not the masked one: magpie has its own global masking
  // switch for the UI, and hiding half the address here only breaks its
  // dedup whenever the display policy changes. The slot tag suffix still
  // tells two same-named imports apart at a glance.
  const norm = normalizePoolEmail(email);
  if (!norm || !norm.includes("@")) return "GPT Image Free 账号";
  const tag = accountSlotTag(norm);
  return `${norm} · ${tag.slice(1, 9)}`;
}

/**
 * The masked form of the label, for places the row itself never sees:
 * stats summaries, log lines and event output. magpie owns how account
 * rows render (its own masking switch), so rows keep the full address —
 * but a log or a JSON stats file leaking the whole address helps nobody.
 */
export function formatMaskedSlotLabel(email) {
  const norm = normalizePoolEmail(email);
  if (!norm || !norm.includes("@")) return "GPT Image Free 账号";
  const tag = accountSlotTag(norm);
  return `${safeAccountName(norm)} · ${tag.slice(1, 9)}`;
}

export function isValidSlotTag(slot) {
  return SLOT_TAG_RE.test(String(slot || ""));
}
