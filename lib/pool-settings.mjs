/**
 * Local non-secret settings for the GPT Image Free pool — legacy compatibility layer.
 *
 * 原生化后轮换开关已删除：账号选择由 magpie 原生路由统一调度，额度数据
 * 经 usage hook 的 windows[].balance 喂给它（PRD P0-5/P0-6）。本模块只
 * 保留：
 *
 *  - legacy `pool-settings.json` 的只读访问（唯一还在用的字段是
 *    network.proxy —— 无头路径的代理兜底）；
 *  - quota-sweep 开关读取（magpie option API 捕获）。
 *
 * Nothing here is a credential: no email, password, TOTP seed, token or
 * proxy URL ever reaches this file.
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { poolDir } from "./pool-vault.mjs";
import { validateProxyUrl } from "./credentials.mjs";
import { POOL_PROVIDER } from "./pool-connection.mjs";

const SETTINGS_FILE = "pool-settings.json";
export const SWEEP_OPTION_KEY = "quota-sweep";

/** Accepted range for the configurable image cap (`imageMaxN`). */
export const IMAGE_MAX_N_MIN = 1;
export const IMAGE_MAX_N_MAX = 16;
/** Backward-compatible default used when no override is configured. */
export const IMAGE_MAX_N_DEFAULT = 4;

export function createDefaultSettings() {
  return {
    version: 1,
    sweep: {
      enabled: true,
      intervalMinutes: 30,
      staleAfterMinutes: 120,
      pauseDuringImport: true,
    },
    network: { proxy: "" },
    // Upper bound for a single image request's `n` (number of images).
    // Clamped to [IMAGE_MAX_N_MIN, IMAGE_MAX_N_MAX]. Older settings files that
    // predate this field simply fall back to IMAGE_MAX_N_DEFAULT (4).
    imageMaxN: IMAGE_MAX_N_DEFAULT,
  };
}

export function defaultSettingsFile() {
  return join(poolDir(), SETTINGS_FILE);
}

let pending = Promise.resolve();
function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

/**
 * Read-only legacy settings access; the file is never written any more.
 * Rotation fields a very old file may still carry are ignored — the native
 * router replaced them, so only sweep/network survive normalization.
 */
export async function readSettings({ file = undefined } = {}) {
  const target = file === false ? null : file !== undefined ? file : defaultSettingsFile();
  if (!target) return createDefaultSettings();
  return exclusive(async () => {
    let parsed = null;
    try {
      parsed = JSON.parse(await readFile(target, "utf8"));
    } catch {
      return createDefaultSettings();
    }
    const base = createDefaultSettings();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return base;
    const sweep = parsed.sweep && typeof parsed.sweep === "object" ? parsed.sweep : {};
    base.sweep.enabled = typeof sweep.enabled === "boolean" ? sweep.enabled : base.sweep.enabled;
    const network = parsed.network && typeof parsed.network === "object" ? parsed.network : {};
    if (typeof network.proxy === "string" && network.proxy.trim()) {
      const check = validateProxyUrl(network.proxy);
      if (!check.error) base.network.proxy = check.proxy;
    }
    // `imageMaxN` (task: image_max_n configuration). Preserved across
    // normalization when present; a very old file without the field keeps the
    // createDefaultSettings() default so behavior stays backward compatible.
    if (parsed.imageMaxN !== undefined && parsed.imageMaxN !== null) {
      base.imageMaxN = clampImageMaxN(parsed.imageMaxN);
    }
    return base;
  });
}

/**
 * Clamp an arbitrary value into the accepted `imageMaxN` range [1, 16].
 * Non-integer / unusable input yields the default (4).
 */
export function clampImageMaxN(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return IMAGE_MAX_N_DEFAULT;
  const int = Math.trunc(n);
  if (int < IMAGE_MAX_N_MIN) return IMAGE_MAX_N_MIN;
  if (int > IMAGE_MAX_N_MAX) return IMAGE_MAX_N_MAX;
  return int;
}

/**
 * Preset image-`n` upper bounds exposed as magpie provider toggles.
 *
 * magpie's provider options are boolean-only — there is no number input —
 * so the cap is exposed as a small preset group. The *highest* enabled
 * preset wins; when none is on the resolution falls through to env /
 * settings file / default. Keeping the list small (five entries) so the
 * plugin settings panel stays tidy.
 */
export const IMAGE_MAX_N_PRESETS = [4, 6, 8, 12, 16];

/** Toggle key for one preset, e.g. `image-max-n-8`. */
export function imageMaxNOptionKey(n) {
  return `image-max-n-${n}`;
}

/**
 * Resolve the effective image `n` upper bound. Priority:
 *   1. magpie provider toggles (`image-max-n-<preset>`), highest enabled wins
 *   2. environment `MAGPIE_GPTFREE_IMAGE_MAX_N`
 *   3. settings file `imageMaxN`
 *   4. default (4)
 * All values are clamped into [1, 16].
 */
export async function resolveImageMaxN({ env = process.env, file = undefined, provider = POOL_PROVIDER } = {}) {
  // The toggle group only counts when magpie is actually hosting this run —
  // magpieOption() returns undefined in bare CLI / test contexts and the
  // scan then falls through cleanly.
  let highest = 0;
  for (const preset of IMAGE_MAX_N_PRESETS) {
    if (magpieOption(provider, imageMaxNOptionKey(preset)) === true && preset > highest) {
      highest = preset;
    }
  }
  if (highest > 0) return clampImageMaxN(highest);
  const fromEnv = env?.MAGPIE_GPTFREE_IMAGE_MAX_N;
  if (fromEnv !== undefined && fromEnv !== null && String(fromEnv).trim() !== "") {
    return clampImageMaxN(fromEnv);
  }
  try {
    const settings = await readSettings({ file });
    if (settings?.imageMaxN !== undefined && settings?.imageMaxN !== null) {
      return clampImageMaxN(settings.imageMaxN);
    }
  } catch {
    // Fall through to default on any settings-read failure.
  }
  return IMAGE_MAX_N_DEFAULT;
}

/**
 * Resolve the proxy unattended plugin paths (usage hook, quota sweep) should
 * use. Order: an explicit caller override, then the last proxy the user
 * validated in the GUI (legacy file, read-only), then the process
 * environment.
 */
export async function resolvePoolProxy({ explicit = "", readFile: reader = readSettings, file = undefined } = {}) {
  const direct = typeof explicit === "string" ? explicit.trim() : "";
  if (direct) return direct;
  try {
    const settings = await reader({ file });
    const stored = typeof settings?.network?.proxy === "string" ? settings.network.proxy.trim() : "";
    if (stored) return stored;
  } catch {
    // Fall through to environment.
  }
  for (const key of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]) {
    const value = String(process.env[key] || "").trim();
    if (value) {
      const check = validateProxyUrl(value);
      if (!check.error) return check.proxy;
    }
  }
  return "";
}

/**
 * magpie option capture: the plugin entry stores `input.magpie` here once at
 * load time, since the sweep toggle is read outside any hook scope.
 * Tests may inject a stub with setMagpieOptionsApi().
 */
let magpieApi = null;

export function setMagpieOptionsApi(api) {
  magpieApi = api && typeof api === "object" ? api : null;
}

/** Read one boolean switch; undefined when magpie is not hosting this run. */
export function magpieOption(provider, key) {
  try {
    if (typeof magpieApi?.option !== "function") return undefined;
    const v = magpieApi.option(provider, key);
    return typeof v === "boolean" ? v : undefined;
  } catch {
    return undefined;
  }
}

/** magpie's quota-sweep master switch; default on, legacy-independent. */
export function quotaSweepEnabled(provider) {
  const v = provider ? magpieOption(provider, SWEEP_OPTION_KEY) : undefined;
  return typeof v === "boolean" ? v : true;
}

/** Legacy compat no-op: pre-native tests and call sites invalidate a
 *  rotation cache that no longer exists. */
export function invalidateRotationCache() {}
