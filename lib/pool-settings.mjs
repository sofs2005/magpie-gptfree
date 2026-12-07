/**
 * Local non-secret settings for the GPT号池 pool — legacy compatibility layer.
 *
 * Rotation and sweep are now controlled by magpie's native per-provider
 * boolean switches (`auth.options`, read at runtime through
 * `input.magpie.option`). This module only:
 *
 *  - reads legacy `pool-settings.json` (written by the removed sidebar GUI)
 *    so rotation choices and the network proxy a user set before the
 *    migration keep working, and
 *  - provides the legacy → options mapping plus the magpie-option-aware
 *    rotation resolver the pool fetch path uses.
 *
 * Nothing here is a credential: no email, password, TOTP seed, token or
 * proxy URL ever reaches this file.
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { poolDir } from "./pool-vault.mjs";
import { validateProxyUrl } from "./credentials.mjs";

const SETTINGS_FILE = "pool-settings.json";

/**
 * Rotation rotation keys as magpie `auth.options` declares them. Both
 * `round-robin` and `quota-first` off means upstream's original "preferred"
 * behaviour; both on means quota-first wins (declared in the option's
 * description).
 */
export const ROTATION_OPTION_KEYS = Object.freeze({
  roundRobin: "round-robin",
  quotaFirst: "quota-first",
  skipRateLimited: "skip-rate-limited",
  respectPreferredSlot: "respect-preferred-slot",
});

export const SWEEP_OPTION_KEY = "quota-sweep";

/** Legacy rotation strategies, as pre-migration pool-settings.json wrote them. */
export const ROTATION_STRATEGIES = Object.freeze(["preferred", "roundRobin", "quotaFirst"]);

export function createDefaultSettings() {
  return {
    version: 1,
    rotation: {
      roundRobin: false,
      quotaFirst: false,
      skipRateLimited: true,
      respectPreferredSlot: true,
    },
    sweep: {
      enabled: true,
      intervalMinutes: 30,
      staleAfterMinutes: 120,
      pauseDuringImport: true,
    },
    network: { proxy: "" },
  };
}

export function defaultSettingsFile() {
  return join(poolDir(), SETTINGS_FILE);
}

function clampInt(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  const t = Math.trunc(n);
  if (t < min) return min;
  if (t > max) return max;
  return t;
}

/**
 * Map a legacy `{strategy, skipRateLimited, respectPreferredSlot, prioritySlots}`
 * rotation object (or the legacy string strategy by itself) onto the boolean
 * flags. `prioritySlots` is deliberately dropped: the migration removes the
 * feature, and magpie's account ordering plus the preferred pin take its place.
 */
export function legacyRotationFlags(legacy) {
  const rotation = legacy && typeof legacy === "object" ? legacy : {};
  const strategy = typeof rotation.strategy === "string" ? rotation.strategy : "";
  const base = createDefaultSettings().rotation;
  const out = {
    roundRobin: strategy === "roundRobin" ? true
      : strategy === "quotaFirst" || strategy === "preferred" ? false
      : base.roundRobin,
    quotaFirst: strategy === "quotaFirst" ? true
      : strategy === "roundRobin" || strategy === "preferred" ? false
      : base.quotaFirst,
    skipRateLimited: typeof rotation.skipRateLimited === "boolean"
      ? rotation.skipRateLimited : base.skipRateLimited,
    respectPreferredSlot: typeof rotation.respectPreferredSlot === "boolean"
      ? rotation.respectPreferredSlot : base.respectPreferredSlot,
  };
  return out;
}

/** Coerce whatever is on disk into a valid settings object. Never throws. */
export function normalizeSettings(parsed) {
  const base = createDefaultSettings();
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return base;

  const rotation = parsed.rotation && typeof parsed.rotation === "object" ? parsed.rotation : {};
  const flags = legacyRotationFlags(rotation);
  base.rotation = flags;
  // Legacy files may carry the new-style booleans directly (hand-written or
  // forward-written): honour them when the legacy enum is absent.
  if (!ROTATION_STRATEGIES.includes(rotation.strategy)) {
    if (typeof rotation.roundRobin === "boolean") base.rotation.roundRobin = rotation.roundRobin;
    if (typeof rotation.quotaFirst === "boolean") base.rotation.quotaFirst = rotation.quotaFirst;
  }

  const sweep = parsed.sweep && typeof parsed.sweep === "object" ? parsed.sweep : {};
  base.sweep.enabled = typeof sweep.enabled === "boolean" ? sweep.enabled : base.sweep.enabled;
  base.sweep.intervalMinutes = clampInt(sweep.intervalMinutes, 0, 24 * 60, base.sweep.intervalMinutes);
  base.sweep.staleAfterMinutes = clampInt(sweep.staleAfterMinutes, 5, 24 * 60, base.sweep.staleAfterMinutes);
  base.sweep.pauseDuringImport =
    typeof sweep.pauseDuringImport === "boolean" ? sweep.pauseDuringImport : base.sweep.pauseDuringImport;

  const network = parsed.network && typeof parsed.network === "object" ? parsed.network : {};
  if (typeof network.proxy === "string" && network.proxy.trim()) {
    const check = validateProxyUrl(network.proxy);
    if (!check.error) base.network.proxy = check.proxy;
  }
  return base;
}

let pending = Promise.resolve();
function exclusive(work) {
  const run = pending.then(work, work);
  pending = run.catch(() => {});
  return run;
}

/** Read-only legacy settings access; the file is never written any more. */
export async function readSettings({ file = undefined } = {}) {
  const target = file === false ? null : file !== undefined ? file : defaultSettingsFile();
  if (!target) return createDefaultSettings();
  return exclusive(async () => {
    try {
      const raw = await readFile(target, "utf8");
      return normalizeSettings(JSON.parse(raw));
    } catch {
      return createDefaultSettings();
    }
  });
}

/** Merge a partial update into a normalized settings object (read-only use). */
export function mergeSettings(current, patch) {
  const base = normalizeSettings(current);
  if (!patch || typeof patch !== "object") return base;
  const merged = {
    rotation: { ...base.rotation, ...(patch.rotation && typeof patch.rotation === "object" ? patch.rotation : {}) },
    sweep: { ...base.sweep, ...(patch.sweep && typeof patch.sweep === "object" ? patch.sweep : {}) },
    network: { ...base.network, ...(patch.network && typeof patch.network === "object" ? patch.network : {}) },
  };
  return normalizeSettings(merged);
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
 * load time, since the pool's fetch path has no access to the loader's input.
 * Tests may inject a stub with setMagpieOptionsApi().
 */
let magpieApi = null;

export function setMagpieOptionsApi(api) {
  magpieApi = api && typeof api === "object" ? api : null;
  invalidateRotationCache();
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

let cachedRotation = null;
let cachedRotationAt = 0;
const ROTATION_CACHE_MS = 5000;

/**
 * Resolve the rotation settings, cached briefly so a burst of image requests
 * does not re-read the settings file for every call.
 *
 * Priority (per the migration design):
 *   1. magpie option switches (input.magpie.option, when hosted in magpie);
 *   2. legacy pool-settings.json rotation values (strategy enum mapped to
 *      the boolean flags), for installs upgrading with the file still on disk;
 *   3. defaults.
 * `quotaFirst` wins when both rotation switches are on.
 *
 * NOTE on branch 2: inside magpie it is effectively unreachable — the host's
 * optionValue always answers a boolean (falling back to the declared default
 * when the user never touched the switch), so step 1 always wins there and
 * upgraded users must re-pick their rotation on the provider page (documented
 * in README). The legacy fallback is KEPT because outside magpie (openCode,
 * standalone scripts, tests — anywhere `input.magpie` does not exist)
 * `magpieOption()` returns undefined and the legacy file remains the only
 * carrier of a previously chosen rotation configuration.
 */
export async function resolveRotationSettings(provider, { readLegacy = readSettings } = {}) {
  const nowMs = Date.now();
  if (cachedRotation && nowMs - cachedRotationAt < ROTATION_CACHE_MS) return cachedRotation;

  let legacy = createDefaultSettings().rotation;
  try {
    legacy = (await readLegacy()).rotation;
  } catch {
    // Fails open to upstream's original behaviour if the file is unreadable.
  }

  const keys = ROTATION_OPTION_KEYS;
  const pick = (flag) => {
    const v = provider ? magpieOption(provider, keys[flag]) : undefined;
    return typeof v === "boolean" ? v : legacy[flag];
  };
  const rotation = {
    roundRobin: pick("roundRobin"),
    quotaFirst: pick("quotaFirst"),
    skipRateLimited: pick("skipRateLimited"),
    respectPreferredSlot: pick("respectPreferredSlot"),
  };
  // Mutual exclusion, quota-first first (as the option descriptions say).
  if (rotation.quotaFirst) rotation.roundRobin = false;
  // Derived enum kept for the ordering helper's internal vocabulary.
  rotation.strategy = rotation.quotaFirst ? "quotaFirst" : rotation.roundRobin ? "roundRobin" : "preferred";

  cachedRotation = rotation;
  cachedRotationAt = nowMs;
  return cachedRotation;
}

/** magpie's quota-sweep master switch; default on, legacy-independent. */
export function quotaSweepEnabled(provider) {
  const v = provider ? magpieOption(provider, SWEEP_OPTION_KEY) : undefined;
  return typeof v === "boolean" ? v : true;
}

export function invalidateRotationCache() {
  cachedRotation = null;
  cachedRotationAt = 0;
}
