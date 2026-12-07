/**
 * Magpie Providers -> GPT号池 browser OAuth sign-in.
 *
 * Batch TXT import is magpie's native account-file import (`auth.import`,
 * implemented in auth-import.mjs): the provider's own账号页 offers the file
 * picker and paste box, no plugin-side dialog or sidebar page is involved.
 * This module is down to the one sign-in method magpie cannot provide
 * natively: OpenAI's official Codex PKCE browser flow.
 */
import { POOL_MARKER, POOL_PROVIDER } from "./pool-connection.mjs";
import { createWebOAuthFlow } from "./web-oauth.mjs";
import { probeAccountImageQuota } from "./codex-pool.mjs";
import { defaultStatsFile } from "./pool-stats.mjs";

/**
 * Browser OAuth sign-in method for Magpie Providers -> GPT号池.
 *
 * Returns OpenAI's official Codex PKCE authorization URL so Magpie displays
 * both「打开网页」and「复制链接」(plus automatic callback paste forwarding to
 * 127.0.0.1:1455 when completed in another browser or on another device).
 */
export function webOAuthMethod({
  startFlow = createWebOAuthFlow,
  syncPool = null,
  claimSlotKey = null,
  activeKey = null,
  probeQuota = probeAccountImageQuota,
} = {}) {
  return {
    type: "oauth",
    label: "网页登录授权（跳转浏览器或复制链接）",
    async authorize(_inputs, { signal } = {}) {
      if (signal?.aborted) {
        return { type: "failed", error: "网页授权已取消" };
      }
      const signInKey = typeof activeKey === "function" ? activeKey() : "";
      let flow;
      try {
        flow = await startFlow({
          onComplete: async ({ slotTag, record, planType }) => {
            if (slotTag && typeof claimSlotKey === "function") {
              claimSlotKey(slotTag, signInKey || POOL_PROVIDER);
            }
            if (typeof syncPool === "function") {
              try { await syncPool(); } catch {}
            }
            if (record && typeof probeQuota === "function") {
              try {
                const probe = await probeQuota(record, {
                  statsFile: defaultStatsFile(),
                  signal: AbortSignal.timeout(10_000),
                });
                if (probe?.ok) {
                  return {
                    imageQuota: typeof probe.imageQuota === "number" ? probe.imageQuota : (probe.rateLimited ? 0 : null),
                    planType: probe.planType || planType || null,
                    quotaChecked: true,
                  };
                }
              } catch {}
            }
            return {};
          },
        });
      } catch (error) {
        return {
          type: "failed",
          error: String(error?.message || "无法启动网页授权流程").slice(0, 220),
        };
      }

      const blockedNote = flow.callbackListening
        ? "在浏览器中登录 ChatGPT 完成授权，或复制上方链接到其他浏览器打开；授权后会自动回传，也可直接粘贴回调链接。"
        : "本地 1455 回调端口被占用或保留：请打开或复制上方链接在浏览器完成登录，再将跳转后的完整地址粘贴回来完成授权。";

      return {
        url: flow.url,
        method: "auto",
        instructions: blockedNote,
        async callback(code, { signal: callbackSignal } = {}) {
          try {
            let result;
            if (typeof code === "string" && code.trim()) {
              result = await flow.submitCallback(code);
            } else {
              result = await flow.wait(callbackSignal);
            }
            if (result?.state !== "done") {
              return {
                type: "failed",
                error: result?.error || "网页授权未完成",
              };
            }
            return {
              type: "success",
              key: POOL_MARKER,
              metadata: {
                email: result.accountLabel || "GPT号池 账号",
                ...(result.slotTag ? { poolSlot: result.slotTag } : {}),
              },
            };
          } catch (error) {
            flow.cancel();
            return {
              type: "failed",
              error: String(error?.message || "网页授权失败").slice(0, 220),
            };
          }
        },
      };
    },
  };
}
