/**
 * plugin-auth.json 的磁盘直读：宿主进程与 magpie 同文件系统，
 * XDG_CONFIG_HOME 指向其根（容器里 /config，桌面端 ~/.config），
 * settings.Dir() 即 $XDG_CONFIG_HOME/magpie（store.go:156）。
 * 文件是全池事实来源——getAuth() 怎么调用都只能给出 scoped 单行，
 * 跨账号 failover、quota sweep、模型发现全指望这个文件。
 * 读失败返回 null，调用方按无 auth rows 处理。
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";

export function authFilePath() {
  const xdg = process.env.XDG_CONFIG_HOME;
  if (typeof xdg === "string" && xdg) return join(xdg, "magpie", "plugin-auth.json");
  const home = process.env.HOME;
  if (typeof home === "string" && home) return join(home, ".config", "magpie", "plugin-auth.json");
  return "";
}

export async function readAuthFileRows() {
  const path = authFilePath();
  if (!path) return null;
  try {
    const parsed = JSON.parse(await readFile(path, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}
