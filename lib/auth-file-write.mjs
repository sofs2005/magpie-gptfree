/**
 * Locked direct writes to magpie's plugin-auth.json.
 *
 * Why this exists: failover runs inside one account's scope but must renew
 * OTHER accounts of the pool. client.auth.set writes to the scoped row only
 * (host.js keyFor), so a mid-request renewal of a non-scoped account has no
 * correct path through the SDK. The host process shares our filesystem, and
 * the file is the single source of truth every reader (host included)
 * watches by mtime — writing it under the same lock the host honors
 * (plugin-auth.json.lock, host.js lockAuth) is race-free: the host re-reads
 * before every write of its own (changeAuth reads under the lock), so a row
 * we renewed is never overwritten with the stale copy the host cached.
 *
 * Discipline:
 *   - never delete rows, never touch other providers' rows
 *   - merge the renewed credential fields onto the row AS IT IS ON DISK at
 *     lock time (re-read under the lock), not onto the copy the failover
 *     started from
 *   - atomic replace: write tmp, fsync, rename — same as writeDurable
 *   - every failure is swallowed by the caller: a renewal that cannot be
 *     persisted is still usable for this one request in memory
 */
import { constants } from "node:fs";
import { mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

const LOCK_STALE_MS = 10_000;
const LOCK_WAIT_MS = 8_000;
const LOCK_POLL_MS = 25;

async function acquireLock(lockPath) {
  await mkdir(dirname(lockPath), { recursive: true }).catch(() => {});
  const deadline = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    let handle = null;
    try {
      handle = await open(lockPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY);
      await handle.writeFile(String(process.pid));
      await handle.close();
      return async () => { await rm(lockPath, { force: true }).catch(() => {}); };
    } catch (e) {
      if (handle) await handle.close().catch(() => {});
      if (e?.code !== "EEXIST") throw e;
      // a lock older than the host's own stale bound is abandoned: its
      // holder died. Take it over rather than wait forever.
      try {
        const st = await stat(lockPath);
        if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
          await rm(lockPath, { force: true }).catch(() => {});
          continue;
        }
      } catch { continue; }
      if (Date.now() > deadline) throw new Error("plugin-auth.json.lock held too long");
      await new Promise((r) => setTimeout(r, LOCK_POLL_MS));
    }
  }
}

/**
 * Write rows back to plugin-auth.json under the host's lock.
 *
 * @param {string} authPath absolute path of plugin-auth.json
 * @param {(all: object) => boolean} change mutates `all` in place; return
 *   true when anything actually changed (no write happens otherwise)
 * @returns {Promise<boolean>} whether the file was rewritten
 */
export async function changeAuthFile(authPath, change) {
  const lockPath = authPath + ".lock";
  const unlock = await acquireLock(lockPath);
  try {
    let all = {};
    try {
      all = JSON.parse(await readFile(authPath, "utf8"));
    } catch {
      // an unreadable/absent file is never created by us: the host owns it
      return false;
    }
    if (!all || typeof all !== "object" || Array.isArray(all)) return false;
    if (change(all) !== true) return false;
    const tmp = `${authPath}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`;
    const data = JSON.stringify(all, null, 2) + "\n";
    const handle = await open(tmp, "w", 0o600);
    try {
      await handle.writeFile(data);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(tmp, authPath);
    return true;
  } finally {
    await unlock();
  }
}
