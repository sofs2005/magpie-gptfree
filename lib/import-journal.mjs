/**
 * Durable import journal.
 *
 * The host aborts a batch import when the browser disconnects (frontend
 * timeout closes the HTTP request → the hook's signal fires). With the
 * batch running detached from that signal, the import finishes in the
 * background — but its result array evaporates with the dead request,
 * leaving the user guessing which accounts landed. This journal is the
 * answer: every account outcome is appended to a JSONL file the moment it
 * is decided, so a refresh/reopen can always reconstruct what happened.
 *
 * File layout: one line per account result, plus header lines marking
 * batch start/end. Never throws — journaling is best-effort diagnostics,
 * the auth file itself is the real state.
 */
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { authFilePath } from "./auth-file-read.mjs";

function journalPath() {
  try {
    const auth = authFilePath();
    if (typeof auth === "string" && auth) {
      return join(dirname(auth), "gptfree-import-journal.jsonl");
    }
  } catch {}
  return null;
}

export function journalStart(total) {
  return { batch: `batch-${Date.now().toString(36)}`, total, at: new Date().toISOString() };
}

export function journalWrite(entry) {
  try {
    const path = journalPath();
    if (!path) return;
    mkdirSync(dirname(path), { recursive: true });
    appendFileSync(path, JSON.stringify({ ...entry, t: new Date().toISOString() }) + "\n");
  } catch {
    // best-effort by design
  }
}
