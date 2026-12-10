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
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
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

/**
 * Read the newest journal entries, newest first. Best-effort: a missing or
 * unreadable journal yields an empty list. `limit` caps how many lines are
 * returned (the file is read tail-first by lines, cheap enough for the
 * small files imports produce).
 */
export function readJournal(limit = 60) {
  try {
    const path = journalPath();
    if (!path) return [];
    const lines = readFileSync(path, "utf8").split("\n").filter((l) => l.trim());
    const out = [];
    for (let i = lines.length - 1; i >= 0 && out.length < limit; i--) {
      try { out.push(JSON.parse(lines[i])); } catch {}
    }
    return out;
  } catch {
    return [];
  }
}

/**
 * Summarise the most recent batch for display: per-account outcomes plus
 * the batch end marker when it exists. Returns null when no batch has been
 * journaled yet. Shape:
 *   { batch, at, total, done, ok, failed, finished, entries: [{user, ok, error}] }
 */
export function latestBatchSummary() {
  const entries = readJournal(400);
  if (!entries.length) return null;
  // entries are newest-first; walk back to the newest "start" and collect
  // everything newer than it.
  let startIdx = entries.findIndex((e) => e.kind === "start");
  if (startIdx === -1) return null;
  const batchId = entries[startIdx].batch;
  const batchEntries = [];
  let endMarker = null;
  for (let i = startIdx - 1; i >= 0; i--) {
    const e = entries[i];
    if (e.batch !== batchId) continue;
    if (e.kind === "end") { endMarker = e; continue; }
    if (e.kind === "ok" || e.kind === "fail") batchEntries.push(e);
  }
  // batchEntries were collected newest-first; flip back to chronological.
  batchEntries.reverse();
  const start = entries[startIdx];
  return {
    batch: batchId,
    at: start.at || start.t,
    total: start.total || 0,
    done: batchEntries.length,
    ok: batchEntries.filter((e) => e.kind === "ok").length,
    failed: batchEntries.filter((e) => e.kind === "fail").length,
    finished: Boolean(endMarker),
    entries: batchEntries.map((e) => ({
      user: e.user, ok: e.kind === "ok", error: e.error || "",
    })),
  };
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
