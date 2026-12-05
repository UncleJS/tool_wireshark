// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Cleanup jobs: delete and retention, the start-up sweeps, re-queueing interrupted work and pruning in-memory maps.
// Everything they touch (database, folders, queue state, logger, clock, file operations) is passed in, so they can be
// tested against a temporary folder and a fake database.

import crypto from "node:crypto";
import type { Stats } from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";

/** Runs one SQL statement: SELECT gives the rows, anything else the result header (affectedRows). */
export type Query = (sql: string, params?: unknown[]) => Promise<any>;

/** The file operations the cleanup code uses; tests replace them to inject failures. */
export interface FsOps {
  readdir(dir: string): Promise<string[]>;
  lstat(p: string): Promise<Stats>;
  rm(p: string, opts?: { force?: boolean; recursive?: boolean }): Promise<void>;
  access(p: string): Promise<void>;
  writeFile(p: string, data: string): Promise<void>;
  rename(from: string, to: string): Promise<void>;
}

export const realFs: FsOps = {
  readdir: (d) => fsp.readdir(d),
  lstat: (p) => fsp.lstat(p),
  rm: (p, o) => fsp.rm(p, o),
  access: (p) => fsp.access(p),
  writeFile: (p, data) => fsp.writeFile(p, data),
  rename: (a, b) => fsp.rename(a, b),
};

export interface Dirs { incoming: string; captures: string; reports: string; work: string }

export interface QueueState {
  queue: number[];
  current(): number | null;
  /** Captures between a re-run request and its queue push. */
  rerunning: Set<number>;
  /** Captures a delete or retention is removing right now; a re-run of one of them is refused. */
  deleting: Set<number>;
}

export interface CleanupDeps {
  query: Query;
  dirs: Dirs;
  state: QueueState;
  log(msg: string): void;
  now?: () => number;
  fs?: FsOps;
}

/** Analyses a capture may start without finishing (the app died) before it is marked failed instead of queued again. */
export const MAX_ATTEMPTS = 3;
export const RETENTION_MAX_DAYS = 36500;
/** Most client addresses the login-failure map keeps. */
export const FAIL_MAX = 10_000;
export const FAIL_WINDOW_MS = 15 * 60 * 1000;

const fsOf = (d: CleanupDeps) => d.fs ?? realFs;
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

// ---------------------------------------------------------------- pure helpers

/** RETENTION_DAYS from the environment: a whole number of days from 0 to 36500, unset or empty meaning 0 (off).
 *  Anything else logs an error and means 0. */
export function parseRetentionDays(raw: string | undefined, log: (msg: string) => void = console.log): number {
  if (raw === undefined || raw === "") return 0;
  if (/^\d+$/.test(raw) && Number(raw) <= RETENTION_MAX_DAYS) return Number(raw);
  log(`error: RETENTION_DAYS=${JSON.stringify(raw)} is not a whole number of days from 0 to ${RETENTION_MAX_DAYS}; retention is off`);
  return 0;
}

/** Entries of a folder that no database row refers to. */
export function orphanNames(entries: string[], keep: Set<string>): string[] {
  return entries.filter((f) => !keep.has(f));
}

/** Remove the entries of a map that are no longer alive. Returns how many were removed. */
export function pruneExpired<K, V>(map: Map<K, V>, alive: (v: V) => boolean): number {
  let n = 0;
  for (const [k, v] of map)
    if (!alive(v)) {
      map.delete(k);
      n++;
    }
  return n;
}

export interface Session { created: number; lastSeen: number }
/** A session ends after idleMs without a request, or maxMs after login, whichever comes first. */
export const sessionAlive = (s: Session, now: number, idleMs: number, maxMs: number) => now - s.lastSeen < idleMs && now - s.created < maxMs;

/** The path of a name from the database inside dir, or null when the name cannot be a plain entry of dir
 *  (empty, "." or ".."): such a name must never be removed or treated as an existing capture file. */
export function entryPath(dir: string, name: unknown): string | null {
  const base = path.basename(String(name ?? ""));
  if (!base || base === "." || base === "..") return null;
  return path.join(dir, base);
}

/** Remove one folder entry without following symlinks: a link is removed itself, never its target. */
async function removeEntry(fs: FsOps, p: string): Promise<void> {
  let st: Stats;
  try {
    st = await fs.lstat(p);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  await fs.rm(p, st.isDirectory() ? { recursive: true, force: true } : { force: true });
}

// ---------------------------------------------------------------- login failures

export interface Failure { count: number; first: number }

/** Drop the oldest entries (by first failure) when the map is over max: down to 90% of it, so a flood of new
 *  addresses does not sort the map on every request. */
function capFailures(failures: Map<string, Failure>, max: number): number {
  if (failures.size <= max) return 0;
  const target = Math.floor(max * 0.9);
  const oldest = [...failures].sort((a, b) => a[1].first - b[1].first);
  const drop = oldest.length - target;
  for (let i = 0; i < drop; i++) failures.delete(oldest[i][0]);
  return drop;
}

/** Forget failures whose window has passed and keep the map within max entries. */
export function pruneFailures(failures: Map<string, Failure>, now: number, max = FAIL_MAX): number {
  return pruneExpired(failures, (v) => !(now - v.first > FAIL_WINDOW_MS)) + capFailures(failures, max);
}

/** Count one wrong password from this address. */
export function recordFailure(failures: Map<string, Failure>, ip: string, now: number, max = FAIL_MAX): Failure {
  const cur = failures.get(ip) ?? { count: 0, first: now };
  cur.count++;
  failures.set(ip, cur);
  capFailures(failures, max);
  return cur;
}

// ---------------------------------------------------------------- delete and retention

type Removal = "busy" | "gone" | "deleted";

/** Remove a capture's row (the report row cascades), then its files. The row goes first: if a file cannot be
 *  removed it is left as an orphan for the start-up sweep, never as a row whose file is missing.
 *  Busy (current, being re-run, or for retention also queued) captures are left alone. */
async function removeCapture(d: CleanupDeps, id: number, byRetention: boolean): Promise<Removal> {
  const fs = fsOf(d);
  const { state } = d;
  const busy = () => state.current() === id || state.rerunning.has(id) || (byRetention && state.queue.includes(id));
  if (busy()) return "busy";
  // From here until the row is gone a re-run of this capture is refused (requestRerun checks `deleting`). Only the
  // first of two concurrent removals of one id marks it, so the second cannot unmark it while the first still runs.
  const mine = !state.deleting.has(id);
  if (mine) state.deleting.add(id);
  try {
    if (!byRetention) {
      const qi = state.queue.indexOf(id);
      if (qi >= 0) state.queue.splice(qi, 1);
    }
    const rows = await d.query("SELECT c.stored_name, r.file_name FROM captures c LEFT JOIN reports r ON r.capture_id=c.id WHERE c.id=?", [id]);
    const r = (rows as any[])[0];
    if (!r) return "gone";
    // Something else (the queue, the start-up re-queue) may have picked it up while the row was read.
    if (busy()) return "busy";
    const res = await d.query("DELETE FROM captures WHERE id=?", [id]);
    if (!res?.affectedRows) return "gone";
    for (const [dir, name] of [[d.dirs.captures, r.stored_name], [d.dirs.reports, r.file_name]] as const) {
      if (!name) continue;
      const p = entryPath(dir, name);
      if (!p) continue;
      try {
        await removeEntry(fs, p);
      } catch (err) {
        d.log(`capture ${id}: could not remove ${p} (${errText(err)}); the next start-up sweep removes it`);
      }
    }
    d.log(`capture ${id}: deleted`);
    return "deleted";
  } finally {
    if (mine) state.deleting.delete(id);
  }
}

/** Remove a capture, its report file and its DB rows. False if it is being analysed or re-queued right now. */
export async function deleteCapture(d: CleanupDeps, id: number): Promise<boolean> {
  return (await removeCapture(d, id, false)) !== "busy";
}

/** Delete done and failed captures uploaded more than `days` days ago. Captures that are queued, being analysed or
 *  being re-run are skipped; one failure does not stop the rest. Returns how many were really deleted. */
export async function applyRetention(d: CleanupDeps, days: number): Promise<number> {
  if (!Number.isInteger(days) || days <= 0) return 0;
  const rows = await d.query("SELECT id FROM captures WHERE uploaded_UTC < UTC_TIMESTAMP() - INTERVAL ? DAY AND status IN ('done','failed')", [days]);
  let n = 0;
  for (const r of rows as { id: number }[]) {
    try {
      if ((await removeCapture(d, r.id, true)) === "deleted") n++;
    } catch (err) {
      d.log(`retention: could not delete capture ${r.id}: ${errText(err)}`);
    }
  }
  if (n) d.log(`retention: removed ${n} capture(s) older than ${days} days`);
  return n;
}

// ---------------------------------------------------------------- start-up sweeps

/** Leftover partial uploads from a crash: everything in incoming/ goes. Never throws (it runs at start-up). */
export async function cleanIncoming(d: CleanupDeps): Promise<number> {
  const fs = fsOf(d);
  let entries: string[];
  try {
    entries = await fs.readdir(d.dirs.incoming);
  } catch (err) {
    d.log(`incoming: could not list ${d.dirs.incoming} (${errText(err)}); leftover uploads not removed`);
    return 0;
  }
  let n = 0;
  for (const f of entries) {
    try {
      await removeEntry(fs, path.join(d.dirs.incoming, f));
      n++;
    } catch (err) {
      d.log(`incoming: could not remove ${JSON.stringify(f)} (${errText(err)})`);
    }
  }
  return n;
}

/** Capture and report files that no database row refers to (left over from a crash). When the database has no
 *  captures at all but the folders do hold files, nothing is deleted: that is a wrong or wiped database, not orphans. */
export async function sweepOrphans(d: CleanupDeps): Promise<number> {
  const fs = fsOf(d);
  const rows = (await d.query("SELECT c.stored_name, r.file_name FROM captures c LEFT JOIN reports r ON r.capture_id=c.id")) as any[];
  const keep = new Set<string>();
  for (const r of rows) {
    if (r.stored_name) keep.add(path.basename(r.stored_name));
    if (r.file_name) keep.add(path.basename(r.file_name));
  }
  const listed: [string, string[]][] = [];
  for (const dir of [d.dirs.captures, d.dirs.reports]) listed.push([dir, await fs.readdir(dir)]);
  if (!rows.length) {
    const total = listed.reduce((s, [, e]) => s + e.length, 0);
    if (total)
      d.log(`orphan sweep skipped: the database has no captures but captures/ and reports/ hold ${total} entries; ` +
        "check DB_NAME and the database volume. Nothing was deleted.");
    return 0;
  }
  let n = 0;
  for (const [dir, entries] of listed)
    for (const f of orphanNames(entries, keep)) {
      try {
        await removeEntry(fs, path.join(dir, f));
        n++;
      } catch (err) {
        d.log(`orphan sweep: could not remove ${JSON.stringify(f)} (${errText(err)})`);
      }
    }
  if (n) d.log(`removed ${n} file(s) with no capture record`);
  return n;
}

/** Work folders (work/<id>) left by a crash or a hard stop. Only those of queued or processing captures are kept. */
export async function sweepWork(d: CleanupDeps): Promise<number> {
  const fs = fsOf(d);
  const rows = (await d.query("SELECT id FROM captures WHERE status IN ('queued','processing')")) as { id: number }[];
  const keep = new Set(rows.map((r) => String(r.id)));
  let n = 0;
  for (const f of orphanNames(await fs.readdir(d.dirs.work), keep)) {
    try {
      await removeEntry(fs, path.join(d.dirs.work, f));
      n++;
    } catch (err) {
      d.log(`work sweep: could not remove ${JSON.stringify(f)} (${errText(err)})`);
    }
  }
  if (n) d.log(`removed ${n} leftover work folder(s) from work/`);
  return n;
}

/** Captures left queued or half-analysed by a restart: queue them again when the file is still there, unless they
 *  have already been started MAX_ATTEMPTS times (a capture that crashes the app would otherwise crash it forever). */
export async function requeueInterrupted(d: CleanupDeps): Promise<void> {
  const fs = fsOf(d);
  const rows = await d.query("SELECT id, stored_name, attempts FROM captures WHERE status IN ('queued','processing') ORDER BY id");
  for (const r of rows as { id: number; stored_name: string; attempts?: number }[]) {
    try {
      if ((r.attempts ?? 0) >= MAX_ATTEMPTS) {
        await d.query("UPDATE captures SET status='failed', stage=NULL, error=?, finished_UTC=UTC_TIMESTAMP() WHERE id=?", [
          `Interrupted ${MAX_ATTEMPTS} times while being analysed (app restart or crash); not retried. Use Re-run to try again.`,
          r.id,
        ]);
        d.log(`capture ${r.id}: interrupted ${r.attempts} times; marked failed, not queued again`);
        continue;
      }
      const file = entryPath(d.dirs.captures, r.stored_name);
      let present = file !== null;
      if (file)
        try {
          await fs.access(file);
        } catch {
          present = false;
        }
      if (present) {
        await d.query("UPDATE captures SET status='queued', stage=NULL, error=NULL WHERE id=?", [r.id]);
        if (!d.state.queue.includes(r.id)) d.state.queue.push(r.id);
        d.log(`capture ${r.id}: interrupted by a restart, queued again`);
      } else {
        await d.query("UPDATE captures SET status='failed', stage=NULL, error='Interrupted by an app restart and the capture file is gone; upload it again.', finished_UTC=UTC_TIMESTAMP() WHERE id=?", [r.id]);
      }
    } catch (err) {
      d.log(`capture ${r.id}: could not re-queue after a restart: ${errText(err)}`);
    }
  }
}

// ---------------------------------------------------------------- analysis bookkeeping

/** Mark a capture as being analysed and count the attempt (see MAX_ATTEMPTS). */
export async function markProcessing(query: Query, id: number): Promise<void> {
  await query("UPDATE captures SET status='processing', attempts=attempts+1, started_UTC=UTC_TIMESTAMP() WHERE id=?", [id]);
}

/** Write the report file under a temporary name, record it in the database (commit), then move it to its final name.
 *  A failed commit removes the temporary file and leaves any older report file as it was. */
export async function saveReport(fs: FsOps, reportsDir: string, reportName: string, md: string, commit: () => Promise<void>, log: (msg: string) => void = console.log): Promise<void> {
  const final = path.join(reportsDir, reportName);
  const tmp = path.join(reportsDir, `.tmp-${crypto.randomUUID()}-${reportName}`);
  try {
    await fs.writeFile(tmp, md);
    await commit();
  } catch (err) {
    await fs.rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
  try {
    await fs.rename(tmp, final);
  } catch (err) {
    // The report is saved in the database (which the app serves); only the file copy is missing.
    log(`report ${reportName}: could not move the file into place (${errText(err)}); the database copy is complete`);
    await fs.rm(tmp, { force: true }).catch(() => {});
  }
}

/** Queue a finished or failed capture again, with a fresh attempt count. Answers the HTTP status and body. */
export async function requestRerun(d: CleanupDeps, id: number): Promise<{ status: number; body: Record<string, unknown> }> {
  const fs = fsOf(d);
  const { state } = d;
  if (state.current() === id || state.queue.includes(id) || state.rerunning.has(id))
    return { status: 409, body: { error: "This capture is already queued or being analysed." } };
  if (state.deleting.has(id)) return { status: 409, body: { error: "This capture is being deleted." } };
  state.rerunning.add(id);
  try {
    const rows = await d.query("SELECT stored_name FROM captures WHERE id=?", [id]);
    const cap = (rows as any[])[0];
    if (!cap) return { status: 404, body: { error: "No such capture." } };
    const file = entryPath(d.dirs.captures, cap.stored_name);
    try {
      if (!file) throw new Error("bad name");
      await fs.access(file);
    } catch {
      return { status: 410, body: { error: "The capture file is gone; upload it again." } };
    }
    // The old report stays readable in the DB until the new one replaces it.
    const res = await d.query("UPDATE captures SET status='queued', stage=NULL, error=NULL, attempts=0 WHERE id=?", [id]);
    // The row went away after it was read: nothing to queue.
    if (!res?.affectedRows) return { status: 404, body: { error: "No such capture." } };
    state.queue.push(id);
  } finally {
    state.rerunning.delete(id);
  }
  d.log(`capture ${id}: re-run requested`);
  return { status: 202, body: { id } };
}
