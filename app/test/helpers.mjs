// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Test helpers for the cleanup code: a temporary /data tree, a fake database that understands the few SQL
// statements cleanup.ts sends, and file operations that can be made to fail.

import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { realFs } from "../dist/cleanup.js";

const DAY = 86400 * 1000;
export const NOW = Date.UTC(2026, 11, 5, 12, 0, 0);

/** A fake MariaDB for the captures and reports tables. Every query yields to the event loop first, so
 *  concurrent callers interleave the way they would against a real database. `hook(sql, params)` runs before
 *  each statement and may wait (a gate) or throw (a failing query). */
export function fakeDb() {
  const db = {
    now: NOW,
    captures: new Map(),
    reports: new Map(),
    calls: [],
    hook: null,
  };
  const norm = (s) => s.replace(/\s+/g, " ").trim();
  const row = (c) => ({ ...c, file_name: db.reports.get(c.id)?.file_name ?? null });
  const sorted = () => [...db.captures.values()].sort((a, b) => a.id - b.id);

  function run(sql, params) {
    let m;
    if ((m = /FROM captures c LEFT JOIN reports r ON r\.capture_id=c\.id( WHERE c\.id=\?)?$/.exec(sql))) {
      if (m[1]) {
        const c = db.captures.get(params[0]);
        return c ? [row(c)] : [];
      }
      return sorted().map(row);
    }
    if (/FROM captures WHERE status IN \('queued','processing'\)/.test(sql))
      return sorted().filter((c) => c.status === "queued" || c.status === "processing").map((c) => ({ ...c }));
    if (/^SELECT id FROM captures WHERE uploaded_UTC < UTC_TIMESTAMP\(\) - INTERVAL \? DAY AND status IN \('done','failed'\)$/.test(sql)) {
      const days = params[0];
      if (typeof days !== "number" || !Number.isFinite(days)) throw Object.assign(new Error(`ER_PARSE_ERROR: bad INTERVAL value ${days}`), { code: "ER_PARSE_ERROR" });
      const cutoff = db.now - Math.round(days) * DAY;
      return sorted().filter((c) => c.uploaded < cutoff && (c.status === "done" || c.status === "failed")).map((c) => ({ id: c.id }));
    }
    if (/^SELECT stored_name FROM captures WHERE id=\?$/.test(sql)) {
      const c = db.captures.get(params[0]);
      return c ? [{ stored_name: c.stored_name }] : [];
    }
    if (/^UPDATE captures SET status='(queued|processing|failed)'/.test(sql)) {
      const status = /^UPDATE captures SET status='(\w+)'/.exec(sql)[1];
      const id = params[params.length - 1];
      const c = db.captures.get(id);
      if (!c) return { affectedRows: 0 };
      c.status = status;
      if (/attempts=0/.test(sql)) c.attempts = 0;
      if (/attempts=attempts\+1/.test(sql)) c.attempts++;
      if (/error=NULL/.test(sql)) c.error = null;
      else if (/error=\?/.test(sql)) c.error = params[0];
      else if ((m = /error='([^']*)'/.exec(sql))) c.error = m[1];
      if (/finished_UTC=UTC_TIMESTAMP\(\)/.test(sql)) c.finished = db.now;
      return { affectedRows: 1 };
    }
    if (/^DELETE FROM captures WHERE id=\?$/.test(sql)) {
      const had = db.captures.delete(params[0]);
      db.reports.delete(params[0]);
      return { affectedRows: had ? 1 : 0 };
    }
    throw new Error(`fake query: unhandled SQL: ${sql}`);
  }

  db.query = async (sql, params = []) => {
    const s = norm(sql);
    db.calls.push(s);
    await new Promise((r) => setImmediate(r));
    if (db.hook) await db.hook(s, params);
    return run(s, params);
  };
  return db;
}

let seq = 0;
/** A fresh temporary data folder (incoming, captures, reports, work) plus an `outside` folder holding a sentinel
 *  file and folder that must survive everything. */
export async function makeEnv({ fsOps } = {}) {
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), "reaper-"));
  const data = path.join(root, "data");
  const dirs = { incoming: path.join(data, "incoming"), captures: path.join(data, "captures"), reports: path.join(data, "reports"), work: path.join(data, "work") };
  for (const d of Object.values(dirs)) await fsp.mkdir(d, { recursive: true });
  const outside = path.join(root, "outside");
  await fsp.mkdir(path.join(outside, "dir"), { recursive: true });
  await fsp.writeFile(path.join(outside, "sentinel"), "keep");
  await fsp.writeFile(path.join(outside, "dir", "inner"), "keep");
  const db = fakeDb();
  const logs = [];
  let current = null;
  const state = { queue: [], current: () => current, rerunning: new Set(), deleting: new Set() };
  const deps = { query: db.query, dirs, state, log: (m) => logs.push(m), now: () => db.now, fs: fsOps ?? realFs };
  let nextId = 1;
  const env = {
    root, data, dirs, outside, db, logs, state, deps,
    setCurrent: (id) => { current = id; },
    /** Add a capture row and (optionally) its files. */
    async capture({ status = "done", ageDays = 0, file = true, report = true, attempts = 0, stored_name, file_name } = {}) {
      const id = nextId++;
      const stored = stored_name ?? `cap-${id}-${++seq}.pcapng`;
      db.captures.set(id, { id, stored_name: stored, status, attempts, error: null, finished: null, uploaded: db.now - ageDays * 86400 * 1000 });
      if (file && stored_name === undefined) await fsp.writeFile(path.join(dirs.captures, stored), "pcap");
      const rname = file_name ?? `${id}-report.md`;
      if (report) {
        db.reports.set(id, { file_name: rname });
        if (file_name === undefined) await fsp.writeFile(path.join(dirs.reports, rname), "# report");
      }
      return { id, stored, report: report ? rname : null };
    },
    exists: (p) => { try { fs.lstatSync(p); return true; } catch { return false; } },
    ls: (d) => fs.readdirSync(d).sort(),
    outsideIntact() {
      return fs.readFileSync(path.join(outside, "sentinel"), "utf8") === "keep" && fs.readFileSync(path.join(outside, "dir", "inner"), "utf8") === "keep";
    },
    cleanup: () => fsp.rm(root, { recursive: true, force: true }),
  };
  return env;
}

/** realFs, except rm throws `code` for paths that `match` (each such path fails once unless `always`). */
export function faultyFs(match, code = "EACCES", { always = true } = {}) {
  const failed = new Set();
  return {
    ...realFs,
    async rm(p, o) {
      if (match(p) && (always || !failed.has(p))) {
        failed.add(p);
        throw Object.assign(new Error(`${code}: operation not permitted, rm '${p}'`), { code });
      }
      return realFs.rm(p, o);
    },
  };
}

/** A promise you can open later: `await gate.wait` blocks until `gate.open()`. */
export function gate() {
  let open;
  const wait = new Promise((r) => (open = r));
  return { wait, open };
}

export const tick = () => new Promise((r) => setImmediate(r));
