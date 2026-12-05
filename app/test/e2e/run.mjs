// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// End-to-end phases, run inside the test pod: node run.mjs <setup|verify>-<scenario>
// Scenarios: b (empty DB guard), a (poison capture), c (dir in incoming), d (stray work dirs),
//            e (retention), f (unauthenticated / forged ids).
// Output: one line per check, "PASS name" or "FAIL name: detail". Exit 0 = all passed, 1 = any failed.
import { createRequire } from "node:module";
import fsp from "node:fs/promises";
import path from "node:path";

const require = createRequire("/app/package.json");
const mysql = require("mysql2/promise");

const DATA = process.env.DATA_DIR || "/data";
const BASE = process.env.APP_URL || "http://127.0.0.1:10350";
const D = { incoming: path.join(DATA, "incoming"), captures: path.join(DATA, "captures"), reports: path.join(DATA, "reports"), work: path.join(DATA, "work") };
const STATE = (s) => path.join(DATA, `e2e-${s}.json`);

let failed = 0;
const pass = (n) => console.log(`PASS ${n}`);
const fail = (n, d) => { failed++; console.log(`FAIL ${n}: ${d}`); };
const check = (n, ok, d = "") => (ok ? pass(n) : fail(n, d));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const exists = (p) => fsp.access(p).then(() => true, () => false);

const pool = mysql.createPool({
  host: process.env.DB_HOST || "127.0.0.1", port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || "wireshark", password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || "wireshark", timezone: "Z", dateStrings: true,
});
const q = async (sql, args) => (await pool.query(sql, args))[0];

/** Poll fn until it returns a truthy value or the time is up; returns the last value. */
async function until(fn, seconds, stepMs = 1000) {
  const end = Date.now() + seconds * 1000;
  let v;
  for (;;) {
    try { v = await fn(); } catch { v = undefined; }
    if (v || Date.now() > end) return v;
    await sleep(stepMs);
  }
}

async function ensureDirs() { for (const d of Object.values(D)) await fsp.mkdir(d, { recursive: true }); }
async function clearDb() { await q("DELETE FROM marks").catch(() => {}); await q("DELETE FROM captures"); }
async function clearFiles() {
  for (const d of Object.values(D)) for (const f of await fsp.readdir(d).catch(() => [])) await fsp.rm(path.join(d, f), { recursive: true, force: true });
}
async function seed(name, status, { attempts = 0, ageSql = "UTC_TIMESTAMP()", file = true } = {}) {
  const stored = `e2e-${name}-${Math.random().toString(16).slice(2, 10)}.pcap`;
  if (file) await fsp.writeFile(path.join(D.captures, stored), "this is not a capture file\n");
  const [r] = await pool.query(
    `INSERT INTO captures (original_name, stored_name, size_bytes, sha256, status, uploaded_UTC, attempts) VALUES (?,?,?,?,?,${ageSql},?)`,
    [`${name}.pcap`, stored, 27, "0".repeat(64), status, attempts],
  );
  return { id: r.insertId, stored };
}
const save = (s, o) => fsp.writeFile(STATE(s), JSON.stringify(o));
const load = async (s) => JSON.parse(await fsp.readFile(STATE(s), "utf8"));
const row = async (id) => (await q("SELECT * FROM captures WHERE id=?", [id]))[0];

async function api(method, p, { cookie, body } = {}) {
  const headers = { Origin: BASE };
  if (cookie) headers.Cookie = cookie;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(BASE + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual", signal: AbortSignal.timeout(10000) });
  return res;
}
async function login() {
  const res = await api("POST", "/api/login", { body: { password: process.env.APP_PASSWORD } });
  if (!res.ok) throw new Error(`login failed: HTTP ${res.status}`);
  const c = res.headers.getSetCookie().find((x) => x.startsWith("wireshark_session="));
  if (!c) throw new Error("login set no wireshark_session cookie");
  return c.split(";")[0];
}
async function healthy() {
  return until(async () => (await (await api("GET", "/api/health")).json()).ok === true, 30);
}

// ---------------------------------------------------------------- scenarios
const scenarios = {
  // Empty DB: the orphan sweep must not delete files it cannot match to rows.
  b: {
    async setup() {
      await clearDb(); await clearFiles(); await ensureDirs();
      await fsp.writeFile(path.join(D.captures, "e2e-keep.pcap"), "keep me");
      await fsp.writeFile(path.join(D.reports, "e2e-keep.md"), "keep me");
    },
    async verify() {
      check("b.app-healthy", await healthy(), "health not ok after restart");
      await sleep(5000);
      check("b.capture-file-kept", await exists(path.join(D.captures, "e2e-keep.pcap")), "file in captures was deleted with an empty DB");
      check("b.report-file-kept", await exists(path.join(D.reports, "e2e-keep.md")), "file in reports was deleted with an empty DB");
      await fsp.rm(path.join(D.captures, "e2e-keep.pcap"), { force: true });
      await fsp.rm(path.join(D.reports, "e2e-keep.md"), { force: true });
    },
  },
  // Poison capture: processing with 3 attempts is failed, with 1 attempt is requeued.
  a: {
    async setup() {
      await clearDb(); await clearFiles(); await ensureDirs();
      const p3 = await seed("poison3", "processing", { attempts: 3 });
      const p1 = await seed("poison1", "processing", { attempts: 1 });
      await save("a", { p3: p3.id, p1: p1.id });
    },
    async verify() {
      const { p3, p1 } = await load("a");
      check("a.app-healthy", await healthy(), "health not ok after restart");
      const r3 = await until(async () => { const r = await row(p3); return r && r.status === "failed" ? r : null; }, 30);
      check("a.attempts3-failed", !!r3, `status is ${(await row(p3))?.status}`);
      check("a.attempts3-error-text", !!r3 && String(r3.error ?? "").startsWith("Interrupted 3 times"), `error=${JSON.stringify(r3?.error)}`);
      const r1 = await until(async () => { const r = await row(p1); return r && (r.status === "failed" || r.status === "done") ? r : null; }, 60);
      const cur = r1 ?? (await row(p1));
      check("a.attempts1-not-stuck", !!r1, `status is ${cur?.status}, attempts ${cur?.attempts}`);
      check("a.attempts1-attempts-incremented", Number(cur?.attempts) >= 2, `attempts=${cur?.attempts}`);
      check("a.attempts1-not-poison-error", !String(cur?.error ?? "").startsWith("Interrupted 3 times"), `error=${JSON.stringify(cur?.error)}`);
    },
  },
  // A directory left in incoming/ must not stop the startup.
  c: {
    async setup() {
      await clearDb(); await clearFiles(); await ensureDirs();
      await fsp.mkdir(path.join(D.incoming, "somedir"), { recursive: true });
      await fsp.writeFile(path.join(D.incoming, "somedir", "inner.bin"), "x");
      await fsp.writeFile(path.join(D.incoming, "plain-leftover"), "x");
    },
    async verify() {
      check("c.app-healthy", await healthy(), "health not ok after restart");
      const left = await until(async () => (await fsp.readdir(D.incoming)).length === 0, 15);
      check("c.incoming-empty", !!left, `left: ${(await fsp.readdir(D.incoming)).join(",")}`);
    },
  },
  // Work dirs that belong to no capture are removed.
  d: {
    async setup() {
      await clearDb(); await clearFiles(); await ensureDirs();
      const live = await seed("queuedwork", "queued");
      await fsp.mkdir(path.join(D.work, String(live.id)), { recursive: true });
      await fsp.mkdir(path.join(D.work, "999999"), { recursive: true });
      await fsp.writeFile(path.join(D.work, "999999", "x"), "x");
      await fsp.mkdir(path.join(D.work, "notanid"), { recursive: true });
      await save("d", { live: live.id });
    },
    async verify() {
      check("d.app-healthy", await healthy(), "health not ok after restart");
      const gone = await until(async () => !(await exists(path.join(D.work, "999999"))) && !(await exists(path.join(D.work, "notanid"))), 30);
      check("d.stray-work-dirs-removed", !!gone, `work has: ${(await fsp.readdir(D.work)).join(",")}`);
      check("d.app-still-healthy", await healthy(), "health not ok");
    },
  },
  // Retention against real MariaDB date arithmetic (RETENTION_DAYS=1 in the test app).
  e: {
    async setup() {
      await clearDb(); await clearFiles(); await ensureDirs();
      const old = await seed("old2d", "done", { ageSql: "UTC_TIMESTAMP() - INTERVAL 2 DAY" });
      const oldFailed = await seed("old2d-failed", "failed", { ageSql: "UTC_TIMESTAMP() - INTERVAL 2 DAY" });
      const recent = await seed("recent23h", "done", { ageSql: "UTC_TIMESTAMP() - INTERVAL 23 HOUR" });
      const future = await seed("future1d", "done", { ageSql: "UTC_TIMESTAMP() + INTERVAL 1 DAY" });
      const queued = await seed("queued5d", "queued", { ageSql: "UTC_TIMESTAMP() - INTERVAL 5 DAY" });
      await save("e", { old, oldFailed, recent, future, queued });
    },
    async verify() {
      const s = await load("e");
      check("e.app-healthy", await healthy(), "health not ok after restart");
      const gone = await until(async () => !(await row(s.old.id)) && !(await row(s.oldFailed.id)), 30);
      check("e.2-days-old-done-deleted", !(await row(s.old.id)), "row still present");
      check("e.2-days-old-failed-deleted", !(await row(s.oldFailed.id)), "row still present");
      check("e.2-days-old-file-removed", !(await exists(path.join(D.captures, s.old.stored))), "capture file still present");
      if (!gone) console.log("INFO retention did not finish within 30 s");
      check("e.23-hours-old-kept", !!(await row(s.recent.id)), "row was deleted");
      check("e.23-hours-old-file-kept", await exists(path.join(D.captures, s.recent.stored)), "file was deleted");
      check("e.future-kept", !!(await row(s.future.id)), "row was deleted");
      check("e.queued-5-days-old-kept", !!(await row(s.queued.id)), "queued row was deleted by retention");
    },
  },
  // Every API call needs a login; forged ids never hurt other captures.
  f: {
    async setup() {
      await clearDb(); await clearFiles(); await ensureDirs();
      const ids = [];
      for (let i = 0; i < 3; i++) ids.push((await seed(`keep${i}`, "done")).id);
      await save("f", { ids });
    },
    async verify() {
      const { ids } = await load("f");
      check("f.app-healthy", await healthy(), "health not ok after restart");
      const id0 = ids[0];
      const unauth = [["GET", "/api/captures"], ["POST", "/api/captures"], ["DELETE", "/api/captures"], ["GET", `/api/captures/${id0}`],
        ["DELETE", `/api/captures/${id0}`], ["POST", `/api/captures/${id0}/rerun`], ["GET", "/api/marks"], ["POST", "/api/marks"], ["DELETE", "/api/marks"], ["DELETE", "/api/marks/1"]];
      for (const [m, p] of unauth) {
        const res = await api(m, p, { body: m === "POST" ? {} : undefined });
        check(`f.unauth-${m}-${p}-401`, res.status === 401, `HTTP ${res.status}`);
      }
      check("f.unauth-did-not-delete", (await q("SELECT id FROM captures")).length === ids.length, "a capture row disappeared");
      const cookie = await login();
      for (const bad of ["abc", "-1", "1e3", "99999999999999999999", "0", "1.5"]) {
        for (const [m, suffix] of [["DELETE", ""], ["POST", "/rerun"]]) {
          const res = await api(m, `/api/captures/${bad}${suffix}`, { cookie, body: m === "POST" ? {} : undefined });
          check(`f.${m}-${bad}${suffix}-no-500`, res.status === 400 || res.status === 404, `HTTP ${res.status}`);
        }
      }
      const left = (await q("SELECT id FROM captures")).map((r) => r.id).sort();
      check("f.no-other-capture-deleted", JSON.stringify(left) === JSON.stringify([...ids].sort()), `rows left: ${left.join(",")}`);
      check("f.app-still-healthy", await healthy(), "health not ok");
    },
  },
};

// ---------------------------------------------------------------- main
const [, , phase = ""] = process.argv;
const m = /^(setup|verify)-([a-z])$/.exec(phase);
if (!m || !scenarios[m[2]]) {
  console.log(`FAIL usage: node run.mjs <setup|verify>-<${Object.keys(scenarios).join("|")}>`);
  process.exit(1);
}
try {
  await scenarios[m[2]][m[1]]();
  if (m[1] === "setup") pass(`${m[2]}.setup`);
} catch (e) {
  fail(`${phase}.exception`, e?.stack || String(e));
}
await pool.end().catch(() => {});
process.exit(failed ? 1 : 0);
