// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// HTTP server: upload captures, queue analyses, serve reports and the web UI.

import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import { spawn } from "node:child_process";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express, { type NextFunction, type Request, type Response } from "express";
import multer from "multer";
import { analyse, STEPS, type Progress } from "./analyse.js";
import { blocklistStatus, startBlocklistTimer } from "./blocklists.js";
import { initDb, pool } from "./db.js";
import { ABUSE_KEY, VT_KEY } from "./enrich.js";
import { buildHostMap } from "./hostmap.js";
import { renderReport } from "./report.js";
import { isoUtc } from "./time.js";

const PORT = Number(process.env.PORT || 10350);
const DATA = process.env.DATA_DIR || "/data";
const MAX_UPLOAD = Number(process.env.MAX_UPLOAD_MB || 2048) * 1024 * 1024;
const RETENTION_DAYS = Math.max(0, Number(process.env.RETENTION_DAYS || 0) || 0);
const APP_PASSWORD = process.env.APP_PASSWORD ?? "";
const DIRS = { incoming: path.join(DATA, "incoming"), captures: path.join(DATA, "captures"), reports: path.join(DATA, "reports"), work: path.join(DATA, "work") };
const here = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(here, "..");

const log = (msg: string) => console.log(`${isoUtc(new Date())} ${msg}`);
const safeName = (n: string) => n.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "").slice(0, 120) || "capture";
const iso = (d: Date | null) => (d ? isoUtc(new Date(d)) : null);

// ---------------------------------------------------------------- queue (one analysis at a time)

const queue: number[] = [];
let busy = false;
let current: number | null = null;

/** Live progress of the capture being analysed. Kept in memory: ticks are too frequent for the DB. */
interface LiveProgress { id: number; step: number; total: number | null; done: number; started: number; stepStarted: number }
let live: LiveProgress | null = null;

const progressFor = (id: number): Progress => ({
  async step(step, stage, total) {
    const now = Date.now();
    live = { id, step, total: total ?? null, done: 0, started: live?.id === id ? live.started : now, stepStarted: now };
    log(`capture ${id}: step ${step}/${STEPS} ${stage}${total !== undefined ? ` (${total})` : ""}`);
    await pool.query("UPDATE captures SET stage=? WHERE id=?", [stage.slice(0, 120), id]);
  },
  tick(done) {
    if (live?.id === id) live.done = done;
  },
});

async function runOne(id: number) {
  const [rows] = await pool.query("SELECT * FROM captures WHERE id=?", [id]);
  const cap = (rows as any[])[0];
  if (!cap) return;
  await pool.query("UPDATE captures SET status='processing', started_UTC=UTC_TIMESTAMP() WHERE id=?", [id]);
  const file = path.join(DIRS.captures, cap.stored_name);
  const workDir = path.join(DIRS.work, String(id));
  try {
    await fsp.mkdir(workDir, { recursive: true });
    const progress = progressFor(id);
    const a = await analyse(file, workDir, progress);
    await progress.step(STEPS, "Writing the report");
    const md = renderReport(a, cap.original_name, new Date());
    const hostMap = JSON.stringify(buildHostMap(a));
    const reportName = `${id}-${safeName(cap.original_name).replace(/\.(pcapng|pcap|cap)$/i, "")}.md`;
    await fsp.writeFile(path.join(DIRS.reports, reportName), md);
    const c = (s: string) => a.findings.filter((f) => f.severity === s).length;
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      await conn.query("DELETE FROM findings WHERE capture_id=?", [id]);
      for (const f of a.findings)
        await conn.query("INSERT INTO findings (capture_id, severity, source, title, detail, evidence, created_UTC) VALUES (?,?,?,?,?,?,UTC_TIMESTAMP())", [
          id,
          f.severity,
          f.source,
          f.title.slice(0, 255),
          f.detail,
          f.evidence,
        ]);
      await conn.query(
        `INSERT INTO reports (capture_id, file_name, markdown, host_map_json, high_count, medium_count, low_count, created_UTC) VALUES (?,?,?,?,?,?,?,UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE file_name=VALUES(file_name), markdown=VALUES(markdown), host_map_json=VALUES(host_map_json), high_count=VALUES(high_count), medium_count=VALUES(medium_count), low_count=VALUES(low_count), created_UTC=VALUES(created_UTC)`,
        [id, reportName, md, hostMap, c("high"), c("medium"), c("low")],
      );
      await conn.query(
        "UPDATE captures SET status='done', stage=NULL, error=NULL, packet_count=?, first_packet_UTC=?, last_packet_UTC=?, finished_UTC=UTC_TIMESTAMP() WHERE id=?",
        [a.ex.packetCount, new Date(a.ex.firstTime * 1000), new Date(a.ex.lastTime * 1000), id],
      );
      await conn.commit();
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
    log(`capture ${id}: done (${a.findings.length} findings)`);
  } catch (err) {
    log(`capture ${id}: failed: ${(err as Error).stack ?? err}`);
    await pool.query("UPDATE captures SET status='failed', stage=NULL, error=?, finished_UTC=UTC_TIMESTAMP() WHERE id=?", [(err as Error).message.slice(0, 2000), id]);
  } finally {
    if (live?.id === id) live = null;
    await fsp.rm(workDir, { recursive: true, force: true });
  }
}

async function pump() {
  if (busy) return;
  busy = true;
  try {
    while (queue.length) {
      const id = queue.shift()!;
      current = id;
      try {
        await runOne(id);
      } catch (err) {
        // runOne records failures itself; this only fires if the DB is unreachable too.
        log(`capture ${id}: could not finish or record the result: ${(err as Error).stack ?? err}`);
      } finally {
        current = null;
      }
    }
  } finally {
    busy = false;
  }
}

// ---------------------------------------------------------------- delete and retention

/** Remove a capture, its report file and its DB rows (reports and findings cascade). False if it is being analysed. */
async function deleteCapture(id: number): Promise<boolean> {
  if (current === id) return false;
  const qi = queue.indexOf(id);
  if (qi >= 0) queue.splice(qi, 1);
  const [rows] = await pool.query("SELECT c.stored_name, r.file_name FROM captures c LEFT JOIN reports r ON r.capture_id=c.id WHERE c.id=?", [id]);
  const r = (rows as any[])[0];
  if (!r) return true;
  if (r.stored_name) await fsp.rm(path.join(DIRS.captures, path.basename(r.stored_name)), { force: true });
  if (r.file_name) await fsp.rm(path.join(DIRS.reports, path.basename(r.file_name)), { force: true });
  await pool.query("DELETE FROM captures WHERE id=?", [id]);
  log(`capture ${id}: deleted`);
  return true;
}

/** Capture and report files that no database row refers to (left over from a crash). */
async function sweepOrphans() {
  const [rows] = await pool.query("SELECT c.stored_name, r.file_name FROM captures c LEFT JOIN reports r ON r.capture_id=c.id");
  const keep = new Set<string>();
  for (const r of rows as any[]) {
    if (r.stored_name) keep.add(path.basename(r.stored_name));
    if (r.file_name) keep.add(path.basename(r.file_name));
  }
  let n = 0;
  for (const dir of [DIRS.captures, DIRS.reports])
    for (const f of await fsp.readdir(dir))
      if (!keep.has(f)) {
        await fsp.rm(path.join(dir, f), { force: true, recursive: true });
        n++;
      }
  if (n) log(`removed ${n} file(s) with no capture record`);
}

async function applyRetention() {
  if (!RETENTION_DAYS) return;
  const [rows] = await pool.query("SELECT id FROM captures WHERE uploaded_UTC < UTC_TIMESTAMP() - INTERVAL ? DAY AND status IN ('done','failed')", [RETENTION_DAYS]);
  for (const r of rows as any[]) await deleteCapture(r.id);
  if ((rows as any[]).length) log(`retention: removed ${(rows as any[]).length} capture(s) older than ${RETENTION_DAYS} days`);
}

// ---------------------------------------------------------------- login (one shared password, session cookie)

const sessions = new Set<string>();
/** Unique name: browsers share cookies between all ports of a host, so a generic "session" would clash with other apps. */
const COOKIE = "wireshark_session";
const sha = (s: string) => crypto.createHash("sha256").update(s).digest();
const failures = new Map<string, { count: number; first: number }>();
const FAIL_LIMIT = 10; // per address
const FAIL_LIMIT_ALL = 50; // all addresses together, in case every client appears as one address or many
const FAIL_WINDOW_MS = 15 * 60 * 1000;
let failAll = { count: 0, first: 0 };

function sessionOf(req: Request): string | null {
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const [k, v] = part.trim().split("=");
    if (k === COOKIE && v && sessions.has(v)) return v;
  }
  return null;
}

/** Block state-changing requests sent from other websites (cross-site request forgery). */
function sameOrigin(req: Request, res: Response, next: NextFunction) {
  if (req.method === "GET" || req.method === "HEAD") return next();
  const site = req.headers["sec-fetch-site"];
  if (site && site !== "same-origin" && site !== "none") return res.status(403).json({ error: "Cross-site request refused." });
  const origin = req.headers.origin;
  if (origin && origin !== "null") {
    try {
      if (new URL(origin).host === req.headers.host) return next();
    } catch {
      /* malformed */
    }
    return res.status(403).json({ error: "Cross-site request refused." });
  }
  if (origin === "null") return res.status(403).json({ error: "Cross-site request refused." });
  next();
}

// ---------------------------------------------------------------- app

const app = express();
app.disable("x-powered-by");
app.use(sameOrigin);
const upload = multer({ dest: DIRS.incoming, limits: { fileSize: MAX_UPLOAD, files: 1 } });

const wrap = (fn: (req: Request, res: Response) => Promise<unknown>) => (req: Request, res: Response, next: NextFunction) => fn(req, res).catch(next);

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, time_UTC: isoUtc(new Date()) });
});

app.post("/api/login", express.json({ limit: "4kb" }), (req, res) => {
  const ip = req.socket.remoteAddress ?? "?";
  const now = Date.now();
  for (const [k, v] of failures) if (now - v.first > FAIL_WINDOW_MS) failures.delete(k);
  if (now - failAll.first > FAIL_WINDOW_MS) failAll = { count: 0, first: now };
  if ((failures.get(ip)?.count ?? 0) >= FAIL_LIMIT || failAll.count >= FAIL_LIMIT_ALL)
    return res.status(429).json({ error: "Too many wrong passwords. Try again in 15 minutes." });
  const given = typeof req.body?.password === "string" ? req.body.password : "";
  if (!crypto.timingSafeEqual(sha(given), sha(APP_PASSWORD))) {
    const cur = failures.get(ip) ?? { count: 0, first: Date.now() };
    cur.count++;
    failures.set(ip, cur);
    failAll.count++;
    log(`login failed from ${ip}`);
    return res.status(401).json({ error: "Wrong password." });
  }
  failures.delete(ip);
  const token = crypto.randomBytes(32).toString("hex");
  sessions.add(token);
  // No Max-Age/Expires: the cookie ends when the browser closes.
  res.setHeader("Set-Cookie", `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict`);
  res.json({ ok: true });
});

app.post("/api/logout", (req, res) => {
  const s = sessionOf(req);
  if (s) sessions.delete(s);
  res.setHeader("Set-Cookie", `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
  res.json({ ok: true });
});

// Everything under /api except health and login needs a session.
app.use("/api", (req, res, next) => {
  if (sessionOf(req)) return next();
  res.status(401).json({ error: "Login required." });
});

app.get(
  "/api/status",
  wrap(async (_req, res) => {
    const lists = await blocklistStatus();
    let suricata: unknown = { ok: false };
    try {
      suricata = await (await fetch(`${process.env.SURICATA_URL || "http://127.0.0.1:10351"}/health`, { signal: AbortSignal.timeout(3000) })).json();
    } catch {
      /* down */
    }
    res.json({
      virustotal: Boolean(VT_KEY),
      abuseipdb: Boolean(ABUSE_KEY),
      retention_days: RETENTION_DAYS,
      suricata,
      blocklists: lists.map((l) => ({ ...l, fetched_UTC: iso(l.fetched_UTC) })),
      queue: queue.length + (busy ? 1 : 0),
    });
  }),
);

const MAGIC = [
  Buffer.from([0x0a, 0x0d, 0x0d, 0x0a]), // pcapng
  Buffer.from([0xd4, 0xc3, 0xb2, 0xa1]), // pcap LE
  Buffer.from([0xa1, 0xb2, 0xc3, 0xd4]), // pcap BE
  Buffer.from([0x4d, 0x3c, 0xb2, 0xa1]), // pcap ns LE
  Buffer.from([0xa1, 0xb2, 0x3c, 0x4d]), // pcap ns BE
];

app.post(
  "/api/captures",
  upload.single("file"),
  wrap(async (req, res) => {
    const f = req.file;
    if (!f) return res.status(400).json({ error: "No file uploaded (form field 'file')." });
    const head = Buffer.alloc(4);
    const fh = await fsp.open(f.path, "r");
    await fh.read(head, 0, 4, 0);
    await fh.close();
    if (!MAGIC.some((m) => m.equals(head))) {
      await fsp.rm(f.path, { force: true });
      return res.status(400).json({ error: "That doesn't look like a pcap or pcapng capture file." });
    }
    const hash = crypto.createHash("sha256");
    await new Promise<void>((resolve, reject) => fs.createReadStream(f.path).on("data", (d) => hash.update(d)).on("end", resolve).on("error", reject));
    const original = path.basename(f.originalname || "capture.pcapng").slice(0, 255);
    // Move the file into place first, then create the row, so a delete can never miss the file.
    const stored = `${crypto.randomUUID()}-${safeName(original)}`;
    await fsp.rename(f.path, path.join(DIRS.captures, stored));
    let id: number;
    try {
      const [ins] = await pool.query("INSERT INTO captures (original_name, stored_name, size_bytes, sha256, status, uploaded_UTC) VALUES (?, ?, ?, ?, 'queued', UTC_TIMESTAMP())", [
        original,
        stored,
        f.size,
        hash.digest("hex"),
      ]);
      id = (ins as any).insertId as number;
    } catch (err) {
      await fsp.rm(path.join(DIRS.captures, stored), { force: true });
      throw err;
    }
    queue.push(id);
    void pump();
    log(`capture ${id}: uploaded ${original} (${f.size} bytes)`);
    res.status(201).json({ id });
  }),
);

app.get(
  "/api/captures",
  wrap(async (_req, res) => {
    const [rows] = await pool.query(
      `SELECT c.id, c.original_name, c.size_bytes, c.status, c.stage, c.error, c.packet_count, c.first_packet_UTC, c.last_packet_UTC, c.uploaded_UTC, c.finished_UTC,
              r.high_count, r.medium_count, r.low_count
       FROM captures c LEFT JOIN reports r ON r.capture_id=c.id ORDER BY c.id DESC LIMIT 500`,
    );
    const lv = live as LiveProgress | null; // assigned inside callbacks, which TypeScript does not track
    res.json(
      (rows as any[]).map((r) => ({
        ...r,
        first_packet_UTC: iso(r.first_packet_UTC),
        last_packet_UTC: iso(r.last_packet_UTC),
        uploaded_UTC: iso(r.uploaded_UTC),
        finished_UTC: iso(r.finished_UTC),
        queue_position: queue.indexOf(r.id) >= 0 ? queue.indexOf(r.id) + 1 : null,
        progress:
          r.status === "processing" && lv && lv.id === r.id
            ? { step: lv.step, steps: STEPS, done: lv.done, total: lv.total, step_elapsed_ms: Date.now() - lv.stepStarted, elapsed_ms: Date.now() - lv.started }
            : null,
      })),
    );
  }),
);

app.get(
  "/api/captures/:id/report",
  wrap(async (req, res) => {
    const [rows] = await pool.query("SELECT r.markdown, r.file_name, c.original_name FROM reports r JOIN captures c ON c.id=r.capture_id WHERE r.capture_id=?", [Number(req.params.id)]);
    const r = (rows as any[])[0];
    if (!r) return res.status(404).json({ error: "No report for this capture yet." });
    res.json({ markdown: r.markdown, file_name: r.file_name, original_name: r.original_name });
  }),
);

// The host map as data for the interactive map; 404 for reports made before it was stored (re-run them).
app.get(
  "/api/captures/:id/hostmap",
  wrap(async (req, res) => {
    const [rows] = await pool.query("SELECT host_map_json FROM reports WHERE capture_id=?", [Number(req.params.id)]);
    const r = (rows as any[])[0];
    if (!r?.host_map_json) return res.status(404).json({ error: "No host map data for this report; re-run the analysis to get one." });
    res.type("application/json").send(r.host_map_json);
  }),
);

app.get(
  "/api/captures/:id/report.md",
  wrap(async (req, res) => {
    const [rows] = await pool.query("SELECT markdown, file_name FROM reports WHERE capture_id=?", [Number(req.params.id)]);
    const r = (rows as any[])[0];
    if (!r) return res.status(404).send("No report for this capture yet.");
    res.setHeader("Content-Type", "text/markdown; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${r.file_name}"`);
    res.send(r.markdown);
  }),
);

app.post(
  "/api/captures/:id/rerun",
  wrap(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ error: "Bad id." });
    if (current === id || queue.includes(id)) return res.status(409).json({ error: "This capture is already queued or being analysed." });
    const [rows] = await pool.query("SELECT stored_name FROM captures WHERE id=?", [id]);
    const cap = (rows as any[])[0];
    if (!cap) return res.status(404).json({ error: "No such capture." });
    try {
      await fsp.access(path.join(DIRS.captures, path.basename(cap.stored_name)));
    } catch {
      return res.status(410).json({ error: "The capture file is gone; upload it again." });
    }
    // The old report stays readable in the DB until the new one replaces it.
    await pool.query("UPDATE captures SET status='queued', stage=NULL, error=NULL WHERE id=?", [id]);
    queue.push(id);
    void pump();
    log(`capture ${id}: re-run requested`);
    res.status(202).json({ id });
  }),
);

// ---------------------------------------------------------------- raw packet search
// Runs tshark over the stored capture file. Each search term is either an IP address (matched as a packet's
// source or destination) or text (matched case-insensitively in the raw packet bytes, the protocol name or the
// packet summary).
const SEARCH_MAX_ROWS = 1000;
const SEARCH_TIMEOUT_MS = 120_000;

/** Build a tshark display filter from the user's terms; every term is escaped into a quoted regex string. */
function packetFilter(terms: string[], mode: "any" | "all"): string {
  const parts = terms.map((t) => {
    const v = net.isIP(t);
    if (v === 4) return `ip.addr == ${t}`;
    if (v === 6) return `ipv6.addr == ${t}`;
    const re = "(?i)" + t.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&");
    const lit = `"${re.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
    return `(frame matches ${lit} || _ws.col.info matches ${lit} || _ws.col.protocol matches ${lit})`;
  });
  return parts.join(mode === "all" ? " && " : " || ");
}

app.get(
  "/api/captures/:id/packets",
  wrap(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ error: "Bad id." });
    const mode = req.query.mode === "all" ? "all" : "any";
    const terms = String(req.query.q ?? "").trim().split(/\s+/).filter(Boolean);
    if (!terms.length) return res.status(400).json({ error: "Type something to search for." });
    if (terms.length > 20 || terms.some((t) => t.length > 200 || /[\x00-\x1f\x7f]/.test(t)))
      return res.status(400).json({ error: "Use at most 20 search terms of up to 200 characters." });
    const [rows] = await pool.query("SELECT stored_name FROM captures WHERE id=?", [id]);
    const cap = (rows as any[])[0];
    if (!cap) return res.status(404).json({ error: "No such capture." });
    const file = path.join(DIRS.captures, path.basename(cap.stored_name));
    try {
      await fsp.access(file);
    } catch {
      return res.status(410).json({ error: "The capture file is gone, so its packets cannot be searched." });
    }
    const args = ["-r", file, "-n", "-Y", packetFilter(terms, mode), "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
      "-e", "frame.number", "-e", "frame.time_epoch", "-e", "_ws.col.def_src", "-e", "_ws.col.def_dst",
      "-e", "_ws.col.protocol", "-e", "frame.len", "-e", "_ws.col.info"];
    const child = spawn("tshark", args, { stdio: ["ignore", "pipe", "pipe"] });
    const packets: any[] = [];
    let more = false, timedOut = false, stderr = "", buf = "";
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, SEARCH_TIMEOUT_MS);
    req.on("close", () => { if (!res.writableEnded) child.kill("SIGKILL"); });
    child.stderr.on("data", (d) => { if (stderr.length < 4000) stderr += d; });
    child.stdout.on("data", (d) => {
      buf += d;
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (!line) continue;
        if (packets.length >= SEARCH_MAX_ROWS) { more = true; child.kill("SIGKILL"); return; }
        const [no, t, src, dst, proto, len, info] = line.split("\t");
        packets.push({ no: Number(no), time_UTC: isoUtc(new Date(Number(t) * 1000)), src, dst, proto, len: Number(len), info: (info ?? "").trim() });
      }
    });
    const code: number | null = await new Promise((r) => child.on("close", r));
    clearTimeout(timer);
    if (res.writableEnded) return;
    if (code !== 0 && !more && !timedOut && !packets.length)
      return res.status(500).json({ error: `tshark could not search the file: ${stderr.trim().slice(0, 300) || `exit ${code}`}` });
    res.json({ packets, more, timed_out: timedOut, limit: SEARCH_MAX_ROWS });
  }),
);

// ---------------------------------------------------------------- marks (whitelist, blacklist, to-do)
// Whitelist and blacklist mark a host (IP) across all captures, as a label only: they do not change the analysis.
// Notes are multi-line and effectively unlimited (MEDIUMTEXT); this cap only guards against runaway input.
const NOTE_MAX = 65000;
// A to-do marks one line of one report. Marks are only ever removed by an explicit DELETE /api/marks/:id.

const MARK_KINDS = new Set(["whitelist", "blacklist", "todo"]);
const lineKey = (section: string, text: string) => crypto.createHash("sha256").update(`${section}\n${text}`).digest("hex");

app.get(
  "/api/marks",
  wrap(async (_req, res) => {
    const [rows] = await pool.query(
      `SELECT m.id, m.kind, m.host, m.capture_id, m.capture_name, m.section, m.line_text, m.note, m.done_UTC, m.created_UTC,
              (c.id IS NOT NULL AND r.capture_id IS NOT NULL) AS report_exists
       FROM marks m LEFT JOIN captures c ON c.id=m.capture_id LEFT JOIN reports r ON r.capture_id=m.capture_id ORDER BY m.id DESC`,
    );
    res.json((rows as any[]).map((r) => ({ ...r, report_exists: Boolean(r.report_exists), done_UTC: iso(r.done_UTC), created_UTC: iso(r.created_UTC) })));
  }),
);

app.post(
  "/api/marks",
  express.json({ limit: "512kb" }),
  wrap(async (req, res) => {
    const b = req.body ?? {};
    const kind = String(b.kind ?? "");
    const captureId = Number(b.capture_id);
    const section = String(b.section ?? "").slice(0, 80);
    const text = String(b.line_text ?? "").slice(0, 8000);
    const note = b.note ? String(b.note).slice(0, NOTE_MAX) : null;
    if (!MARK_KINDS.has(kind) || !Number.isInteger(captureId) || !section || !text) return res.status(400).json({ error: "Bad mark." });
    const host = kind === "todo" ? null : String(b.host ?? "");
    if (host !== null && !net.isIP(host)) return res.status(400).json({ error: "Whitelist and blacklist need an IP address." });
    const [caps] = await pool.query("SELECT original_name FROM captures WHERE id=?", [captureId]);
    const cap = (caps as any[])[0];
    if (!cap) return res.status(404).json({ error: "No such capture." });
    const key = lineKey(section, text);
    if (host !== null) {
      // One list per host: marking it on the other list moves it there.
      const [have] = await pool.query("SELECT id, kind FROM marks WHERE host=? AND kind IN ('whitelist','blacklist')", [host]);
      const h = (have as any[])[0];
      if (h) {
        if (h.kind !== kind) await pool.query("UPDATE marks SET kind=? WHERE id=?", [kind, h.id]);
        return res.json({ id: h.id });
      }
    } else {
      const [have] = await pool.query("SELECT id FROM marks WHERE kind='todo' AND capture_id=? AND line_key=?", [captureId, key]);
      const h = (have as any[])[0];
      if (h) return res.json({ id: h.id });
    }
    const [ins] = await pool.query(
      "INSERT INTO marks (kind, host, capture_id, capture_name, section, line_text, line_key, note, created_UTC) VALUES (?,?,?,?,?,?,?,?,UTC_TIMESTAMP())",
      [kind, host, captureId, cap.original_name, section, text, key, note],
    );
    res.status(201).json({ id: (ins as any).insertId });
  }),
);

app.patch(
  "/api/marks/:id",
  express.json({ limit: "512kb" }),
  wrap(async (req, res) => {
    const id = Number(req.params.id);
    const b = req.body ?? {};
    if (!Number.isInteger(id)) return res.status(400).json({ error: "Bad id." });
    if ("note" in b) await pool.query("UPDATE marks SET note=? WHERE id=?", [b.note ? String(b.note).slice(0, NOTE_MAX) : null, id]);
    if ("done" in b) await pool.query(`UPDATE marks SET done_UTC=${b.done ? "UTC_TIMESTAMP()" : "NULL"} WHERE id=? AND kind='todo'`, [id]);
    res.json({ ok: true });
  }),
);

app.delete(
  "/api/marks/:id",
  wrap(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ error: "Bad id." });
    await pool.query("DELETE FROM marks WHERE id=?", [id]);
    res.json({ ok: true });
  }),
);

app.delete(
  "/api/captures/:id",
  wrap(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id)) return res.status(400).json({ error: "Bad id." });
    if (!(await deleteCapture(id))) return res.status(409).json({ error: "This capture is being analysed right now; delete it when it has finished." });
    res.json({ ok: true });
  }),
);

app.use("/vendor/marked", express.static(path.join(appRoot, "node_modules/marked/lib")));
app.use("/vendor/cytoscape", express.static(path.join(appRoot, "node_modules/cytoscape/dist")));
app.use("/vendor/mermaid", express.static(path.join(appRoot, "node_modules/mermaid/dist")));
app.use(express.static(path.join(appRoot, "public")));

app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
  if (err?.code === "LIMIT_FILE_SIZE") return res.status(413).json({ error: `File is larger than ${MAX_UPLOAD / 1048576} MiB.` });
  const status = Number(err?.status ?? err?.statusCode);
  if (status >= 400 && status < 500) return res.status(status).json({ error: status === 400 ? "Bad request." : `Request refused (HTTP ${status}).` });
  if (err?.name === "MulterError") return res.status(400).json({ error: "Bad upload request." });
  log(`error: ${err?.stack ?? err}`);
  res.status(500).json({ error: "Internal error; see the app log." });
});

async function main() {
  for (const d of Object.values(DIRS)) await fsp.mkdir(d, { recursive: true });
  // Leftover partial uploads from a crash.
  for (const f of await fsp.readdir(DIRS.incoming)) await fsp.rm(path.join(DIRS.incoming, f), { force: true });
  if (!APP_PASSWORD || APP_PASSWORD === "none") throw new Error("APP_PASSWORD is not set; run scripts/install.sh to create the login password.");
  await initDb();
  await sweepOrphans();
  startBlocklistTimer();
  const retention = () => applyRetention().catch((e) => log(`retention failed: ${e.message}`));
  void retention();
  setInterval(retention, 3600 * 1000).unref();
  app.listen(PORT, "0.0.0.0", () => log(`listening on :${PORT}`));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
