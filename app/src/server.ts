// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// HTTP server: upload captures, queue analyses, serve reports and the web UI.

import crypto from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import { spawn } from "node:child_process";
import net from "node:net";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";
import express, { type NextFunction, type Request, type Response } from "express";
import multer from "multer";
import { analyse, STEPS, type Progress } from "./analyse.js";
import { blocklistStatus, startBlocklistTimer } from "./blocklists.js";
import { initDb, markKeyReady, pool, pruneCaches } from "./db.js";
import { ABUSE_KEY, GEO_LOOKUP, VT_KEY } from "./enrich.js";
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
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));
/** Route ids: positive integers only. */
const idParam = (v: unknown) => {
  const n = Number(v);
  return Number.isInteger(n) && n > 0 ? n : null;
};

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
    const map = buildHostMap(a);
    const md = renderReport(a, cap.original_name, new Date(), map);
    const hostMap = JSON.stringify(map);
    const reportName = `${id}-${safeName(cap.original_name).replace(/\.(pcapng|pcap|cap)$/i, "")}.md`;
    await fsp.writeFile(path.join(DIRS.reports, reportName), md);
    const c = (s: string) => a.findings.filter((f) => f.severity === s).length;
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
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
    log(`capture ${id}: failed: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}`);
    await pool.query("UPDATE captures SET status='failed', stage=NULL, error=?, finished_UTC=UTC_TIMESTAMP() WHERE id=?", [errText(err).slice(0, 2000), id]);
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
        log(`capture ${id}: could not finish or record the result: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}`);
      } finally {
        current = null;
      }
    }
  } finally {
    busy = false;
  }
}

// ---------------------------------------------------------------- delete and retention

/** Remove a capture, its report file and its DB rows (the report cascades). False if it is being analysed. */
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

/** Captures left queued or half-analysed by a restart: queue them again when the file is still there. */
async function requeueInterrupted() {
  const [rows] = await pool.query("SELECT id, stored_name FROM captures WHERE status IN ('queued','processing') ORDER BY id");
  for (const r of rows as { id: number; stored_name: string }[]) {
    let present = true;
    try {
      await fsp.access(path.join(DIRS.captures, path.basename(r.stored_name)));
    } catch {
      present = false;
    }
    if (present) {
      await pool.query("UPDATE captures SET status='queued', stage=NULL, error=NULL WHERE id=?", [r.id]);
      if (!queue.includes(r.id)) queue.push(r.id);
      log(`capture ${r.id}: interrupted by a restart, queued again`);
    } else {
      await pool.query("UPDATE captures SET status='failed', stage=NULL, error='Interrupted by an app restart and the capture file is gone; upload it again.', finished_UTC=UTC_TIMESTAMP() WHERE id=?", [r.id]);
    }
  }
  if (queue.length) void pump();
}

async function applyRetention() {
  if (!RETENTION_DAYS) return;
  const [rows] = await pool.query("SELECT id FROM captures WHERE uploaded_UTC < UTC_TIMESTAMP() - INTERVAL ? DAY AND status IN ('done','failed')", [RETENTION_DAYS]);
  for (const r of rows as any[]) await deleteCapture(r.id);
  if ((rows as any[]).length) log(`retention: removed ${(rows as any[]).length} capture(s) older than ${RETENTION_DAYS} days`);
}

// ---------------------------------------------------------------- login (one shared password, session cookie)

/** Session tokens. A session ends after SESSION_IDLE_HOURS without a request, or SESSION_MAX_DAYS after login,
 *  whichever comes first; expired ones are pruned every 10 minutes. */
const sessions = new Map<string, { created: number; lastSeen: number }>();
const SESSION_IDLE_MS = Math.max(0.1, Number(process.env.SESSION_IDLE_HOURS || 12) || 12) * 3600 * 1000;
const SESSION_MAX_MS = Math.max(0.01, Number(process.env.SESSION_MAX_DAYS || 7) || 7) * 86400 * 1000;
const sessionAlive = (s: { created: number; lastSeen: number }, now: number) => now - s.lastSeen < SESSION_IDLE_MS && now - s.created < SESSION_MAX_MS;
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of sessions) if (!sessionAlive(v, now)) sessions.delete(k);
}, 10 * 60 * 1000).unref();
/** Unique name: browsers share cookies between all ports of a host, so a generic "session" would clash with other apps. */
const COOKIE = "wireshark_session";
const sha = (s: string) => crypto.createHash("sha256").update(s).digest();
/** Wrong passwords per client address; the 11th try within the window is refused. */
const failures = new Map<string, { count: number; first: number }>();
const FAIL_LIMIT = 10;
const FAIL_WINDOW_MS = 15 * 60 * 1000;

/** The caller's session token, refreshing its idle timer; null when missing or expired. */
function sessionOf(req: Request): string | null {
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const [k, v] = part.trim().split("=");
    if (k !== COOKIE || !v) continue;
    const s = sessions.get(v);
    if (!s) continue;
    const now = Date.now();
    if (!sessionAlive(s, now)) {
      sessions.delete(v);
      continue;
    }
    s.lastSeen = now;
    return v;
  }
  return null;
}

// ---------------------------------------------------------------- security headers

/** sha256 hashes (CSP form) of the inline scripts in index.html: the small theme script that runs before first paint. */
function inlineScriptHashes(): string[] {
  try {
    const html = fs.readFileSync(path.join(appRoot, "public", "index.html"), "utf8");
    const out: string[] = [];
    for (const m of html.matchAll(/<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi))
      if (m[1].trim()) out.push(`'sha256-${crypto.createHash("sha256").update(m[1], "utf8").digest("base64")}'`);
    if (!out.length) log("CSP: no inline script found in public/index.html; the theme script hash is left out");
    return out;
  } catch (err) {
    log(`CSP: could not read public/index.html (${errText(err)}); the theme script hash is left out`);
    return [];
  }
}

let csp = "";
function buildCsp() {
  csp = [
    "default-src 'self'",
    ["script-src 'self'", ...inlineScriptHashes()].join(" "),
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join("; ");
}
buildCsp();

function securityHeaders(_req: Request, res: Response, next: NextFunction) {
  res.setHeader("Content-Security-Policy", csp);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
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
app.use(securityHeaders);
app.use(sameOrigin);

/** What the upload storage records besides multer's own fields. */
interface Received { path: string; size: number; sha256: string; head: Buffer }

/** Multer storage that writes the upload to DATA/incoming and hashes it on the way in (one read of the file, not two),
 *  keeping the first bytes for the file-type check. */
const hashingStorage: multer.StorageEngine = {
  _handleFile(_req, file, cb) {
    const tmp = path.join(DIRS.incoming, crypto.randomUUID());
    const hash = crypto.createHash("sha256");
    let size = 0;
    let head = Buffer.alloc(0);
    file.stream.on("data", (d: Buffer) => {
      hash.update(d);
      size += d.length;
      if (head.length < 4) head = Buffer.concat([head, d.subarray(0, 4 - head.length)]);
    });
    pipeline(file.stream, fs.createWriteStream(tmp, { flags: "wx" })).then(
      () => cb(null, { path: tmp, size, sha256: hash.digest("hex"), head } as Partial<Express.Multer.File>),
      (err) => fs.rm(tmp, { force: true }, () => cb(err)),
    );
  },
  _removeFile(_req, file, cb) {
    fs.rm(file.path, { force: true }, (err) => cb(err));
  },
};
const upload = multer({ storage: hashingStorage, limits: { fileSize: MAX_UPLOAD, files: 1, fields: 10, parts: 11 } });

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, time_UTC: isoUtc(new Date()) });
});

app.post("/api/login", express.json({ limit: "4kb" }), (req, res) => {
  const ip = req.socket.remoteAddress ?? "?";
  const now = Date.now();
  for (const [k, v] of failures) if (now - v.first > FAIL_WINDOW_MS) failures.delete(k);
  if ((failures.get(ip)?.count ?? 0) >= FAIL_LIMIT)
    return res.status(429).json({ error: "Too many wrong passwords. Try again in 15 minutes." });
  const given = typeof req.body?.password === "string" ? req.body.password : "";
  if (!crypto.timingSafeEqual(sha(given), sha(APP_PASSWORD))) {
    const cur = failures.get(ip) ?? { count: 0, first: Date.now() };
    cur.count++;
    failures.set(ip, cur);
    log(`login failed from ${ip}`);
    return res.status(401).json({ error: "Wrong password." });
  }
  failures.delete(ip);
  const token = crypto.randomBytes(32).toString("hex");
  sessions.set(token, { created: now, lastSeen: now });
  // No Max-Age/Expires: the cookie ends when the browser closes (or earlier, when the server-side session expires).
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
  async (_req, res) => {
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
      geo_lookup: GEO_LOOKUP,
      suricata,
      blocklists: lists.map((l) => ({ ...l, fetched_UTC: iso(l.fetched_UTC) })),
      queue: queue.length + (busy ? 1 : 0),
    });
  },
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
  async (req, res) => {
    const f = req.file as (Express.Multer.File & Partial<Received>) | undefined;
    if (!f) return res.status(400).json({ error: "No file uploaded (form field 'file')." });
    let id: number;
    try {
      if (!f.head || !MAGIC.some((m) => m.equals(f.head!))) return res.status(400).json({ error: "That doesn't look like a pcap or pcapng capture file." });
      const original = path.basename(f.originalname || "capture.pcapng").slice(0, 255);
      // Move the file into place first, then create the row, so a delete can never miss the file.
      const stored = `${crypto.randomUUID()}-${safeName(original)}`;
      await fsp.rename(f.path, path.join(DIRS.captures, stored));
      try {
        const [ins] = await pool.query("INSERT INTO captures (original_name, stored_name, size_bytes, sha256, status, uploaded_UTC) VALUES (?, ?, ?, ?, 'queued', UTC_TIMESTAMP())", [
          original,
          stored,
          f.size,
          f.sha256,
        ]);
        id = (ins as any).insertId as number;
      } catch (err) {
        await fsp.rm(path.join(DIRS.captures, stored), { force: true });
        throw err;
      }
      log(`capture ${id}: uploaded ${original} (${f.size} bytes)`);
    } finally {
      // Gone already when it was moved into place; otherwise (rejected or failed) the temp file is removed here.
      await fsp.rm(f.path, { force: true });
    }
    queue.push(id);
    void pump();
    res.status(201).json({ id });
  },
);

app.get(
  "/api/captures",
  async (_req, res) => {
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
  },
);

app.get(
  "/api/captures/:id/report",
  async (req, res) => {
    const id = idParam(req.params.id);
    if (id === null) return res.status(400).json({ error: "Bad id." });
    const [rows] = await pool.query("SELECT r.markdown, r.file_name, c.original_name FROM reports r JOIN captures c ON c.id=r.capture_id WHERE r.capture_id=?", [id]);
    const r = (rows as any[])[0];
    if (!r) return res.status(404).json({ error: "No report for this capture yet." });
    res.json({ markdown: r.markdown, file_name: r.file_name, original_name: r.original_name });
  },
);

// The host map as data for the interactive map; 404 for reports made before it was stored (re-run them).
app.get(
  "/api/captures/:id/hostmap",
  async (req, res) => {
    const id = idParam(req.params.id);
    if (id === null) return res.status(400).json({ error: "Bad id." });
    const [rows] = await pool.query("SELECT host_map_json FROM reports WHERE capture_id=?", [id]);
    const r = (rows as any[])[0];
    if (!r?.host_map_json) return res.status(404).json({ error: "No host map data for this report; re-run the analysis to get one." });
    res.type("application/json").send(r.host_map_json);
  },
);

app.get(
  "/api/captures/:id/report.md",
  async (req, res) => {
    const id = idParam(req.params.id);
    if (id === null) return res.status(400).send("Bad id.");
    const [rows] = await pool.query("SELECT r.markdown, r.file_name, c.original_name FROM reports r JOIN captures c ON c.id=r.capture_id WHERE r.capture_id=?", [id]);
    const r = (rows as any[])[0];
    if (!r) return res.status(404).send("No report for this capture yet.");
    res.setHeader("Content-Type", "text/markdown; charset=utf-8");
    res.setHeader("Content-Disposition", contentDisposition(id, r.file_name, r.original_name));
    res.send(r.markdown);
  },
);

/** attachment; with an ASCII fallback name and the real (UTF-8) name per RFC 6266 / RFC 5987. */
function contentDisposition(id: number, fileName: string, originalName: string): string {
  const ascii = (fileName || `${id}-report.md`).replace(/[^\x20-\x7e]|["\\]/g, "_");
  const real = `${id}-${String(originalName || "capture").replace(/\.(pcapng|pcap|cap)$/i, "").replace(/[\r\n]/g, " ")}.md`;
  const encoded = encodeURIComponent(real).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}

/** Captures between the re-run request and the queue push (the checks below await the DB). */
const rerunning = new Set<number>();

app.post(
  "/api/captures/:id/rerun",
  async (req, res) => {
    const id = idParam(req.params.id);
    if (id === null) return res.status(400).json({ error: "Bad id." });
    if (current === id || queue.includes(id) || rerunning.has(id)) return res.status(409).json({ error: "This capture is already queued or being analysed." });
    rerunning.add(id);
    try {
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
    } finally {
      rerunning.delete(id);
    }
    void pump();
    log(`capture ${id}: re-run requested`);
    res.status(202).json({ id });
  },
);

// ---------------------------------------------------------------- raw packet search
// Runs tshark over the stored capture file. Each search term is either an IP address (matched as a packet's
// source or destination) or text (matched case-insensitively in the raw packet bytes, the protocol name or the
// packet summary).
const SEARCH_MAX_ROWS = 1000;
const SEARCH_TIMEOUT_MS = 120_000;
/** Packet searches running at once (each is a tshark reading the whole capture). */
const SEARCH_MAX_RUNNING = 2;
let searches = 0;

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
  async (req, res) => {
    const id = idParam(req.params.id);
    if (id === null) return res.status(400).json({ error: "Bad id." });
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
    if (searches >= SEARCH_MAX_RUNNING) return res.status(429).json({ error: "Too many packet searches running; try again shortly." });
    searches++;
    try {
      const args = ["-r", file, "-n", "-Y", packetFilter(terms, mode), "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f",
        "-e", "frame.number", "-e", "frame.time_epoch", "-e", "_ws.col.def_src", "-e", "_ws.col.def_dst",
        "-e", "_ws.col.protocol", "-e", "frame.len", "-e", "_ws.col.info"];
      // The client may have gone away while the capture was looked up; its close event has already fired then.
      if (res.destroyed || req.socket.destroyed) return;
      const child = spawn("tshark", args, { stdio: ["ignore", "pipe", "pipe"] });
      const packets: any[] = [];
      let more = false, timedOut = false, stderr = "", buf = "";
      const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, SEARCH_TIMEOUT_MS);
      // The client went away before the answer was sent: stop tshark.
      res.on("close", () => { if (!res.writableEnded) child.kill("SIGKILL"); });
      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (d: string) => { if (stderr.length < 4000) stderr += d; });
      child.stdout.on("data", (d: string) => {
        if (more) return;
        buf += d;
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl);
          buf = buf.slice(nl + 1);
          if (!line) continue;
          if (packets.length >= SEARCH_MAX_ROWS) { more = true; buf = ""; child.kill("SIGKILL"); return; }
          const [no, t, src, dst, proto, len, info] = line.split("\t");
          packets.push({ no: Number(no), time_UTC: isoUtc(new Date(Number(t) * 1000)), src, dst, proto, len: Number(len), info: (info ?? "").trim() });
        }
      });
      const result: { code: number | null; spawnError?: Error } = await new Promise((r) => {
        child.on("error", (err) => r({ code: null, spawnError: err }));
        child.on("close", (code) => r({ code }));
      });
      clearTimeout(timer);
      if (res.writableEnded || res.destroyed) return;
      if (result.spawnError) return res.status(500).json({ error: `Could not start tshark: ${result.spawnError.message}` });
      if (result.code !== 0 && !more && !timedOut && !packets.length)
        return res.status(500).json({ error: `tshark could not search the file: ${stderr.trim().slice(0, 300) || `exit ${result.code}`}` });
      res.json({ packets, more, timed_out: timedOut, limit: SEARCH_MAX_ROWS });
    } finally {
      searches--;
    }
  },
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
  async (_req, res) => {
    const [rows] = await pool.query(
      `SELECT m.id, m.kind, m.host, m.capture_id, m.capture_name, m.section, m.line_text, m.note, m.done_UTC, m.created_UTC,
              (c.id IS NOT NULL AND r.capture_id IS NOT NULL) AS report_exists
       FROM marks m LEFT JOIN captures c ON c.id=m.capture_id LEFT JOIN reports r ON r.capture_id=m.capture_id ORDER BY m.id DESC`,
    );
    res.json((rows as any[]).map((r) => ({ ...r, report_exists: Boolean(r.report_exists), done_UTC: iso(r.done_UTC), created_UTC: iso(r.created_UTC) })));
  },
);

app.post(
  "/api/marks",
  express.json({ limit: "512kb" }),
  async (req, res) => {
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
    // Only decides 201 (new) vs 200 (already there); the unique key below is what prevents duplicates.
    const [have] =
      host !== null
        ? await pool.query("SELECT id FROM marks WHERE host=? AND kind IN ('whitelist','blacklist') LIMIT 1", [host])
        : await pool.query("SELECT id FROM marks WHERE kind='todo' AND capture_id=? AND line_key=? LIMIT 1", [captureId, key]);
    const existed = (have as unknown[]).length > 0;
    if (!markKeyReady() && existed) {
      // No unique key (its migration failed at startup): keep one row per host / line by hand.
      const prev = (have as { id: number }[])[0];
      if (host !== null) await pool.query("UPDATE marks SET kind=? WHERE id=?", [kind, prev.id]);
      return res.status(200).json({ id: prev.id });
    }
    // One row per host on the white/blacklist (marking it on the other list moves it there) and one per report line
    // on the to-do list, enforced by the unique mark_key: two quick clicks cannot create two rows.
    const [ins] = await pool.query(
      `INSERT INTO marks (kind, host, capture_id, capture_name, section, line_text, line_key, note, created_UTC) VALUES (?,?,?,?,?,?,?,?,UTC_TIMESTAMP())
       ON DUPLICATE KEY UPDATE kind=VALUES(kind), id=LAST_INSERT_ID(id)`,
      [kind, host, captureId, cap.original_name, section, text, key, note],
    );
    res.status(existed ? 200 : 201).json({ id: (ins as { insertId: number }).insertId });
  },
);

app.patch(
  "/api/marks/:id",
  express.json({ limit: "512kb" }),
  async (req, res) => {
    const id = idParam(req.params.id);
    const b = req.body ?? {};
    if (id === null) return res.status(400).json({ error: "Bad id." });
    if ("note" in b) await pool.query("UPDATE marks SET note=? WHERE id=?", [b.note ? String(b.note).slice(0, NOTE_MAX) : null, id]);
    if ("done" in b) await pool.query(`UPDATE marks SET done_UTC=${b.done ? "UTC_TIMESTAMP()" : "NULL"} WHERE id=? AND kind='todo'`, [id]);
    res.json({ ok: true });
  },
);

app.delete(
  "/api/marks/:id",
  async (req, res) => {
    const id = idParam(req.params.id);
    if (id === null) return res.status(400).json({ error: "Bad id." });
    await pool.query("DELETE FROM marks WHERE id=?", [id]);
    res.json({ ok: true });
  },
);

app.delete(
  "/api/captures/:id",
  async (req, res) => {
    const id = idParam(req.params.id);
    if (id === null) return res.status(400).json({ error: "Bad id." });
    if (!(await deleteCapture(id))) return res.status(409).json({ error: "This capture is being analysed right now; delete it when it has finished." });
    res.json({ ok: true });
  },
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
  const hourly = async () => {
    await applyRetention().catch((e) => log(`retention failed: ${errText(e)}`));
    await pruneCaches()
      .then((n) => n && log(`lookup cache: removed ${n} entries older than 31 days`))
      .catch((e) => log(`cache pruning failed: ${errText(e)}`));
  };
  void hourly();
  setInterval(() => void hourly(), 3600 * 1000).unref();
  // Before listening, so a new upload or re-run cannot be picked up and then queued a second time here.
  await requeueInterrupted();
  const srv = app.listen(PORT, "0.0.0.0", () => log(`listening on :${PORT}`));
  // Uploads of up to MAX_UPLOAD_MB can take longer than Node's default 5-minute request limit on a slow link.
  // A request has no total time limit; headers must still arrive within headersTimeout, and a socket with no
  // traffic at all is closed after 10 minutes.
  srv.requestTimeout = 0;
  srv.headersTimeout = 60_000;
  srv.timeout = 600_000;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
