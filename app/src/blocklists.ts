// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Public threat blocklists: fetched into MariaDB, refreshed daily, matched against IPs and domains.

import crypto from "node:crypto";
import { promisify } from "node:util";
import zlib from "node:zlib";
import { pool } from "./db.js";
import { RangeSet, cidrRange, isExternal } from "./net.js";

type Parser = "ip" | "hosts" | "spamhaus-json" | "urlhaus-csv" | "threatfox-csv";

interface Source {
  id: string;
  label: string;
  /** "{key}" is replaced by the abuse.ch Auth-Key; the key itself is never stored or logged. */
  url: string;
  parser: Parser;
  needsKey?: boolean;
  zip?: boolean;
}

/** ThreatFox entries not seen for longer than this are not used. */
const THREATFOX_MAX_AGE_DAYS = Math.max(1, Number(process.env.THREATFOX_MAX_AGE_DAYS || 90) || 90);

/** Canonical form of a URL for exact matching: lower-case scheme and host, no default port, path and query as given. */
export function normalizeUrl(u: string): string | null {
  try {
    const x = new URL(u.trim());
    if (x.protocol !== "http:" && x.protocol !== "https:") return null;
    return `${x.protocol}//${x.hostname.toLowerCase().replace(/\.$/, "")}${x.port ? `:${x.port}` : ""}${x.pathname}${x.search}`;
  } catch {
    return null;
  }
}
/** URL entries are stored as a hash, so long URLs fit the indexed column. */
const urlKey = (normalized: string) => "sha256:" + crypto.createHash("sha256").update(normalized).digest("hex");

const ABUSECH_KEY = ((v) => (v && v !== "none" ? v : undefined))(process.env.ABUSECH_AUTH_KEY?.trim());

export const SOURCES: Source[] = [
  { id: "feodo", label: "abuse.ch Feodo Tracker (botnet command-and-control servers)", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", parser: "ip" },
  { id: "urlhaus", label: "abuse.ch URLhaus (malware download URLs, recent)", url: "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", parser: "urlhaus-csv", needsKey: true },
  { id: "threatfox", label: "abuse.ch ThreatFox (malware IPs, domains and URLs)", url: "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip", parser: "threatfox-csv", needsKey: true, zip: true },
  { id: "spamhaus-drop", label: "Spamhaus DROP (hijacked / criminal networks)", url: "https://www.spamhaus.org/drop/drop_v4.json", parser: "spamhaus-json" },
  { id: "firehol-level1", label: "FireHOL level 1 (attackers, malware, abuse)", url: "https://iplists.firehol.org/files/firehol_level1.netset", parser: "ip" },
];

const REFRESH_HOURS = Number(process.env.BLOCKLIST_REFRESH_HOURS || 24);
const IP_RE = /(\d{1,3}(?:\.\d{1,3}){3})(\/\d{1,2})?/;
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

interface Entry {
  kind: "ip" | "domain" | "url";
  value: string;
  start?: number;
  end?: number;
  /** What the list says about the entry (malware family, threat type, first seen). */
  info?: string;
}

/** Host part of a URL, or of "ip:port", as an IP or domain entry. */
function hostEntry(value: string): Entry | null {
  let host = value.trim().toLowerCase();
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//.test(host)) host = new URL(host).hostname;
  } catch {
    return null;
  }
  host = host.replace(/:\d+$/, "").replace(/\.$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const r = cidrRange(host);
    return r ? { kind: "ip", value: host, start: r[0], end: r[1] } : null;
  }
  return DOMAIN_RE.test(host) ? { kind: "domain", value: host } : null;
}

/** Fields of one CSV line with "quoted" values (abuse.ch exports). */
function csvFields(line: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i <= line.length) {
    while (line[i] === " ") i++;
    let v = "";
    if (line[i] === '"') {
      i++;
      while (i < line.length) {
        if (line[i] === '"' && line[i + 1] === '"') (v += '"'), (i += 2);
        else if (line[i] === '"') { i++; break; }
        else v += line[i++];
      }
      while (i < line.length && line[i] !== ",") i++;
    } else {
      const j = line.indexOf(",", i);
      v = line.slice(i, j < 0 ? line.length : j);
      i = j < 0 ? line.length : j;
    }
    out.push(v.trim());
    i++; // skip the comma
  }
  return out;
}

/** Largest blocklist download, and largest unzipped file, in MiB. Guards memory against a broken or hostile feed. */
const MAX_LIST_BYTES = Math.max(1, Number(process.env.BLOCKLIST_MAX_MB || 512) || 512) * 1024 * 1024;
const inflateRaw = promisify(zlib.inflateRaw);

/** The first file in a zip archive (stored or deflated), enough for the abuse.ch exports. Inflates without
 *  blocking the event loop, and refuses output larger than MAX_LIST_BYTES. */
async function unzipFirst(buf: Buffer): Promise<Buffer> {
  const eocd = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0) throw new Error("not a zip file");
  const cd = buf.readUInt32LE(eocd + 16);
  if (buf.readUInt32LE(cd) !== 0x02014b50) throw new Error("bad zip directory");
  const method = buf.readUInt16LE(cd + 10);
  const size = buf.readUInt32LE(cd + 20);
  const local = buf.readUInt32LE(cd + 42);
  const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
  const data = buf.subarray(start, start + size);
  if (method === 0) return data;
  if (method === 8) {
    try {
      return await inflateRaw(data, { maxOutputLength: MAX_LIST_BYTES });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ERR_BUFFER_TOO_LARGE" || err instanceof RangeError)
        throw new Error(`unzipped list is larger than ${MAX_LIST_BYTES / 1048576} MiB (BLOCKLIST_MAX_MB)`);
      throw err;
    }
  }
  throw new Error(`zip method ${method} not supported`);
}

function parse(parser: Parser, text: string): Entry[] {
  const out: Entry[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    if (parser === "urlhaus-csv" || parser === "threatfox-csv") {
      // URLhaus: id, dateadded, url, ... / ThreatFox: first_seen, ioc_id, ioc_value, ioc_type, ...
      // ThreatFox also has last_seen_utc at index 8 (empty when never seen again).
      const f = csvFields(line);
      if (parser === "threatfox-csv") {
        const seen = Date.parse(`${(f[8] || f[0] || "").replace(" ", "T")}Z`);
        if (!Number.isFinite(seen) || seen < Date.now() - THREATFOX_MAX_AGE_DAYS * 86400000) continue;
      }
      const type = parser === "threatfox-csv" ? (f[3] ?? "") : "url";
      // ThreatFox: threat_type 4, malware_printable 7, first_seen 0. URLhaus: dateadded 1, threat 5, tags 6.
      const info = (parser === "threatfox-csv"
        ? [f[7] && `malware ${f[7]}`, f[4] && `threat type ${f[4].replace(/_/g, " ")}`, f[0] && `first seen ${f[0]} UTC`]
        : [f[5] && `threat ${f[5].replace(/_/g, " ")}`, f[6] && `tags ${f[6]}`, f[1] && `added ${f[1]} UTC`]
      ).filter(Boolean).join(", ").slice(0, 255) || undefined;
      if (type === "url") {
        // A malware URL only flags that exact URL, never the whole (often shared) site.
        const n = normalizeUrl(f[2] ?? "");
        if (n) out.push({ kind: "url", value: urlKey(n), info });
        continue;
      }
      if (type !== "domain" && type !== "ip:port") continue;
      const e = hostEntry(f[2] ?? "");
      if (e) out.push({ ...e, info });
      continue;
    }
    if (parser === "spamhaus-json") {
      try {
        const o = JSON.parse(line);
        const r = o.cidr ? cidrRange(o.cidr) : null;
        if (r) out.push({ kind: "ip", value: o.cidr, start: r[0], end: r[1], info: o.sblid ? `Spamhaus record ${o.sblid}` : undefined });
      } catch {
        /* trailer lines */
      }
      continue;
    }
    if (parser === "hosts") {
      const parts = line.split(/\s+/);
      const d = parts[parts.length - 1].toLowerCase();
      const r = /^\d{1,3}(\.\d{1,3}){3}$/.test(d) ? cidrRange(d) : null;
      if (r) {
        out.push({ kind: "ip", value: d, start: r[0], end: r[1] });
        continue;
      }
      if (DOMAIN_RE.test(d) && d !== "localhost") out.push({ kind: "domain", value: d });
      continue;
    }
    const m = line.match(IP_RE);
    if (!m) continue;
    const cidr = m[1] + (m[2] ?? "");
    const r = cidrRange(cidr);
    if (r) out.push({ kind: "ip", value: cidr, start: r[0], end: r[1] });
  }
  return out;
}

const MAX_RESUMES = 5;

/**
 * Download a whole file. Some servers (abuse.ch) cut slow downloads off after
 * about 95 s; when that happens, ask for the rest with a Range request.
 * If-Range with the ETag makes the server send the whole file again (200)
 * instead of the rest, should the file have changed in between.
 */
async function download(url: string, keyError: (msg: string) => Error, needsKey: boolean): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let got = 0;
  let etag: string | null = null;
  for (let attempt = 0; ; attempt++) {
    const headers: Record<string, string> = { "User-Agent": "tool-wireshark" };
    if (got > 0) {
      headers.Range = `bytes=${got}-`;
      if (etag) headers["If-Range"] = etag;
    }
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(180000) });
    if (needsKey && (res.status === 401 || res.status === 403)) throw keyError(`HTTP ${res.status}: the abuse.ch Auth-Key was not accepted`);
    if (got > 0 && res.status === 200) {
      chunks.length = 0; // server sent the whole file again
      got = 0;
    } else if (got > 0 && !(res.status === 206 && res.headers.get("content-range")?.startsWith(`bytes ${got}-`))) {
      throw new Error(`HTTP ${res.status} when resuming the download`);
    } else if (got === 0 && !res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    if (got === 0) etag = res.headers.get("etag");
    const resumable = res.headers.get("accept-ranges") === "bytes" || res.status === 206;
    const announced = Number(res.headers.get("content-length") || 0);
    if (announced && got + announced > MAX_LIST_BYTES) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`download is larger than ${MAX_LIST_BYTES / 1048576} MiB (BLOCKLIST_MAX_MB)`);
    }
    try {
      if (!res.body) throw new Error("empty response");
      for await (const c of res.body as unknown as AsyncIterable<Uint8Array>) {
        chunks.push(Buffer.from(c));
        got += c.length;
        if (got > MAX_LIST_BYTES) {
          const e = new Error(`download is larger than ${MAX_LIST_BYTES / 1048576} MiB (BLOCKLIST_MAX_MB)`);
          (e as Error & { tooLarge?: boolean }).tooLarge = true;
          throw e;
        }
      }
      return Buffer.concat(chunks);
    } catch (err) {
      if ((err as { tooLarge?: boolean }).tooLarge || !resumable || got === 0 || attempt >= MAX_RESUMES) throw err;
      console.log(`download cut off after ${got} bytes, resuming (${attempt + 1}/${MAX_RESUMES})`);
    }
  }
}

async function refreshSource(s: Source): Promise<void> {
  try {
    const keyError = (msg: string) => Object.assign(new Error(msg), { keyProblem: true });
    if (s.needsKey && !ABUSECH_KEY) throw keyError("needs an abuse.ch Auth-Key (ABUSECH_AUTH_KEY)");
    const url = s.url.replace("{key}", encodeURIComponent(ABUSECH_KEY ?? ""));
    const body = await download(url, keyError, !!s.needsKey);
    const entries = parse(s.parser, (s.zip ? await unzipFirst(body) : body).toString("utf8"));
    if (entries.length === 0) throw new Error("no entries parsed");
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      await conn.query("DELETE FROM blocklist_entries WHERE source=?", [s.id]);
      for (let i = 0; i < entries.length; i += 2000) {
        const rows = entries.slice(i, i + 2000).map((e) => [s.id, e.kind, e.value, e.start ?? null, e.end ?? null, e.info ?? null]);
        await conn.query("INSERT INTO blocklist_entries (source, kind, value, range_start, range_end, info) VALUES ?", [rows]);
      }
      await conn.query(
        `INSERT INTO blocklist_sources (source, url, entry_count, error, fetched_UTC) VALUES (?, ?, ?, NULL, UTC_TIMESTAMP())
         ON DUPLICATE KEY UPDATE url=VALUES(url), entry_count=VALUES(entry_count), error=NULL, fetched_UTC=VALUES(fetched_UTC)`,
        [s.id, s.url, entries.length],
      );
      await conn.commit();
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
    console.log(`blocklist ${s.id}: ${entries.length} entries`);
  } catch (err) {
    console.log(`blocklist ${s.id} failed: ${(err as Error).message}`);
    if ((err as Error & { keyProblem?: boolean }).keyProblem) {
      // Without a valid key the old data must not keep matching.
      await pool.query("DELETE FROM blocklist_entries WHERE source=?", [s.id]);
      await pool.query("UPDATE blocklist_sources SET entry_count=0 WHERE source=?", [s.id]);
    }
    await pool.query(
      `INSERT INTO blocklist_sources (source, url, error) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE error=VALUES(error)`,
      [s.id, s.url, (err as Error).message.slice(0, 500)],
    );
  }
}

let index: { ranges: RangeSet; domains: Map<string, string[]>; urls: Map<string, string[]> } | null = null;

async function loadIndex(): Promise<void> {
  // Sources renamed or removed in an update leave rows behind; drop them.
  const ids = SOURCES.map((x) => x.id);
  await pool.query("DELETE FROM blocklist_entries WHERE source NOT IN (?)", [ids]);
  await pool.query("DELETE FROM blocklist_sources WHERE source NOT IN (?)", [ids]);
  const [ipRows] = await pool.query("SELECT source, range_start, range_end FROM blocklist_entries WHERE kind='ip'");
  const [dRows] = await pool.query("SELECT source, value FROM blocklist_entries WHERE kind='domain'");
  const ranges = new RangeSet((ipRows as any[]).map((r) => ({ start: Number(r.range_start), end: Number(r.range_end), label: r.source })));
  const domains = new Map<string, string[]>();
  for (const r of dRows as any[]) {
    const l = domains.get(r.value) ?? [];
    l.push(r.source);
    domains.set(r.value, l);
  }
  const [uRows] = await pool.query("SELECT source, value FROM blocklist_entries WHERE kind='url'");
  const urls = new Map<string, string[]>();
  for (const r of uRows as any[]) {
    const l = urls.get(r.value) ?? [];
    if (!l.includes(r.source)) l.push(r.source);
    urls.set(r.value, l);
  }
  index = { ranges, domains, urls };
}

let refreshing: Promise<void> | null = null;

/** Refresh any source older than REFRESH_HOURS, then reload the in-memory index. */
export function refreshBlocklists(force = false): Promise<void> {
  if (refreshing) return refreshing;
  refreshing = (async () => {
    const [rows] = await pool.query("SELECT source FROM blocklist_sources WHERE error IS NULL AND fetched_UTC > UTC_TIMESTAMP() - INTERVAL ? HOUR", [REFRESH_HOURS]);
    const fresh = new Set((rows as any[]).map((r) => r.source));
    for (const s of SOURCES) if (force || !fresh.has(s.id)) await refreshSource(s);
    await loadIndex();
  })().finally(() => (refreshing = null));
  return refreshing;
}

export function startBlocklistTimer(): void {
  refreshBlocklists().catch((e) => console.log(`blocklist refresh failed: ${e.message}`));
  setInterval(() => refreshBlocklists().catch((e) => console.log(`blocklist refresh failed: ${e.message}`)), 3600 * 1000).unref();
}

export const sourceLabel = (id: string) => SOURCES.find((s) => s.id === id)?.label ?? id;

/** Which blocklists contain this public IP. */
export async function matchIp(ip: string): Promise<string[]> {
  if (!index) await loadIndex();
  if (!isExternal(ip)) return [];
  return index!.ranges.lookup(ip);
}

/** Which blocklists contain this exact domain. */
/** Which blocklists contain this exact URL (for example http://host/path?query seen in a plain-HTTP request). */
export async function matchUrl(url: string): Promise<string[]> {
  if (!index) await loadIndex();
  const n = normalizeUrl(url);
  return n ? (index!.urls.get(urlKey(n)) ?? []) : [];
}

export async function matchDomain(domain: string): Promise<string[]> {
  if (!index) await loadIndex();
  return index!.domains.get(domain.toLowerCase().replace(/\.$/, "")) ?? [];
}

/** The list entries that match a hit, with what each list says about it. Only called for matches. */
export async function entryDetails(kind: "ip" | "domain" | "url", value: string): Promise<string[]> {
  let rows: unknown;
  if (kind === "ip") {
    const n = cidrRange(value)?.[0];
    if (n === undefined) return [];
    [rows] = await pool.query("SELECT source, value, info FROM blocklist_entries WHERE kind='ip' AND range_start<=? AND range_end>=? LIMIT 10", [n, n]);
  } else {
    const n = kind === "url" ? normalizeUrl(value) : value.toLowerCase().replace(/\.$/, "");
    if (!n) return [];
    [rows] = await pool.query("SELECT source, value, info FROM blocklist_entries WHERE kind=? AND value=? LIMIT 10", [kind, kind === "url" ? urlKey(n) : n]);
  }
  return (rows as { source: string; value: string; info: string | null }[]).map(
    (r) => `${SOURCES.find((x) => x.id === r.source)?.label.split(" (")[0] ?? r.source}${kind === "ip" && r.value !== value ? ` (range ${r.value})` : ""}: ${r.info ?? "no details given by this list"}`,
  );
}

export async function blocklistStatus(): Promise<{ source: string; label: string; entries: number; fetched_UTC: Date | null; error: string | null }[]> {
  const [rows] = await pool.query("SELECT source, entry_count, fetched_UTC, error FROM blocklist_sources");
  const map = new Map((rows as any[]).map((r) => [r.source, r]));
  return SOURCES.map((s) => {
    const r = map.get(s.id);
    return { source: s.id, label: s.label, entries: r?.entry_count ?? 0, fetched_UTC: r?.fetched_UTC ?? null, error: r?.error ?? null };
  });
}
