// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Online lookups for IPs and domains: RDAP owner/country, reverse DNS, geolocation (ip-api.com),
// VirusTotal and AbuseIPDB. Results are cached in MariaDB.

import dns from "node:dns/promises";
import { cacheGet, cachePut } from "./db.js";
import { ipScope } from "./net.js";

const key = (v: string | undefined) => (v && v.trim() && v.trim().toLowerCase() !== "none" ? v.trim() : undefined);
export const VT_KEY = key(process.env.VT_API_KEY);
export const ABUSE_KEY = key(process.env.ABUSEIPDB_API_KEY);
/** VirusTotal's free tier allows 4 requests a minute; this caps lookups per capture (proposed default). */
export const VT_MAX = Number(process.env.VT_MAX_LOOKUPS || 20);
const VT_SPACING_MS = Number(process.env.VT_SPACING_MS || 15500);
/** GEO_LOOKUP=off skips every ip-api.com request (it is plain HTTP and sends the addresses to a third party). Default on. */
export const GEO_LOOKUP = !/^(off|no|false|0)$/i.test((process.env.GEO_LOOKUP ?? "on").trim());

const TIMEOUT = 10000;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function getJson(url: string, headers: Record<string, string> = {}, init: RequestInit = {}): Promise<{ status: number; body: any }> {
  const res = await fetch(url, { ...init, headers: { Accept: "application/json", "User-Agent": "tool-wireshark", ...headers }, signal: AbortSignal.timeout(TIMEOUT) });
  const text = await res.text();
  let body: any = null;
  try {
    body = JSON.parse(text);
  } catch {
    body = text;
  }
  return { status: res.status, body };
}

// ---------------------------------------------------------------- RDAP

export interface Rdap {
  network?: string;
  org?: string;
  country?: string;
  range?: string;
  error?: string;
}

function vcardName(entity: any): string | undefined {
  const arr = entity?.vcardArray?.[1];
  if (!Array.isArray(arr)) return undefined;
  const fn = arr.find((x: any) => x[0] === "fn");
  return fn?.[3] || undefined;
}

export async function rdap(ip: string): Promise<Rdap> {
  const cached = await cacheGet<Rdap>("ip_info_cache", ip, "rdap", 24 * 30);
  if (cached) return cached;
  let out: Rdap;
  try {
    // rdap.org redirects to the regional registry; those hops time out now and then, so retry once.
    const url = `https://rdap.org/ip/${encodeURIComponent(ip)}`;
    let r = await getJson(url).catch(() => null);
    if (!r || r.status >= 500) r = await getJson(url);
    const { status, body } = r;
    if (status !== 200 || typeof body !== "object") throw new Error(`HTTP ${status}`);
    const entities: any[] = body.entities ?? [];
    const pick = (role: string) => entities.find((e) => e.roles?.includes(role));
    const orgEntity = pick("registrant") ?? pick("administrative") ?? entities[0];
    const remarks = (body.remarks ?? []).flatMap((r: any) => r.description ?? []);
    out = {
      network: body.name,
      org: vcardName(orgEntity) ?? remarks[0],
      country: body.country,
      range: body.startAddress && body.endAddress ? `${body.startAddress} - ${body.endAddress}` : undefined,
    };
  } catch (err) {
    out = { error: (err as Error).message };
  }
  if (!out.error) await cachePut("ip_info_cache", ip, "rdap", out);
  return out;
}

// ---------------------------------------------------------------- reverse DNS

/** DNS errors that mean "there is no name", as opposed to a resolver problem worth trying again later. */
const NO_NAME = new Set(["ENOTFOUND", "ENODATA", "NXDOMAIN"]);

/**
 * Reverse DNS. Only public addresses are cached: a private address (192.168.1.10) is a different machine in every
 * network a capture comes from, so its answer is only good for this lookup. Timeouts and resolver errors are never
 * cached, so the next capture tries again.
 */
export async function reverseDns(ip: string): Promise<string | undefined> {
  const cacheable = ipScope(ip) === "public";
  if (cacheable) {
    const cached = await cacheGet<{ name?: string }>("ip_info_cache", ip, "rdns", 24 * 7);
    if (cached) return cached.name;
  }
  let name: string | undefined;
  let definite = false;
  let timer: NodeJS.Timeout | undefined;
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise<null>((r) => {
        timer = setTimeout(() => r(null), 5000);
      }),
    ]);
    if (names) {
      name = names[0];
      definite = true;
    }
  } catch (err) {
    definite = NO_NAME.has((err as NodeJS.ErrnoException).code ?? "");
  } finally {
    clearTimeout(timer);
  }
  if (cacheable && definite) await cachePut("ip_info_cache", ip, "rdns", { name });
  return name;
}

// ---------------------------------------------------------------- geolocation (ip-api.com, free batch endpoint)

export interface Geo {
  country?: string;
  countryCode?: string;
  city?: string;
  isp?: string;
  as?: string;
  error?: string;
}

export async function geolocate(ips: string[], onDone?: (done: number) => void): Promise<Map<string, Geo>> {
  const out = new Map<string, Geo>();
  if (!GEO_LOOKUP) return out;
  const missing: string[] = [];
  for (const ip of ips) {
    const c = await cacheGet<Geo>("ip_info_cache", ip, "geo", 24 * 30);
    if (c) out.set(ip, c);
    else missing.push(ip);
  }
  onDone?.(out.size);
  for (let i = 0; i < missing.length; i += 100) {
    const batch = missing.slice(i, i + 100);
    try {
      // ip-api.com's free tier is HTTP only.
      const { status, body } = await getJson(
        "http://ip-api.com/batch?fields=status,message,country,countryCode,city,isp,as,query",
        { "Content-Type": "application/json" },
        { method: "POST", body: JSON.stringify(batch) },
      );
      if (status !== 200 || !Array.isArray(body)) throw new Error(`HTTP ${status}`);
      for (const r of body) {
        const g: Geo = r.status === "success" ? { country: r.country, countryCode: r.countryCode, city: r.city, isp: r.isp, as: r.as } : { error: r.message };
        out.set(r.query, g);
        if (!g.error) await cachePut("ip_info_cache", r.query, "geo", g);
      }
    } catch (err) {
      batch.forEach((ip) => out.set(ip, { error: (err as Error).message }));
    }
    onDone?.(out.size);
  }
  return out;
}

// ---------------------------------------------------------------- VirusTotal

export interface VtResult {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation?: number;
  owner?: string;
  error?: string;
}

let vtLast = 0;
async function vtThrottle() {
  const wait = vtLast + VT_SPACING_MS - Date.now();
  if (wait > 0) await sleep(wait);
  vtLast = Date.now();
}

export async function virusTotal(kind: "ip" | "domain", value: string): Promise<VtResult | undefined> {
  if (!VT_KEY) return undefined;
  const table = kind === "ip" ? "ip_info_cache" : "domain_info_cache";
  const cached = await cacheGet<VtResult>(table, value, "virustotal", 24);
  if (cached) return cached;
  await vtThrottle();
  const path = kind === "ip" ? "ip_addresses" : "domains";
  try {
    const { status, body } = await getJson(`https://www.virustotal.com/api/v3/${path}/${encodeURIComponent(value)}`, { "x-apikey": VT_KEY });
    if (status === 404) {
      const r: VtResult = { malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: "not known to VirusTotal" };
      await cachePut(table, value, "virustotal", r);
      return r;
    }
    if (status !== 200) throw new Error(status === 429 ? "VirusTotal rate limit / quota reached" : `HTTP ${status}`);
    const a = body?.data?.attributes ?? {};
    const s = a.last_analysis_stats ?? {};
    const r: VtResult = { malicious: s.malicious ?? 0, suspicious: s.suspicious ?? 0, harmless: s.harmless ?? 0, undetected: s.undetected ?? 0, reputation: a.reputation, owner: a.as_owner };
    await cachePut(table, value, "virustotal", r);
    return r;
  } catch (err) {
    return { malicious: 0, suspicious: 0, harmless: 0, undetected: 0, error: (err as Error).message };
  }
}

// ---------------------------------------------------------------- AbuseIPDB

export interface AbuseResult {
  score: number;
  reports: number;
  usage?: string;
  isp?: string;
  domain?: string;
  countryCode?: string;
  lastReported?: string;
  error?: string;
}

export async function abuseIpDb(ip: string): Promise<AbuseResult | undefined> {
  if (!ABUSE_KEY) return undefined;
  const cached = await cacheGet<AbuseResult>("ip_info_cache", ip, "abuseipdb", 24);
  if (cached) return cached;
  try {
    const { status, body } = await getJson(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, { Key: ABUSE_KEY });
    if (status !== 200) throw new Error(status === 429 ? "AbuseIPDB rate limit / quota reached" : `HTTP ${status}`);
    const d = body?.data ?? {};
    const r: AbuseResult = {
      score: d.abuseConfidenceScore ?? 0,
      reports: d.totalReports ?? 0,
      usage: d.usageType ?? undefined,
      isp: d.isp ?? undefined,
      domain: d.domain ?? undefined,
      countryCode: d.countryCode ?? undefined,
      lastReported: d.lastReportedAt ?? undefined,
    };
    await cachePut("ip_info_cache", ip, "abuseipdb", r);
    return r;
  } catch (err) {
    return { score: 0, reports: 0, error: (err as Error).message };
  }
}

/** Run fn over items with limited concurrency. */
export async function mapLimit<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (i < items.length) {
        const idx = i++;
        out[idx] = await fn(items[idx]);
      }
    }),
  );
  return out;
}
