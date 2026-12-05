// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// IP address helpers: classification and CIDR matching.

import net from "node:net";

/** "reserved": special-purpose space that is never a real internet host (documentation, benchmarking, 0/8, 240/4).
 *  It is not looked up online and not matched against blocklists. */
export type Scope = "loopback" | "private" | "link-local" | "multicast" | "broadcast" | "reserved" | "public" | "unspecified";

export function ipv4ToInt(ip: string): number {
  const p = ip.split(".").map(Number);
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

export function ipScope(ip: string): Scope {
  if (net.isIPv4(ip)) {
    const [a, b, c, d] = ip.split(".").map(Number);
    if (ip === "0.0.0.0") return "unspecified";
    if (ip === "255.255.255.255") return "broadcast";
    if (a === 0) return "reserved"; // 0.0.0.0/8 "this network"
    if (a === 127) return "loopback";
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) {
      // A .255 address inside a private /24 is almost always a subnet broadcast.
      if (d === 255) return "broadcast";
      return "private";
    }
    if (a === 169 && b === 254) return "link-local";
    if (a >= 224 && a <= 239) return "multicast";
    if (a >= 240) return "reserved"; // 240.0.0.0/4 future use
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return "reserved"; // IETF protocol assignments, TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) return "reserved"; // 198.18.0.0/15 benchmarking (also used by fake-IP proxies)
    if (a === 198 && b === 51 && c === 100) return "reserved"; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return "reserved"; // TEST-NET-3
    return "public";
  }
  const l = ip.toLowerCase();
  if (l === "::1") return "loopback";
  if (l === "::") return "unspecified";
  if (l.startsWith("fe8") || l.startsWith("fe9") || l.startsWith("fea") || l.startsWith("feb")) return "link-local";
  if (l.startsWith("ff")) return "multicast";
  if (l.startsWith("fc") || l.startsWith("fd")) return "private";
  if (l.startsWith("::ffff:")) return ipScope(l.slice(7));
  const g = hextets(l);
  // 2001:db8::/32 documentation, 100::/64 discard-only; compared numerically so every spelling matches.
  if (g && ((g[0] === 0x2001 && g[1] === 0xdb8) || (g[0] === 0x100 && g[1] === 0 && g[2] === 0 && g[3] === 0))) return "reserved";
  return "public";
}

/** The eight 16-bit groups of an IPv6 address (zone id dropped), or null if it cannot be read. */
function hextets(ip: string): number[] | null {
  const parts = ip.split("%")[0].split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const fill = parts.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const all = [...head, ...Array<string>(fill).fill("0"), ...tail];
  if (all.length !== 8) return null; // includes an embedded IPv4 tail; not needed for these ranges
  const nums = all.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? parseInt(h, 16) : NaN));
  return nums.some(Number.isNaN) ? null : nums;
}

export const isExternal = (ip: string) => ipScope(ip) === "public";

/** Parse "a.b.c.d/n" or "a.b.c.d" into an inclusive [start, end] integer range. */
export function cidrRange(cidr: string): [number, number] | null {
  const [addr, bitsRaw] = cidr.trim().split("/");
  if (!net.isIPv4(addr)) return null;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const start = bits === 0 ? 0 : (ipv4ToInt(addr) & (~0 << (32 - bits))) >>> 0;
  const size = 2 ** (32 - bits);
  return [start, start + size - 1];
}

/** Sorted, merged ranges for fast membership tests. */
export class RangeSet {
  private starts: number[] = [];
  private ends: number[] = [];
  private labels: string[][] = [];
  /** Largest end among ranges 0..i, so a backwards scan can stop as soon as nothing earlier can cover v. */
  private maxEnd: number[] = [];

  constructor(entries: { start: number; end: number; label: string }[]) {
    const sorted = [...entries].sort((x, y) => x.start - y.start);
    for (const e of sorted) {
      this.starts.push(e.start);
      this.ends.push(e.end);
      this.labels.push([e.label]);
      this.maxEnd.push(Math.max(e.end, this.maxEnd[this.maxEnd.length - 1] ?? -1));
    }
  }

  /** All labels of ranges that contain ip. Ranges may overlap, so scan back while an earlier range could still cover it. */
  lookup(ip: string): string[] {
    if (!net.isIPv4(ip)) return [];
    const v = ipv4ToInt(ip);
    let lo = 0;
    let hi = this.starts.length - 1;
    let idx = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (this.starts[mid] <= v) {
        idx = mid;
        lo = mid + 1;
      } else hi = mid - 1;
    }
    const out = new Set<string>();
    for (let i = idx; i >= 0 && this.maxEnd[i] >= v; i--) {
      if (this.ends[i] >= v) this.labels[i].forEach((l) => out.add(l));
    }
    return [...out];
  }
}
