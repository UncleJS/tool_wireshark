// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// IP address helpers: classification and CIDR matching.

import net from "node:net";

export type Scope = "loopback" | "private" | "link-local" | "multicast" | "broadcast" | "public" | "unspecified";

export function ipv4ToInt(ip: string): number {
  const p = ip.split(".").map(Number);
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

export function ipScope(ip: string): Scope {
  if (net.isIPv4(ip)) {
    const [a, b, , d] = ip.split(".").map(Number);
    if (ip === "0.0.0.0") return "unspecified";
    if (ip === "255.255.255.255") return "broadcast";
    if (a === 127) return "loopback";
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) {
      // A .255 address inside a private /24 is almost always a subnet broadcast.
      if (d === 255) return "broadcast";
      return "private";
    }
    if (a === 169 && b === 254) return "link-local";
    if (a >= 224 && a <= 239) return "multicast";
    return "public";
  }
  const l = ip.toLowerCase();
  if (l === "::1") return "loopback";
  if (l === "::") return "unspecified";
  if (l.startsWith("fe8") || l.startsWith("fe9") || l.startsWith("fea") || l.startsWith("feb")) return "link-local";
  if (l.startsWith("ff")) return "multicast";
  if (l.startsWith("fc") || l.startsWith("fd")) return "private";
  if (l.startsWith("::ffff:")) return ipScope(l.slice(7));
  return "public";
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
