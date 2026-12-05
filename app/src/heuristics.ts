// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Built-in rules that look for risky or suspicious behaviour in the extracted traffic.

import type { Extract, Flow } from "./extract.js";
import { ipScope, isExternal } from "./net.js";
import { SUSPICIOUS_PORTS, serviceFor } from "./services.js";

export type Severity = "high" | "medium" | "low" | "info";

export interface Finding {
  severity: Severity;
  source: "blocklist" | "suricata" | "heuristic" | "virustotal" | "abuseipdb";
  title: string;
  detail: string;
  evidence: string;
  time?: number;
  hosts: string[];
}

/** Append to a list in a map without copying the list. */
export function push<K, V>(m: Map<K, V[]>, k: K, v: V): void {
  const l = m.get(k);
  if (l) l.push(v);
  else m.set(k, [v]);
}

/** Minimum without spreading (spread overflows the stack on huge arrays). */
export const minOf = (xs: number[]) => xs.reduce((a, b) => (b < a ? b : a), Infinity);

const fr = (frames: number[]) => {
  const u = [...new Set(frames)].sort((a, b) => a - b);
  return u.length > 8 ? `frames ${u.slice(0, 8).join(", ")} … (${u.length} total)` : `frame${u.length > 1 ? "s" : ""} ${u.join(", ")}`;
};

function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Registrable-ish parent: last two labels (three for common 2nd-level ccTLDs like co.za). */
export function baseDomain(name: string): string {
  const parts = name.split(".");
  const sld = parts[parts.length - 2] ?? "";
  const n = ["co", "com", "net", "org", "gov", "ac"].includes(sld) && parts.length > 2 ? 3 : 2;
  return parts.slice(-n).join(".");
}

export function heuristics(ex: Extract, label: (ip: string) => string): Finding[] {
  const out: Finding[] = [];
  const flows = [...ex.flows.values()];

  // 1. Plaintext credentials
  const credGroups = new Map<string, typeof ex.credentials>();
  for (const c of ex.credentials) {
    const k = `${c.protocol}|${c.client}|${c.server}`;
    push(credGroups, k, c);
  }
  for (const list of credGroups.values()) {
    const c = list[0];
    const ext = isExternal(c.server);
    out.push({
      severity: ext ? "high" : "medium",
      source: "heuristic",
      title: `Login details sent without encryption (${c.protocol})`,
      detail: `${label(c.client)} sent credentials to ${label(c.server)} over ${c.protocol} without encryption: ${list.map((x) => x.detail).filter((v, i, a) => a.indexOf(v) === i).join("; ")}. Anyone on the path can read them.${ext ? " The destination is on the internet." : ""}`,
      evidence: fr(list.map((x) => x.frame)),
      time: c.time,
      hosts: [c.client, c.server],
    });
  }

  // 2. Plain HTTP to internet hosts (data readable / changeable in transit)
  const httpExt = new Map<string, typeof ex.http>();
  for (const h of ex.http) if (isExternal(h.server)) push(httpExt, h.server, h);
  for (const [server, list] of httpExt) {
    const posts = list.filter((h) => h.method === "POST" || h.method === "PUT");
    out.push({
      severity: posts.length ? "medium" : "low",
      source: "heuristic",
      title: `Unencrypted web traffic to ${list[0].host}`,
      detail: `${list.length} plain-HTTP request(s) to ${label(server)} (${list.slice(0, 3).map((h) => `${h.method} ${h.uri}`).join(", ")}${list.length > 3 ? ", …" : ""}).${posts.length ? ` ${posts.length} of them upload data (POST/PUT), which is readable in transit.` : ""}`,
      evidence: fr(list.map((h) => h.frame)),
      time: list[0].time,
      hosts: [list[0].client, server],
    });
  }

  // 3. Port scan: one source, many ports on one target, or one port on many targets, mostly unanswered
  const bySrcDst = new Map<string, Flow[]>();
  const bySrcPort = new Map<string, Flow[]>();
  for (const f of flows) {
    if (f.proto !== "tcp") continue;
    const a = `${f.client}|${f.server}`;
    push(bySrcDst, a, f);
    const b = `${f.client}|${f.port}`;
    push(bySrcPort, b, f);
  }
  for (const [k, list] of bySrcDst) {
    const failed = list.filter((f) => !f.established).length;
    if (list.length >= 15 && failed / list.length > 0.6) {
      const [src, dst] = k.split("|");
      out.push({
        severity: isExternal(src) ? "high" : "medium",
        source: "heuristic",
        title: `Port scan: ${label(src)} probed ${list.length} ports on ${label(dst)}`,
        detail: `${failed} of ${list.length} connection attempts got no answer or were refused. Something is looking for open services. If ${label(src)} is your own machine and you didn't run a scanner, investigate it.`,
        evidence: fr(list.map((f) => f.firstFrame)),
        time: minOf(list.map((f) => f.first)),
        hosts: [src, dst],
      });
    }
  }
  for (const [k, list] of bySrcPort) {
    const failed = list.filter((f) => !f.established).length;
    if (list.length >= 15 && failed / list.length > 0.6) {
      const [src, port] = k.split("|");
      out.push({
        severity: "medium",
        source: "heuristic",
        title: `Sweep: ${label(src)} tried port ${port} on ${list.length} hosts`,
        detail: `${failed} attempts failed. This is how worms and scanners look for vulnerable machines.`,
        evidence: fr(list.map((f) => f.firstFrame)),
        time: minOf(list.map((f) => f.first)),
        hosts: [src],
      });
    }
  }

  // 4. Beaconing: regular, repeated connections to the same external server
  for (const f of flows) {
    if (!isExternal(f.server) || f.starts.length < 6) continue;
    const gaps = f.starts.slice(1).map((t, i) => t - f.starts[i]).filter((g) => g > 0.5);
    if (gaps.length < 5) continue;
    const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
    const sd = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length);
    if (mean >= 5 && sd / mean < 0.15) {
      out.push({
        severity: "low",
        source: "heuristic",
        title: `Regular "check-in" pattern to ${label(f.server)}`,
        detail: `${label(f.client)} opened ${f.starts.length} connections to port ${f.port} about every ${mean.toFixed(1)} s (very regular). Apps polling for updates do this, and so does malware calling home. Check that you recognise this destination.`,
        evidence: fr([f.firstFrame]),
        time: f.first,
        hosts: [f.client, f.server],
      });
    }
  }

  // 5. DNS: tunnelling / random-looking names / many failures
  const longNames = ex.dns.filter((q) => {
    const first = q.name.split(".")[0];
    return q.name.length > 60 || (first.length >= 20 && entropy(first) > 3.8 && !q.name.endsWith(".local"));
  });
  if (longNames.length) {
    out.push({
      severity: longNames.length >= 10 ? "medium" : "low",
      source: "heuristic",
      title: "Random-looking or very long DNS names",
      detail: `${longNames.length} lookup(s) for names like ${longNames.slice(0, 3).map((q) => `\`${q.name.slice(0, 80)}\``).join(", ")}. Data hidden in DNS (tunnelling) and malware-generated domains look like this; CDNs and anti-virus services sometimes do too.`,
      evidence: fr(longNames.map((q) => q.frame)),
      time: longNames[0].time,
      hosts: [...new Set(longNames.map((q) => q.client))],
    });
  }
  const subCount = new Map<string, Set<string>>();
  for (const q of ex.dns) {
    const b = baseDomain(q.name);
    if (!subCount.has(b)) subCount.set(b, new Set());
    subCount.get(b)!.add(q.name);
  }
  for (const [b, names] of subCount) {
    if (names.size >= 40) {
      out.push({
        severity: "medium",
        source: "heuristic",
        title: `Many different sub-names under ${b}`,
        detail: `${names.size} unique names under ${b} were looked up. That is typical of DNS tunnelling or data exfiltration over DNS, unless ${b} is a known CDN or tracking service.`,
        evidence: `${names.size} names`,
        hosts: [],
      });
    }
  }
  const nx = ex.dns.filter((q) => q.rcode === 3);
  if (nx.length >= 10) {
    out.push({
      severity: nx.length >= 30 ? "medium" : "low",
      source: "heuristic",
      title: `${nx.length} DNS lookups for names that don't exist`,
      detail: `Names like ${nx.slice(0, 4).map((q) => `\`${q.name}\``).join(", ")} returned "no such domain". Malware that generates domain names produces many of these; so do typos and misconfigured software.`,
      evidence: fr(nx.map((q) => q.frame)),
      time: nx[0].time,
      hosts: [...new Set(nx.map((q) => q.client))],
    });
  }

  // 6. Unusual / suspicious ports to the internet
  for (const f of flows) {
    if (!isExternal(f.server) || (f.proto !== "tcp" && f.proto !== "udp")) continue;
    if (SUSPICIOUS_PORTS.has(f.port)) {
      out.push({
        severity: "medium",
        source: "heuristic",
        title: `Connection on a port often used by malware (${f.proto.toUpperCase()} ${f.port})`,
        detail: `${label(f.client)} talked to ${label(f.server)} on port ${f.port}. Ports like this are used by remote-access tools, IRC botnets or Tor. ${f.established ? "The connection was established." : "The connection did not succeed."}`,
        evidence: fr([f.firstFrame]),
        time: f.first,
        hosts: [f.client, f.server],
      });
    } else if (!serviceFor(f.proto, f.port) && f.port > 1024 && f.bytes > 0 && (f.proto === "udp" || f.established)) {
      out.push({
        severity: "info",
        source: "heuristic",
        title: `Uncommon port to the internet: ${f.proto.toUpperCase()} ${f.port}`,
        detail: `${label(f.client)} → ${label(f.server)} on port ${f.port}. Not a standard service port; many apps use custom ports, so this only matters if you don't recognise the destination.`,
        evidence: fr([f.firstFrame]),
        time: f.first,
        hosts: [f.client, f.server],
      });
    }
  }

  // 7. Failed connections
  const failedFlows = flows.filter((f) => f.proto === "tcp" && !f.established && f.starts.length > 0 && ipScope(f.server) !== "loopback");
  const failedTotal = failedFlows.reduce((a, f) => a + f.starts.length, 0);
  if (failedTotal >= 10) {
    const top = [...failedFlows].sort((a, b) => b.starts.length - a.starts.length).slice(0, 5);
    out.push({
      severity: "low",
      source: "heuristic",
      title: `${failedTotal} connection attempts got no answer`,
      detail: `Mostly to ${top.map((f) => `${label(f.server)}:${f.port} (${f.starts.length}×)`).join(", ")}. Usually a service that is down or blocked by a firewall; large numbers can mean scanning or malware trying dead servers.`,
      evidence: fr(top.map((f) => f.firstFrame)),
      hosts: top.map((f) => f.server),
    });
  }
  const resets = flows.filter((f) => f.resets >= 5 && ipScope(f.server) !== "loopback");
  for (const f of resets.slice(0, 5)) {
    out.push({
      severity: "info",
      source: "heuristic",
      title: `Connections refused/reset by ${label(f.server)}`,
      detail: `${f.resets} TCP resets on port ${f.port}. The service refused or dropped the connection.`,
      evidence: fr([f.firstFrame]),
      time: f.first,
      hosts: [f.client, f.server],
    });
  }

  // 8. Large uploads to the internet
  for (const f of flows) {
    if (isExternal(f.server) && f.bytesToServer > 20 * 1024 * 1024 && f.bytesToServer > f.bytesToClient * 3) {
      out.push({
        severity: "low",
        source: "heuristic",
        title: `Large upload to ${label(f.server)}`,
        detail: `${(f.bytesToServer / 1048576).toFixed(1)} MiB sent, much more than was received. Normal for backups and cloud sync; worth checking if you don't recognise the destination.`,
        evidence: fr([f.firstFrame]),
        time: f.first,
        hosts: [f.client, f.server],
      });
    }
  }

  return out;
}
