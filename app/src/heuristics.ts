// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Built-in rules that look for risky or suspicious behaviour in the extracted traffic.

import type { Extract, Flow } from "./extract.js";
import { ipScope, isExternal } from "./net.js";
import { SUSPICIOUS_PORTS, serviceFor } from "./services.js";
import { bytes, duration, formatInZone, fromEpoch } from "./time.js";

export type Severity = "high" | "medium" | "low" | "info";

export interface Finding {
  severity: Severity;
  source: "blocklist" | "suricata" | "heuristic" | "virustotal" | "abuseipdb";
  title: string;
  detail: string;
  evidence: string;
  time?: number;
  hosts: string[];
  /** Conversations involved, shown as connection details. */
  flows?: Flow[];
  /** Facts specific to this kind of finding. */
  facts?: string[];
  /** Wireshark display filter for exactly these packets. */
  filter?: string;
  /** What the harmless explanation usually looks like. */
  benign?: string;
}

/** What a port is usually used for. */
export function portMeaning(proto: string, port: number): string {
  const svc = serviceFor(proto, port);
  return !svc ? "no well-known service on this port" : svc.name.startsWith("port ") ? `commonly ${svc.why}` : svc.name;
}

/** DNS query type number as its name. */
const DNS_TYPES: Record<string, string> = { "1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "12": "PTR", "15": "MX", "16": "TXT", "28": "AAAA", "33": "SRV", "64": "SVCB", "65": "HTTPS", "255": "ANY" };
const dnsType = (t: string) => DNS_TYPES[t] ?? (t || "?");

const addrField = (ip: string) => (ip.includes(":") ? "ipv6.addr" : "ip.addr");
const srcField = (ip: string) => (ip.includes(":") ? "ipv6.src" : "ip.src");
const dstField = (ip: string) => (ip.includes(":") ? "ipv6.dst" : "ip.dst");
export const addrFilter = (ip: string) => `${addrField(ip)}==${ip}`;
export const pairFilter = (a: string, b: string) => `${addrFilter(a)} and ${addrFilter(b)}`;
/** Display filter for one conversation (client, server, server port). */
export const flowFilter = (f: Flow) => `${pairFilter(f.client, f.server)}${f.proto === "tcp" || f.proto === "udp" ? ` and ${f.proto}.port==${f.port}` : ""}`;
const SYN_ONLY = "tcp.flags.syn==1 and tcp.flags.ack==0";
/** Quote a value for a display filter string. */
export const fq = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
/** "a, b, c and 7 more". */
export const upTo = (a: string[], n: number) => (a.length > n ? `${a.slice(0, n).join(", ")} and ${a.length - n} more` : a.join(", "));
const uniq = <T,>(a: T[]) => [...new Set(a)];
/** Count values: "a ×3, b ×1", most frequent first. */
const tally = (a: string[], n = 5) => {
  const m = new Map<string, number>();
  for (const v of a) m.set(v, (m.get(v) ?? 0) + 1);
  return upTo([...m].sort((x, y) => y[1] - x[1]).map(([k, c]) => `${k} ×${c}`), n);
};

/** Append to a list in a map without copying the list. */
export function push<K, V>(m: Map<K, V[]>, k: K, v: V): void {
  const l = m.get(k);
  if (l) l.push(v);
  else m.set(k, [v]);
}

/** Minimum without spreading (spread overflows the stack on huge arrays). */
export const minOf = (xs: number[]) => xs.reduce((a, b) => (b < a ? b : a), Infinity);
/** Maximum without spreading. */
export const maxOf = (xs: number[]) => xs.reduce((a, b) => (b > a ? b : a), -Infinity);

const SEVERITY_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

/** Findings of one kind kept on their own per capture; the rest are folded into one summary finding. Keeps the
 *  report (and the DB row) bounded when a capture has thousands of matching conversations. */
export const MAX_PER_KIND = 25;

/**
 * Keep the `max` most important findings of one kind (by severity, then by `weight`) and fold the rest into one
 * finding that lists them. The summary keeps the highest severity among the folded ones, so nothing gets quieter.
 */
function capKind(list: Finding[], kind: string, weight: (f: Finding) => number, max = MAX_PER_KIND): Finding[] {
  if (list.length <= max) return list;
  const sorted = [...list].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || weight(b) - weight(a));
  const keep = sorted.slice(0, max);
  const rest = sorted.slice(max);
  const sev = rest[0].severity;
  const flows = rest.flatMap((f) => f.flows ?? []);
  const times = rest.map((f) => f.time).filter((t): t is number => t !== undefined);
  keep.push({
    severity: sev,
    source: "heuristic",
    title: `${rest.length} more: ${kind}`,
    detail: `${rest.length} more finding(s) of this kind, less busy than the ${max} above; they are listed in short here.`,
    evidence: `${rest.length} more`,
    time: times.length ? minOf(times) : undefined,
    hosts: uniq(rest.flatMap((f) => f.hosts)).slice(0, 200),
    // Host pairs (for the red lines on the map) come from these conversations.
    flows: flows.slice(0, 2000),
    facts: [`Also: ${upTo(rest.map((f) => f.title), 40)}`],
    benign: rest[0].benign,
  });
  return keep;
}

/** Names under .arpa are reverse lookups (PTR) of addresses: long by design, never tunnelling. */
const isReverseName = (name: string) => name.endsWith(".arpa");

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
  const flowBytes = (f: Finding) => (f.flows ?? []).reduce((a, x) => a + x.bytes, 0);
  /** Cap the findings pushed since `start` (one kind) to MAX_PER_KIND plus one summary. */
  const capFrom = (start: number, kind: string, weight: (f: Finding) => number = flowBytes) => {
    const part = out.splice(start);
    for (const f of capKind(part, kind, weight)) out.push(f);
  };
  let mark = 0;

  // 1. Plaintext credentials: one finding per client, server, server port and protocol.
  mark = out.length;
  const credGroups = new Map<string, typeof ex.credentials>();
  for (const c of ex.credentials) push(credGroups, `${c.protocol}|${c.client}|${c.server}|${c.dport}`, c);
  for (const list of credGroups.values()) {
    const c = list[0];
    const ext = isExternal(c.server);
    const sports = uniq(list.map((x) => x.sport).filter(Boolean)).map(String);
    const parts: string[] = [];
    parts.push(
      `${label(c.client)}${sports.length ? ` port${sports.length > 1 ? "s" : ""} ${upTo(sports, 4)}` : ""} → ${label(c.server)}${c.dport ? ` port ${c.dport}` : ""} (${portMeaning("tcp", c.dport)}), ${c.protocol} without encryption: ${uniq(list.map((x) => x.detail)).join("; ")}.`,
    );
    const auths = uniq(list.map((x) => x.auth).filter((v): v is string => !!v));
    if (auths.length) parts.push(`Header: ${upTo(auths, 3)}.`);
    const reqs = list.filter((x) => x.http);
    if (reqs.length) {
      const lines = uniq(reqs.map((x) => `${x.http!.method} ${x.http!.host}${x.http!.uri}`));
      parts.push(`Requests: ${upTo(lines, 3)}.`);
      const uas = uniq(reqs.map((x) => x.http!.userAgent).filter(Boolean));
      parts.push(`Client software: ${uas.length ? upTo(uas, 2) : "no User-Agent sent"}.`);
      const servers = uniq(reqs.map((x) => x.http!.server).filter((v): v is string => !!v));
      if (servers.length) parts.push(`Server software: ${upTo(servers, 2)}.`);
      const codes = new Map<string, number>();
      for (const x of reqs) {
        const k = x.http!.status ? String(x.http!.status) : "no reply seen";
        codes.set(k, (codes.get(k) ?? 0) + 1);
      }
      parts.push(`Server replied: ${[...codes].map(([k, n]) => `${k} ×${n}`).join(", ")}.`);
    }
    const times = list.map((x) => x.time).filter(Boolean);
    const first = minOf(times), last = maxOf(times);
    parts.push(
      `${list.length} time(s)${times.length ? (formatInZone(fromEpoch(last)) !== formatInZone(fromEpoch(first)) ? `, ${formatInZone(fromEpoch(first))} to ${formatInZone(fromEpoch(last))}` : `, at ${formatInZone(fromEpoch(first))}`) : ""}.`,
    );
    parts.push(`Anyone on the path can read them.${ext ? " The destination is on the internet." : ""}`);
    out.push({
      severity: ext ? "high" : "medium",
      source: "heuristic",
      title: `Login details sent without encryption (${c.protocol}, port ${c.dport})`,
      detail: parts.join(" "),
      evidence: fr(list.map((x) => x.frame)),
      time: c.time,
      hosts: [c.client, c.server],
      flows: flows.filter((f) => f.client === c.client && f.server === c.server && f.port === c.dport),
      filter: `${pairFilter(c.client, c.server)} and tcp.port==${c.dport}${c.protocol === "HTTP" ? " and http.authorization" : ""}`,
      benign: "Often a device or service on your own network that was set up without HTTPS/TLS. It still works, but anyone on the same network can read and reuse the login.",
    });
  }

  capFrom(mark, "login details sent without encryption", (f) => f.evidence.length);

  // 2. Plain HTTP to internet hosts (data readable / changeable in transit)
  mark = out.length;
  const httpExt = new Map<string, typeof ex.http>();
  for (const h of ex.http) if (isExternal(h.server)) push(httpExt, h.server, h);
  for (const [server, list] of httpExt) {
    const posts = list.filter((h) => h.method === "POST" || h.method === "PUT");
    out.push({
      severity: posts.length ? "medium" : "low",
      source: "heuristic",
      title: `Unencrypted web traffic to ${list[0].host}`,
      detail: `${list.length} plain-HTTP request(s) to ${label(server)}.${posts.length ? ` ${posts.length} of them upload data (POST/PUT), which is readable in transit.` : ""}`,
      evidence: fr(list.map((h) => h.frame)),
      time: list[0].time,
      hosts: [list[0].client, server],
      flows: flows.filter((f) => f.server === server && f.proto === "tcp"),
      facts: [
        `Requests: ${upTo(uniq(list.map((h) => `${h.method} ${h.host}${h.uri.slice(0, 120)}`)), 5)}`,
        `Methods: ${tally(list.map((h) => h.method))}`,
        `Client software: ${upTo(uniq(list.map((h) => h.userAgent).filter(Boolean)), 3) || "no User-Agent sent"}`,
        `Sent by: ${upTo(uniq(list.map((h) => label(h.client))), 3)}`,
      ],
      filter: `http and ${addrFilter(server)}`,
      benign: "Software updates, operating-system connectivity checks, and certificate revocation lookups (OCSP/CRL) still use plain HTTP. Logins, forms and personal data should not.",
    });
  }

  capFrom(mark, "unencrypted web traffic");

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
  const span = (list: Flow[]) => {
    const a = minOf(list.map((f) => f.first));
    const b = maxOf(list.map((f) => f.last));
    return b > a ? `over ${duration(b - a)}` : "within a second";
  };
  mark = out.length;
  for (const [k, list] of bySrcDst) {
    const failed = list.filter((f) => !f.established).length;
    if (list.length >= 15 && failed / list.length > 0.6) {
      const [src, dst] = k.split("|");
      const ports = list.map((f) => f.port).sort((a, b) => a - b);
      const open = list.filter((f) => f.established).map((f) => f.port).sort((a, b) => a - b);
      out.push({
        severity: isExternal(src) ? "high" : "medium",
        source: "heuristic",
        title: `Port scan: ${label(src)} probed ${list.length} ports on ${label(dst)}`,
        detail: `${failed} of ${list.length} connection attempts got no answer or were refused. Something is looking for open services. If ${label(src)} is your own machine and you didn't run a scanner, investigate it.`,
        evidence: fr(list.map((f) => f.firstFrame)),
        time: minOf(list.map((f) => f.first)),
        hosts: [src, dst],
        flows: list,
        facts: [
          `Ports tried: ${upTo(ports.map(String), 25)}`,
          `Ports that answered: ${open.length ? upTo(open.map(String), 25) : "none"}`,
          `Timing: ${list.length} ports ${span(list)}`,
        ],
        filter: `${srcField(src)}==${src} and ${dstField(dst)}==${dst} and ${SYN_ONLY}`,
        benign: "Network inventory or security tools, a NAS or monitoring system checking devices, or a scan you ran yourself (nmap, Advanced IP Scanner).",
      });
    }
  }
  capFrom(mark, "port scans", (f) => f.flows?.length ?? 0);
  mark = out.length;
  for (const [k, list] of bySrcPort) {
    const failed = list.filter((f) => !f.established).length;
    if (list.length >= 15 && failed / list.length > 0.6) {
      const [src, port] = k.split("|");
      const answered = list.filter((f) => f.established).map((f) => label(f.server));
      out.push({
        severity: "medium",
        source: "heuristic",
        title: `Sweep: ${label(src)} tried port ${port} on ${list.length} hosts`,
        detail: `${failed} attempts failed. This is how worms and scanners look for vulnerable machines.`,
        evidence: fr(list.map((f) => f.firstFrame)),
        time: minOf(list.map((f) => f.first)),
        hosts: [src],
        flows: list,
        facts: [
          `Port ${port}: ${portMeaning("tcp", Number(port))}`,
          `Hosts tried: ${upTo(list.map((f) => f.server), 15)}`,
          `Hosts that answered: ${answered.length ? upTo(answered, 10) : "none"}`,
          `Timing: ${list.length} hosts ${span(list)}`,
        ],
        filter: `${srcField(src)}==${src} and tcp.dstport==${port} and ${SYN_ONLY}`,
        benign: "Device discovery on your own network (printers, casting, smart-home hubs, management software) tries the same port on every address.",
      });
    }
  }

  capFrom(mark, "port sweeps", (f) => f.flows?.length ?? 0);

  // 4. Beaconing: regular, repeated connections to the same external server
  mark = out.length;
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
        flows: [f],
        facts: [
          `Interval: ${duration(mean)} on average, varying by ±${sd.toFixed(1)} s (${Math.round((sd / mean) * 100)}%)`,
          `Check-ins: ${f.starts.length}, from ${formatInZone(fromEpoch(f.starts[0]))} to ${formatInZone(fromEpoch(f.starts[f.starts.length - 1]))}`,
          `Data per check-in: about ${bytes(f.bytesToServer / f.starts.length)} sent and ${bytes(f.bytesToClient / f.starts.length)} received`,
          ...(f.names.size ? [`Names used: ${upTo([...f.names], 3)}`] : []),
        ],
        filter: flowFilter(f),
        benign: "Update checks, push notifications, chat apps, monitoring and backup agents, and smart devices all check in on a fixed timer.",
      });
    }
  }

  capFrom(mark, 'regular "check-in" patterns');

  // 5. DNS: tunnelling / random-looking names / many failures
  const dnsFacts = (qs: typeof ex.dns) => [
    `Asked by: ${tally(qs.map((q) => label(q.client)), 3)}`,
    `Query types: ${tally(qs.map((q) => dnsType(q.type)), 4)}`,
    `Answers: ${(() => {
      const ans = qs.filter((q) => q.rcode !== null);
      if (!ans.length) return "no replies seen";
      const nx = ans.filter((q) => q.rcode === 3).length;
      const ips = uniq(ans.flatMap((q) => q.answers));
      return `${ans.length - nx} answered, ${nx} "no such name"${ips.length ? `; addresses/names returned: ${upTo(ips, 5)}` : ""}`;
    })()}`,
  ];
  const longNames = ex.dns.filter((q) => {
    if (isReverseName(q.name)) return false;
    const first = q.name.split(".")[0];
    return q.name.length > 60 || (first.length >= 20 && entropy(first) > 3.8 && !q.name.endsWith(".local"));
  });
  if (longNames.length) {
    const bases = tally(longNames.map((q) => baseDomain(q.name)), 4);
    const topBase = baseDomain(longNames[0].name);
    out.push({
      severity: longNames.length >= 10 ? "medium" : "low",
      source: "heuristic",
      title: "Random-looking or very long DNS names",
      detail: `${longNames.length} lookup(s) for names like ${longNames.slice(0, 3).map((q) => `"${q.name.slice(0, 80)}"`).join(", ")}. Data hidden in DNS (tunnelling) and malware-generated domains look like this; CDNs and anti-virus services sometimes do too.`,
      evidence: fr(longNames.map((q) => q.frame)),
      time: longNames[0].time,
      hosts: [...new Set(longNames.map((q) => q.client))],
      facts: [`Under: ${bases}`, ...dnsFacts(longNames)],
      filter: `dns.qry.name contains ${fq(topBase)}`,
      benign: "Anti-virus and anti-spam services look files and senders up by hash, and some CDNs and analytics use long generated names. One well-known company's domain is usually harmless.",
    });
  }
  const subCount = new Map<string, Set<string>>();
  for (const q of ex.dns) {
    if (isReverseName(q.name)) continue;
    const b = baseDomain(q.name);
    if (!subCount.has(b)) subCount.set(b, new Set());
    subCount.get(b)!.add(q.name);
  }
  for (const [b, names] of subCount) {
    if (names.size >= 40) {
      const qs = ex.dns.filter((q) => baseDomain(q.name) === b);
      out.push({
        severity: "medium",
        source: "heuristic",
        title: `Many different sub-names under ${b}`,
        detail: `${names.size} unique names under ${b} were looked up. That is typical of DNS tunnelling or data exfiltration over DNS, unless ${b} is a known CDN or tracking service.`,
        evidence: fr(qs.map((q) => q.frame)),
        time: minOf(qs.map((q) => q.time)),
        hosts: uniq(qs.map((q) => q.client)),
        facts: [`Examples: ${upTo([...names].slice(0, 5).map((n) => n.slice(0, 80)), 5)}`, `Lookups: ${qs.length}`, ...dnsFacts(qs)],
        filter: `dns.qry.name contains ${fq(b)}`,
        benign: "CDNs, ad and tracking networks, and spam blocklist lookups (DNSBL) use many sub-names under one domain.",
      });
    }
  }
  const nx = ex.dns.filter((q) => q.rcode === 3);
  if (nx.length >= 10) {
    out.push({
      severity: nx.length >= 30 ? "medium" : "low",
      source: "heuristic",
      title: `${nx.length} DNS lookups for names that don't exist`,
      detail: `Names like ${nx.slice(0, 4).map((q) => `"${q.name.slice(0, 80)}"`).join(", ")} returned "no such domain". Malware that generates domain names produces many of these; so do typos and misconfigured software.`,
      evidence: fr(nx.map((q) => q.frame)),
      time: nx[0].time,
      hosts: [...new Set(nx.map((q) => q.client))],
      facts: [`Most asked: ${tally(nx.map((q) => q.name.slice(0, 80)), 6)}`, `Under: ${tally(nx.map((q) => baseDomain(q.name)), 4)}`, `Asked by: ${tally(nx.map((q) => label(q.client)), 3)}`],
      filter: "dns.flags.rcode==3",
      benign: "The operating system adds your search domain (e.g. name.lan) before trying the real name, and old shortcuts or misconfigured apps keep asking for names that are gone.",
    });
  }

  // 6. Unusual / suspicious ports to the internet: one finding per server, protocol and port (all clients together)
  const suspicious = new Map<string, Flow[]>();
  const uncommon = new Map<string, Flow[]>();
  for (const f of flows) {
    if (!isExternal(f.server) || (f.proto !== "tcp" && f.proto !== "udp")) continue;
    const k = `${f.server}|${f.proto}|${f.port}`;
    if (SUSPICIOUS_PORTS.has(f.port)) push(suspicious, k, f);
    else if (!serviceFor(f.proto, f.port) && f.port > 1024 && f.bytes > 0 && (f.proto === "udp" || f.established)) push(uncommon, k, f);
  }
  const clientsOf = (list: Flow[]) => upTo(uniq(list.map((f) => label(f.client))), 3);
  const protosOf = (list: Flow[]) => uniq(list.flatMap((f) => [...f.protocols]));
  const groupFilter = (list: Flow[]) => (list.length === 1 ? flowFilter(list[0]) : `${addrFilter(list[0].server)} and ${list[0].proto}.port==${list[0].port}`);
  mark = out.length;
  for (const list of suspicious.values()) {
    const f = list[0];
    const ok = list.some((x) => x.established);
    const protos = protosOf(list);
    out.push({
      severity: "medium",
      source: "heuristic",
      title: `Connection on a port often used by malware (${f.proto.toUpperCase()} ${f.port})`,
      detail: `${clientsOf(list)} talked to ${label(f.server)} on port ${f.port}. Ports like this are used by remote-access tools, IRC botnets or Tor. ${ok ? "The connection was established." : "The connection did not succeed."}`,
      evidence: fr(list.map((x) => x.firstFrame)),
      time: minOf(list.map((x) => x.first)),
      hosts: uniq([...list.map((x) => x.client), f.server]),
      flows: list,
      facts: [`Port ${f.port}: ${portMeaning(f.proto, f.port)}`, ...(protos.length ? [`Protocols seen: ${upTo(protos, 5)}`] : [])],
      filter: groupFilter(list),
      benign: "Some games, VPNs, peer-to-peer apps and remote-support tools use these ports legitimately.",
    });
  }
  capFrom(mark, "connections on ports often used by malware");
  mark = out.length;
  for (const list of uncommon.values()) {
    const f = list[0];
    const protos = protosOf(list);
    out.push({
      severity: "info",
      source: "heuristic",
      title: `Uncommon port to the internet: ${f.proto.toUpperCase()} ${f.port}`,
      detail: `${clientsOf(list)} → ${label(f.server)} on port ${f.port}. Not a standard service port; many apps use custom ports, so this only matters if you don't recognise the destination.`,
      evidence: fr(list.map((x) => x.firstFrame)),
      time: minOf(list.map((x) => x.first)),
      hosts: uniq([...list.map((x) => x.client), f.server]),
      flows: list,
      facts: protos.length ? [`Protocols seen: ${upTo(protos, 5)}`] : [],
      filter: groupFilter(list),
      benign: "Games, video calls, VPNs and many cloud apps use their own ports.",
    });
  }
  capFrom(mark, "uncommon ports to the internet");

  // 7. Failed connections
  const failedFlows = flows.filter((f) => f.proto === "tcp" && !f.established && f.starts.length > 0 && ipScope(f.server) !== "loopback");
  const failedTotal = failedFlows.reduce((a, f) => a + f.starts.length, 0);
  if (failedTotal >= 10) {
    const sorted = [...failedFlows].sort((a, b) => b.starts.length - a.starts.length);
    const top = sorted.slice(0, 5);
    out.push({
      severity: "low",
      source: "heuristic",
      title: `${failedTotal} connection attempts got no answer`,
      detail: `Mostly to ${top.map((f) => `${label(f.server)}:${f.port} (${f.starts.length}×)`).join(", ")}. Usually a service that is down or blocked by a firewall; large numbers can mean scanning or malware trying dead servers.`,
      evidence: fr(top.map((f) => f.firstFrame)),
      time: minOf(failedFlows.map((f) => f.first)),
      hosts: top.map((f) => f.server),
      facts: [
        `All destinations (${sorted.length}): ${upTo(sorted.map((f) => `${label(f.server)}:${f.port} (${portMeaning("tcp", f.port)}) ${f.starts.length}× from ${label(f.client)}`), 20)}`,
        `Refused (reset) vs. no answer at all: ${sorted.filter((f) => f.resets > 0).length} refused, ${sorted.filter((f) => f.resets === 0).length} silent`,
      ],
      filter: `(${top.map((f) => `(${addrFilter(f.server)} and tcp.port==${f.port})`).join(" or ")}) and (tcp.flags.syn==1 or tcp.flags.reset==1)`,
      benign: "A service that is switched off, a firewall dropping traffic, a device that left the network, or apps trying IPv6 or an old server before falling back.",
    });
  }
  const resets = flows.filter((f) => f.resets >= 5 && ipScope(f.server) !== "loopback").sort((a, b) => b.resets - a.resets);
  for (const f of resets.slice(0, 5)) {
    out.push({
      severity: "info",
      source: "heuristic",
      title: `Connections refused/reset by ${label(f.server)}`,
      detail: `${f.resets} TCP resets on port ${f.port}. The service refused or dropped the connection.`,
      evidence: fr([f.firstFrame]),
      time: f.first,
      hosts: [f.client, f.server],
      flows: [f],
      facts: [`Port ${f.port}: ${portMeaning(f.proto, f.port)}`],
      filter: `${flowFilter(f)} and tcp.flags.reset==1`,
      benign: "A closed port, a server or load balancer closing idle connections, or an app hanging up abruptly instead of closing cleanly.",
    });
  }

  // 8. Large uploads to the internet
  mark = out.length;
  for (const f of flows) {
    if (isExternal(f.server) && f.bytesToServer > 20 * 1024 * 1024 && f.bytesToServer > f.bytesToClient * 3) {
      const secs = Math.max(1, f.last - f.first);
      out.push({
        severity: "low",
        source: "heuristic",
        title: `Large upload to ${label(f.server)}`,
        detail: `${(f.bytesToServer / 1048576).toFixed(1)} MiB sent, much more than was received. Normal for backups and cloud sync; worth checking if you don't recognise the destination.`,
        evidence: fr([f.firstFrame]),
        time: f.first,
        hosts: [f.client, f.server],
        flows: [f],
        facts: [`Average upload speed: ${bytes(f.bytesToServer / secs)}/s over ${duration(secs)}`, ...(f.names.size ? [`Names used: ${upTo([...f.names], 3)}`] : [])],
        filter: flowFilter(f),
        benign: "Backups, cloud storage sync, photo uploads, video calls and screen sharing.",
      });
    }
  }
  capFrom(mark, "large uploads to the internet");

  return out;
}
