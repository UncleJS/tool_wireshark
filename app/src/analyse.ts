// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// The per-upload pipeline: extract → name hosts → explain flows → threat checks → report.

import path from "node:path";
import { abuseIpDb, ABUSE_KEY, GEO_LOOKUP, geolocate, mapLimit, rdap, reverseDns, virusTotal, VT_KEY, VT_MAX, type AbuseResult, type Geo, type Rdap, type VtResult } from "./enrich.js";
import { extract, type Extract, type Flow } from "./extract.js";
import { addrFilter, fq, heuristics, minOf, pairFilter, push, upTo, type Finding } from "./heuristics.js";
import { blocklistStatus, entryDetails, matchDomain, matchIp, matchUrl, sourceLabel } from "./blocklists.js";
import { ipScope, type Scope } from "./net.js";
import { domainOwner, domainPurpose, serviceFor } from "./services.js";
import { formatInZone } from "./time.js";
import { suricataScan, type SuricataResult } from "./suricata.js";

export interface Host {
  ip: string;
  scope: Scope;
  role: string;
  names: { name: string; kind: string }[];
  label: string;
  owner?: string;
  rdap?: Rdap;
  rdns?: string;
  geo?: Geo;
  /** Contacted without any DNS answer for it seen before (or at all). */
  noDns: boolean;
  blocklists: string[];
  vt?: VtResult;
  abuse?: AbuseResult;
  mac?: string;
  bytes: number;
  peers: number;
}

export interface ExplainedFlow {
  flow: Flow;
  service: string;
  why: string;
}

export interface Analysis {
  ex: Extract;
  hosts: Map<string, Host>;
  me?: string;
  flows: ExplainedFlow[];
  findings: Finding[];
  suricata: SuricataResult;
  notes: string[];
  blocklists: { label: string; entries: number; error: string | null }[];
}

/** Progress of one analysis: which step, and for lookup steps how many items are done. */
export interface Progress {
  /** Start step `step` of STEPS; `total` is the number of items it will work through, if known. */
  step(step: number, stage: string, total?: number): Promise<void>;
  /** `done` items of the current step are finished. */
  tick(done: number): void;
}

/** Steps 1-9 happen here; step 10 is writing the report (server.ts). */
export const STEPS = 10;

/** Run fn over items with limited concurrency, reporting how many are done. */
async function eachWithProgress<T>(items: T[], limit: number, progress: Progress, fn: (t: T) => Promise<void>): Promise<void> {
  let done = 0;
  await mapLimit(items, limit, async (t) => {
    await fn(t);
    progress.tick(++done);
  });
}

function decideRoles(ex: Extract, hosts: Map<string, Host>): string | undefined {
  // "You": the private IPv4 host with the most distinct peers.
  const peers = new Map<string, Set<string>>();
  for (const f of ex.flows.values()) {
    if (!peers.has(f.client)) peers.set(f.client, new Set());
    if (!peers.has(f.server)) peers.set(f.server, new Set());
    peers.get(f.client)!.add(f.server);
    peers.get(f.server)!.add(f.client);
  }
  for (const [ip, h] of hosts) h.peers = peers.get(ip)?.size ?? 0;
  const candidates = [...hosts.values()].filter((h) => h.scope === "private" && h.ip.includes("."));
  candidates.sort((a, b) => b.peers - a.peers || b.bytes - a.bytes);
  const me = candidates[0]?.ip;

  const servesDns = new Set([...ex.flows.values()].filter((f) => f.port === 53 && f.established !== undefined && ipScope(f.server) === "private").map((f) => f.server));
  for (const h of hosts.values()) {
    if (h.ip === me) h.role = "this machine (most likely the one that made the capture)";
    else if (h.scope === "loopback") h.role = "this machine (loopback: programs talking to each other)";
    else if (h.scope === "multicast") h.role = "multicast group (a message to every interested device)";
    else if (h.scope === "broadcast") h.role = "broadcast (a message to every device on the LAN)";
    else if (h.scope === "private" && (servesDns.has(h.ip) || /\.1$/.test(h.ip))) h.role = servesDns.has(h.ip) ? "router / gateway (answers DNS)" : "probably the router / gateway";
    else if (h.scope === "private" || h.scope === "link-local") h.role = "device on your local network";
    else if (h.scope === "unspecified") h.role = "no address yet (DHCP / startup)";
    else if (h.scope === "reserved") h.role = "reserved / documentation address (not routable on the internet)";
    else h.role = "internet service";
  }
  return me;
}

function bestName(names: { name: string; kind: string }[]): string | undefined {
  const order = ["TLS SNI", "HTTP Host", "DNS", "mDNS", "DHCP hostname", "NetBIOS", "DNS CNAME"];
  return [...names].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind))[0]?.name;
}

function explain(f: Flow, hosts: Map<string, Host>): ExplainedFlow {
  const server = hosts.get(f.server)!;
  const svc = serviceFor(f.proto, f.port);
  const name = [...f.names][0] ?? bestName(server.names);
  const purpose = name ? domainPurpose(name) : undefined;
  const extraProtos = [...f.protocols].filter((p) => !p.startsWith("server:") && !["TLSv1.2", "TLSv1.3", "TLSv1", "HTTP", "DNS", "QUIC"].includes(p));
  let service: string;
  let why: string;
  if (server.scope === "loopback") {
    service = svc ? `${svc.name} (local)` : `${f.proto.toUpperCase()} ${f.port}`;
    why = `Two programs on this machine talking to each other${svc ? ` (${svc.why})` : ` on port ${f.port}`}. Stays inside the computer.`;
  } else if (f.proto === "icmp") {
    service = "ICMP";
    why = "Ping or network error messages (e.g. \"port unreachable\").";
  } else if (svc) {
    service = svc.name;
    why = svc.why.charAt(0).toUpperCase() + svc.why.slice(1);
    if (name && server.scope === "public") why += ` with ${name}`;
    if (server.owner) why += ` (${server.owner})`;
    if (purpose) why += `; looks like ${purpose}`;
    why += ".";
  } else {
    service = f.proto === "other" ? "other IP protocol" : `${f.proto.toUpperCase()} ${f.port}`;
    why = `No standard service on this port${name ? `; the server calls itself ${name}` : ""}${server.owner ? ` (${server.owner})` : ""}${purpose ? `; looks like ${purpose}` : ""}.`;
  }
  if (extraProtos.length) why += ` Protocols seen: ${extraProtos.slice(0, 4).join(", ")}.`;
  const httpServer = [...f.protocols].find((p) => p.startsWith("server:"));
  if (httpServer) why += ` Web server software: ${httpServer.slice(8)}.`;
  if (f.proto === "tcp" && !f.established && f.starts.length) why += " ⚠ The connection never got an answer.";
  return { flow: f, service, why };
}

export async function analyse(file: string, workDir: string, progress: Progress): Promise<Analysis> {
  const notes: string[] = [];
  await progress.step(1, "Reading packets with tshark");
  const ex = await extract(file);

  // ---- hosts
  const hosts = new Map<string, Host>();
  const touch = (ip: string) => {
    if (hosts.has(ip)) return;
    const names = [...(ex.names.get(ip) ?? new Map()).entries()].map(([name, kind]) => ({ name, kind }));
    hosts.set(ip, { ip, scope: ipScope(ip), role: "", names, label: ip, noDns: false, blocklists: [], bytes: ex.ipBytes.get(ip) ?? 0, peers: 0, mac: ex.macs.get(ip) });
  };
  for (const f of ex.flows.values()) {
    touch(f.client);
    touch(f.server);
  }
  const me = decideRoles(ex, hosts);
  if (ex.warning) notes.push(ex.warning);

  /** Conversations by host (either end), and by unordered host pair, built once. */
  const flowsOf = new Map<string, Flow[]>();
  const flowsOfPair = new Map<string, Flow[]>();
  const pairOf = (x: string, y: string) => (x < y ? `${x}|${y}` : `${y}|${x}`);
  for (const f of ex.flows.values()) {
    push(flowsOf, f.client, f);
    if (f.server !== f.client) push(flowsOf, f.server, f);
    push(flowsOfPair, pairOf(f.client, f.server), f);
  }
  const hostFlows = (ip: string) => flowsOf.get(ip) ?? [];

  // ---- contacted without DNS
  const firstContact = new Map<string, number>();
  for (const f of ex.flows.values()) {
    const t = firstContact.get(f.server);
    if (t === undefined || f.first < t) firstContact.set(f.server, f.first);
  }
  const sawDns = ex.dns.length > 0;
  for (const h of hosts.values()) {
    if (h.scope !== "public" || !firstContact.has(h.ip)) continue;
    const resolved = ex.resolvedAt.get(h.ip);
    h.noDns = resolved === undefined || resolved > firstContact.get(h.ip)!;
  }

  // ---- online lookups
  const external = [...hosts.values()].filter((h) => h.scope === "public").sort((a, b) => b.bytes - a.bytes);
  const rdapList = external.slice(0, 300);
  await progress.step(2, "Looking up owners of internet addresses (RDAP)", rdapList.length);
  await eachWithProgress(rdapList, 4, progress, async (h) => {
    h.rdap = await rdap(h.ip);
  });
  if (external.length > 300) notes.push(`Only the 300 busiest internet addresses were looked up in RDAP (${external.length} in total).`);

  const unnamed = [...hosts.values()].filter((h) => !h.names.length && (h.scope === "public" || h.scope === "private")).slice(0, 200);
  await progress.step(3, "Reverse DNS for unnamed addresses", unnamed.length);
  await eachWithProgress(unnamed, 8, progress, async (h) => {
    h.rdns = await reverseDns(h.ip);
  });

  const noDns = external.filter((h) => h.noDns);
  if (noDns.length && !GEO_LOOKUP) notes.push("IP geolocation was turned off (GEO_LOOKUP=off): addresses used without a DNS lookup were not sent to ip-api.com and have no location.");
  if (noDns.length && GEO_LOOKUP) {
    await progress.step(4, "Geolocating addresses used without a DNS lookup", noDns.length);
    const geo = await geolocate(noDns.map((h) => h.ip), (done) => progress.tick(done));
    for (const h of noDns) h.geo = geo.get(h.ip);
  }

  // ---- labels and owners
  for (const h of hosts.values()) {
    const name = bestName(h.names) ?? h.rdns;
    const owner = (name && domainOwner(name)) || h.rdap?.org || h.geo?.isp || h.rdap?.network;
    h.owner = owner;
    h.label = h.ip === me ? `${h.ip} (you)` : name ? `${name} (${h.ip})` : h.ip;
  }
  const label = (ip: string) => hosts.get(ip)?.label ?? ip;

  // ---- flows
  const flows = [...ex.flows.values()].map((f) => explain(f, hosts)).sort((a, b) => b.flow.bytes - a.flow.bytes);

  // ---- threat checks
  const findings: Finding[] = [];
  await progress.step(5, "Checking public blocklists");
  for (const h of external) {
    h.blocklists = await matchIp(h.ip);
    if (h.blocklists.length) {
      const fl = hostFlows(h.ip);
      findings.push({
        severity: "high",
        source: "blocklist",
        title: `${label(h.ip)} is on a threat blocklist`,
        detail: `Listed by: ${h.blocklists.map(sourceLabel).join("; ")}. ${fl.length} conversation(s) with it; first at frame ${minOf(fl.map((f) => f.firstFrame))}.`,
        evidence: `frames ${fl.slice(0, 8).map((f) => f.firstFrame).join(", ")}`,
        time: minOf(fl.map((f) => f.first)),
        hosts: [h.ip],
        flows: fl,
        facts: (await entryDetails("ip", h.ip)).map((e) => `List entry: ${e}`),
        filter: addrFilter(h.ip),
        benign: "Shared hosting, CDN and cloud addresses get listed when a past user misbehaved, and broad lists (FireHOL, Spamhaus DROP) cover whole networks. A match on a botnet list such as Feodo or ThreatFox is a strong signal.",
      });
    }
  }
  const domains = new Set<string>();
  for (const q of ex.dns) domains.add(q.name);
  for (const f of ex.flows.values()) f.names.forEach((n) => domains.add(n));
  for (const d of domains) {
    const lists = await matchDomain(d);
    if (lists.length) {
      const q = ex.dns.find((x) => x.name === d);
      const qs = ex.dns.filter((x) => x.name === d);
      const fl = [...ex.flows.values()].filter((f) => f.names.has(d));
      const answers = [...new Set(qs.flatMap((x) => x.answers))];
      findings.push({
        severity: "high",
        source: "blocklist",
        title: `Known-bad domain contacted: ${d}`,
        detail: `Listed by: ${lists.map(sourceLabel).join("; ")}.${q ? ` Looked up by ${label(q.client)}.` : ""}`,
        evidence: q ? `frame ${q.frame}` : "TLS/HTTP name",
        time: q?.time,
        hosts: q ? [q.client] : [],
        flows: fl,
        facts: [
          ...(await entryDetails("domain", d)).map((e) => `List entry: ${e}`),
          ...(qs.length ? [`DNS: asked ${qs.length}× by ${upTo([...new Set(qs.map((x) => label(x.client)))], 3)}; answers: ${answers.length ? upTo(answers, 5) : "none seen"}`] : []),
          ...(fl.length ? [] : ["No connection to it was seen in this capture, only the lookup."]),
        ],
        filter: `dns.qry.name==${fq(d)} or tls.handshake.extensions_server_name==${fq(d)} or http.host==${fq(d)}`,
        benign: "A lookup alone can come from a link preview, an ad, or security software checking the name. Connections that follow the lookup matter more.",
      });
    }
  }

  // Exact malware URLs (URLhaus / ThreatFox) in plain-HTTP requests; HTTPS URLs are not visible in a capture.
  const urlHits = new Map<string, { lists: string[]; reqs: typeof ex.http }>();
  for (const h of ex.http) {
    const url = `http://${h.host}${h.fullUri.startsWith("/") ? "" : "/"}${h.fullUri}`;
    const lists = await matchUrl(url);
    if (!lists.length) continue;
    const hit = urlHits.get(url) ?? { lists, reqs: [] };
    hit.reqs.push(h);
    urlHits.set(url, hit);
  }
  for (const [url, { lists, reqs }] of urlHits) {
    const clients = [...new Set(reqs.map((r) => r.client))];
    findings.push({
      severity: "high",
      source: "blocklist",
      title: `Known malware URL requested: ${url.slice(0, 200)}`,
      detail: `Listed by: ${lists.map(sourceLabel).join("; ")}. Requested ${reqs.length} time(s) by ${clients.map(label).join(", ")} (${reqs[0].method}).`,
      evidence: `frames ${reqs.slice(0, 8).map((r) => r.frame).join(", ")}`,
      time: minOf(reqs.map((r) => r.time)),
      hosts: [...clients, reqs[0].server],
      flows: hostFlows(reqs[0].server).filter((f) => f.server === reqs[0].server && clients.includes(f.client) && f.proto === "tcp"),
      facts: [
        ...(await entryDetails("url", url)).map((e) => `List entry: ${e}`),
        `Client software: ${upTo([...new Set(reqs.map((r) => r.userAgent).filter(Boolean))], 3) || "no User-Agent sent"}`,
      ],
      filter: `http.host==${fq(reqs[0].host)} and http.request.uri contains ${fq(reqs[0].uri.slice(0, 100))}`,
      benign: "Rarely harmless. A security scanner or a researcher may fetch known-bad URLs on purpose; otherwise check what was downloaded (File > Export Objects > HTTP in Wireshark).",
    });
  }

  await progress.step(6, "Running Suricata IDS (Emerging Threats rules)");
  const suricata = await suricataScan(file, path.join(workDir, "suricata"));
  if (suricata.error) notes.push(`Suricata: ${suricata.error.split("\n")[0].slice(0, 300)}`);
  /** Conversations an alert belongs to: same host pair (either direction) and one of its ports. Looked up by pair,
   *  and at most MAX_ALERTS_MATCHED alerts per rule, so a noisy rule cannot make this quadratic. */
  const MAX_ALERTS_MATCHED = 500;
  const alertFlows = (list: typeof suricata.alerts): Flow[] => {
    const out = new Set<Flow>();
    for (const x of list.slice(0, MAX_ALERTS_MATCHED)) {
      if (!x.src_ip || !x.dest_ip) continue;
      for (const f of flowsOfPair.get(pairOf(x.src_ip, x.dest_ip)) ?? [])
        if (!x.dest_port || !x.src_port || f.port === x.dest_port || f.port === x.src_port) out.add(f);
    }
    return [...out];
  };
  const bySig = new Map<number, typeof suricata.alerts>();
  for (const a of suricata.alerts) push(bySig, a.signature_id, a);
  for (const list of bySig.values()) {
    const a = list[0];
    const sev = a.severity === 1 ? "high" : a.severity === 2 ? "medium" : "low";
    const pairs = [...new Set(list.map((x) => `${label(x.src_ip)} → ${label(x.dest_ip)}${x.dest_port ? `:${x.dest_port}` : ""}`))];
    findings.push({
      severity: sev,
      source: "suricata",
      title: a.signature,
      detail: `Suricata rule ${a.signature_id} (${a.category || "uncategorised"}) fired ${list.length}×: ${pairs.slice(0, 4).join("; ")}${pairs.length > 4 ? "; …" : ""}.`,
      evidence: list.slice(0, 3).map((x) => (Number.isNaN(Date.parse(x.timestamp)) ? x.timestamp : formatInZone(new Date(x.timestamp)))).join(", "),
      time: Date.parse(a.timestamp) / 1000 || undefined,
      hosts: [a.src_ip, a.dest_ip].filter(Boolean),
      flows: alertFlows(list),
      facts: [
        `Rule category: ${a.category || "uncategorised"}; Suricata priority ${a.severity} (1 is the most serious)`,
        `Protocol: ${a.proto}${a.app_proto && a.app_proto !== "failed" ? ` / ${a.app_proto}` : ""}`,
        ...(() => {
          const m = [...new Set(list.flatMap((x) => x.matched ?? []))];
          return m.length ? [`What matched: ${upTo(m, 4)}`] : [];
        })(),
        `Rule text: search "sid:${a.signature_id}" in the Emerging Threats Open rules`,
      ],
      // Some alerts (decoder and stream events) carry no addresses: then there is no host filter to give.
      filter: !a.src_ip || !a.dest_ip ? undefined : `${pairFilter(a.src_ip, a.dest_ip)}${a.dest_port && (a.proto === "TCP" || a.proto === "UDP") && list.every((x) => x.dest_port === a.dest_port) ? ` and ${a.proto.toLowerCase()}.port==${a.dest_port}` : ""}`,
      benign: a.category?.match(/policy|informational|not suspicious|misc activity/i)
        ? "Policy and information rules flag ordinary software (update checks, remote-access tools, app stores) that some networks want to know about, not attacks."
        : "IDS rules can match ordinary traffic by chance, especially generic ones. Several different rules on the same host, or a trojan/malware category, is much stronger.",
    });
  }

  await progress.step(7, "Built-in heuristics");
  findings.push(...heuristics(ex, label));

  if (ABUSE_KEY) {
    const abuseList = external.slice(0, 100);
    await progress.step(8, "AbuseIPDB reputation of addresses", abuseList.length);
    await eachWithProgress(abuseList, 4, progress, async (h) => {
      h.abuse = await abuseIpDb(h.ip);
      if (h.abuse && !h.abuse.error && h.abuse.score >= 25) {
        findings.push({
          severity: h.abuse.score >= 75 ? "high" : "medium",
          source: "abuseipdb",
          title: `${label(h.ip)} has abuse reports (AbuseIPDB score ${h.abuse.score}%)`,
          detail: `${h.abuse.reports} report(s) in the last 90 days${h.abuse.usage ? `; usage type: ${h.abuse.usage}` : ""}${h.abuse.isp ? `; ISP: ${h.abuse.isp}` : ""}.`,
          evidence: `https://www.abuseipdb.com/check/${h.ip}`,
          time: firstContact.get(h.ip),
          hosts: [h.ip],
          flows: hostFlows(h.ip),
          facts: [
            `Last reported: ${h.abuse.lastReported ? h.abuse.lastReported.replace("T", " ").replace(/\+00:00$|Z$/, "").slice(0, 19) + " UTC" : "unknown"}`,
            ...(h.abuse.domain ? [`Domain on record: ${h.abuse.domain}`] : []),
          ],
          filter: addrFilter(h.ip),
          benign: "Cloud, VPN and shared hosting addresses collect reports from earlier users. A high score with many recent reports matters more than a low one.",
        });
      }
    });
    if (external.length > 100) notes.push(`AbuseIPDB was checked for the 100 busiest of ${external.length} internet addresses.`);
  } else notes.push("AbuseIPDB was skipped: no API key is set.");

  if (VT_KEY) {
    // Highest risk first: blocklisted, then contacted without DNS, then by traffic.
    const ranked = [...external].sort((a, b) => Number(b.blocklists.length > 0) - Number(a.blocklists.length > 0) || Number(b.noDns) - Number(a.noDns) || b.bytes - a.bytes);
    const flaggedDomains = findings.filter((f) => f.source === "blocklist" && f.title.startsWith("Known-bad domain")).map((f) => f.title.split(": ")[1]);
    const items: { kind: "ip" | "domain"; value: string }[] = [...flaggedDomains.map((d) => ({ kind: "domain" as const, value: d })), ...ranked.map((h) => ({ kind: "ip" as const, value: h.ip }))].slice(0, VT_MAX);
    await progress.step(9, "VirusTotal reputation (free tier: 4 per minute)", items.length);
    for (const [n, it] of items.entries()) {
      const r = await virusTotal(it.kind, it.value);
      progress.tick(n + 1);
      if (it.kind === "ip") hosts.get(it.value)!.vt = r;
      if (r && !r.error && r.malicious + r.suspicious > 0) {
        findings.push({
          severity: r.malicious >= 3 ? "high" : "medium",
          source: "virustotal",
          title: `VirusTotal: ${it.kind === "ip" ? label(it.value) : it.value} flagged by ${r.malicious} engine(s)`,
          detail: `${r.malicious} malicious, ${r.suspicious} suspicious, ${r.harmless} harmless verdicts${r.owner ? `; network owner ${r.owner}` : ""}. A single vendor flag is often a false positive; several is a strong signal.`,
          evidence: `https://www.virustotal.com/gui/${it.kind === "ip" ? "ip-address" : "domain"}/${it.value}`,
          time: it.kind === "ip" ? firstContact.get(it.value) : undefined,
          hosts: it.kind === "ip" ? [it.value] : [],
          flows: it.kind === "ip" ? hostFlows(it.value) : [...ex.flows.values()].filter((f) => f.names.has(it.value)),
          facts: [`Verdicts: ${r.malicious} malicious, ${r.suspicious} suspicious, ${r.harmless} harmless, ${r.undetected} undetected${r.reputation !== undefined ? `; community reputation ${r.reputation}` : ""}`],
          filter: it.kind === "ip" ? addrFilter(it.value) : `dns.qry.name==${fq(it.value)} or tls.handshake.extensions_server_name==${fq(it.value)}`,
          benign: "One or two vendor flags on a big cloud or CDN address are usually false positives. Three or more, or a malware-specific verdict, deserve a closer look.",
        });
      }
    }
    if (ranked.length + flaggedDomains.length > VT_MAX) notes.push(`VirusTotal was checked for ${VT_MAX} items (limit VT_MAX_LOOKUPS); ${ranked.length + flaggedDomains.length - VT_MAX} were skipped.`);
  } else notes.push("VirusTotal was skipped: no API key is set.");

  if (!sawDns) notes.push("The capture contains no DNS lookups, so every internet address counts as \"used without a DNS lookup\". The lookups probably happened before the capture started, or went over encrypted DNS.");

  const rank = { high: 0, medium: 1, low: 2, info: 3 };
  findings.sort((a, b) => rank[a.severity] - rank[b.severity] || (a.time ?? 0) - (b.time ?? 0));
  const blocklists = await blocklistStatus();
  for (const b of blocklists) if (b.entries === 0) notes.push(`Blocklist not used: ${b.label}${b.error ? ` (${b.error})` : " (not loaded yet)"}.`);
  return { ex, hosts, me, flows, findings, suricata, notes, blocklists };
}
