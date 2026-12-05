// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Renders an Analysis as a human-readable Markdown report.

import type { Analysis, Host } from "./analyse.js";
import { sourceLabel } from "./blocklists.js";
import type { Flow } from "./extract.js";
import { portMeaning, upTo, type Finding } from "./heuristics.js";
import { bytes, duration, formatInZone, fromEpoch, REPORT_TZ } from "./time.js";
import { flaggedHosts, flaggedPairs, pairKey, type HostMap, type MapGroup } from "./hostmap.js";
import { GEO_LOOKUP } from "./enrich.js";

const MAX_FLOWS = 100;
const MAX_TIMELINE = 150;
/** Hosts drawn on their own in the Markdown map; the rest are merged by owner (internet) or group (local, multicast). */
const MAP_HOSTS = 30;
/** Owners of merged internet hosts drawn as their own node; the rest become one "+N more hosts" node. */
const MAP_OWNERS = 8;
const MAP_EDGES = 60;
/** Nodes per column in the Sankey diagram; the rest are merged into "Other …". */
const SANKEY_PER_COLUMN = 10;

/** Make text from the capture safe in Markdown: no raw HTML, no links, no code spans, no column breaks. */
const esc = (s: string) =>
  s
    .replace(/\\/g, "\\\\")
    .replace(/`/g, "\\`")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/([[\]|])/g, "\\$1")
    .replace(/\r?\n/g, " ");
const t = (epoch: number | undefined) => (epoch ? formatInZone(fromEpoch(epoch)) : "—");
const tShort = (epoch: number) => t(epoch).slice(11);
const icon = { high: "🔴 High", medium: "🟠 Medium", low: "🟡 Low", info: "🔵 Info" } as const;
const sourceName = { blocklist: "Blocklist", suricata: "Suricata IDS", heuristic: "Built-in rule", virustotal: "VirusTotal", abuseipdb: "AbuseIPDB" } as const;

const TOC = [
  ["Summary", "summary"],
  ["Threats and red flags", "threats-and-red-flags"],
  ["Who's who", "whos-who"],
  ["Contacted without a DNS lookup", "contacted-without-a-dns-lookup"],
  ["Conversations explained", "conversations-explained"],
  ["Host map", "host-map"],
  ["Timeline", "timeline"],
  ["Things worth a look", "things-worth-a-look"],
  ["How this report was made", "how-this-report-was-made"],
];
const back = "\n[↑ Back to TOC](#table-of-contents)\n";

function country(h: Host): string {
  const reg = h.rdap?.country;
  const geo = h.geo?.countryCode;
  const geoText = h.geo?.country ? `${h.geo.country}${h.geo.city ? ` (${h.geo.city})` : ""}` : undefined;
  if (reg && geo && reg !== geo) return `registered: ${reg} · located: ${geoText}`;
  if (geoText) return `${geoText}${reg ? ` · registered ${reg}` : ""}`;
  return reg ? `registered: ${reg}` : "—";
}

const MAX_FINDING_FLOWS = 3;
const MAX_FINDING_HOSTS = 3;

/** One conversation: ports, what the port is for, outcome, data each way, packets, duration and times. */
function connectionLine(f: Flow, a: Analysis): string {
  const label = (ip: string) => a.hosts.get(ip)?.label ?? ip;
  const l4 = f.proto === "tcp" || f.proto === "udp";
  const sports = [...f.clientPorts].sort((x, y) => x - y).map(String);
  const outcome =
    f.proto !== "tcp" ? "" : f.established ? (f.resets ? `connected, ${f.resets} reset(s)` : "connected") : f.resets ? "refused (reset)" : "no answer";
  const n = f.starts.length;
  const span = f.last - f.first;
  return [
    `${f.proto.toUpperCase()} ${label(f.client)}${l4 && sports.length ? ` port${sports.length > 1 ? "s" : ""} ${upTo(sports, 4)}` : ""} → ${label(f.server)}${l4 ? ` port ${f.port} (${portMeaning(f.proto, f.port)})` : ""}`,
    outcome,
    `${bytes(f.bytesToServer)} sent, ${bytes(f.bytesToClient)} received, ${f.packets} packets`,
    n > 1 ? `${n} ${f.proto === "tcp" ? "connections" : "sessions"}` : "",
    span > 0 ? `${duration(span)}, ${t(f.first)} to ${t(f.last)}` : `at ${t(f.first)}`,
  ]
    .filter(Boolean)
    .join("; ");
}

/** Who a host is: names seen, owner and network, country, reverse DNS and reputation already looked up. */
function hostLine(h: Host): string {
  const parts: string[] = [];
  if (h.names.length) parts.push(`names seen: ${upTo([...new Map(h.names.map((n) => [n.name, `${n.name} (${n.kind})`])).values()], 3)}`);
  if (h.scope !== "public") {
    parts.push(h.role);
    if (h.mac) parts.push(`MAC ${h.mac}`);
  } else {
    const org = h.rdap?.org ?? h.owner;
    if (org) parts.push(`owner ${org}`);
    if (h.rdap?.network || h.rdap?.range) parts.push(`network ${[h.rdap?.network, h.rdap?.range].filter(Boolean).join(", ")}`);
    if (h.geo?.as) parts.push(h.geo.as);
    const c = country(h);
    if (c !== "—") parts.push(c);
  }
  if (h.rdns) parts.push(`reverse DNS ${h.rdns}`);
  if (h.blocklists.length) parts.push(`on blocklists: ${h.blocklists.map((b) => sourceLabel(b).split(" (")[0]).join(", ")}`);
  if (h.abuse && !h.abuse.error) parts.push(`AbuseIPDB ${h.abuse.score}% (${h.abuse.reports} reports)`);
  if (h.vt && !h.vt.error) parts.push(`VirusTotal ${h.vt.malicious} malicious, ${h.vt.suspicious} suspicious`);
  return `${h.label}: ${parts.length ? parts.join("; ") : "nothing more known"}`;
}

/** A display filter as a code span; never breaks the table or the span. */
const filterCode = (s: string) => `\`${s.replace(/`/g, "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ")}\``;

/** The details cell: what happened, then connections, the other side, specific facts and how to check it. */
function detailCell(f: Finding, a: Analysis): string {
  const out = [esc(f.detail)];
  const flows = [...new Map((f.flows ?? []).map((x) => [x.key, x])).values()].sort((x, y) => y.bytes - x.bytes);
  for (const x of flows.slice(0, MAX_FINDING_FLOWS)) out.push(`**Connection:** ${esc(connectionLine(x, a))}`);
  if (flows.length > MAX_FINDING_FLOWS) out.push(`**Connection:** and ${flows.length - MAX_FINDING_FLOWS} more`);
  const ips = [...new Set([...f.hosts, ...flows.flatMap((x) => [x.client, x.server])])].filter((ip) => ip !== a.me && a.hosts.has(ip));
  for (const ip of ips.slice(0, MAX_FINDING_HOSTS)) out.push(`**Other side:** ${esc(hostLine(a.hosts.get(ip)!))}`);
  if (ips.length > MAX_FINDING_HOSTS) out.push(`**Other side:** and ${ips.length - MAX_FINDING_HOSTS} more hosts`);
  for (const fact of f.facts ?? []) out.push(`**Fact:** ${esc(fact)}`);
  if (f.filter) out.push(`**Check in Wireshark:** ${filterCode(f.filter)}`);
  if (f.benign) out.push(`**Usually harmless when:** ${esc(f.benign)}`);
  return out.join("<br>");
}

/** Evidence that is a web address (VirusTotal / AbuseIPDB pages) becomes a clickable [link](url); the rest stays text. */
function evidenceCell(ev: string): string {
  if (!/^https:\/\/\S+$/.test(ev)) return esc(ev);
  const href = ev.replace(/[()|<>\\[\]]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `[${esc(ev)}](${href})`;
}

function findingRows(list: Finding[], a: Analysis): string {
  if (!list.length) return "_None._\n";
  let s = "| Severity | What | Details | Source | When | Evidence |\n|---|---|---|---|---|---|\n";
  for (const f of list) s += `| ${icon[f.severity]} | **${esc(f.title)}** | ${detailCell(f, a)} | ${sourceName[f.source]} | ${t(f.time)} | ${evidenceCell(f.evidence)} |\n`;
  return s;
}

function mermaidId(i: number) {
  return `h${i}`;
}

function mermaidLabel(s: string) {
  return s.replace(/["<>]/g, "'").replace(/[\[\]{}()]/g, " ").slice(0, 60);
}

/** One node of the Markdown map: a single host, or several merged into one. */
interface DrawNode { id: string; label: string; group: MapGroup; flagged: boolean }

/** The host map as a Mermaid flowchart: one line per host pair, busiest hosts on their own, the rest merged. */
function mermaidMap(m: HostMap): { lines: string[]; note: string } {
  const keep = new Set<string>(m.nodes.filter((n) => n.group === "you" || n.flagged).map((n) => n.ip));
  for (const n of m.nodes) if (keep.size < MAP_HOSTS) keep.add(n.ip);
  // Merged hosts: internet ones by owner (busiest owners first), local and multicast ones by group.
  const mergeKey = (n: HostMap["nodes"][number]) => (n.group === "internet" ? `owner:${n.owner ?? "Unknown owner"}` : `group:${n.group}`);
  const ownerBytes = new Map<string, number>();
  for (const n of m.nodes) if (!keep.has(n.ip) && n.group === "internet") ownerBytes.set(mergeKey(n), (ownerBytes.get(mergeKey(n)) ?? 0) + n.bytes);
  const owners = new Set([...ownerBytes].sort((x, y) => y[1] - x[1]).slice(0, MAP_OWNERS).map(([k]) => k));
  const nodeOf = new Map<string, string>();
  const draw = new Map<string, DrawNode & { count: number; name: string }>();
  for (const n of m.nodes) {
    let key: string;
    if (keep.has(n.ip)) key = `ip:${n.ip}`;
    else if (n.group === "internet") key = owners.has(mergeKey(n)) ? mergeKey(n) : "more:internet";
    else key = mergeKey(n);
    nodeOf.set(n.ip, key);
    const d = draw.get(key);
    if (d) d.count++;
    else draw.set(key, { id: mermaidId(draw.size), label: "", group: n.group, flagged: keep.has(n.ip) && n.flagged, count: 1, name: keep.has(n.ip) ? n.name : n.owner ?? "Unknown owner" });
  }
  for (const [key, d] of draw) {
    if (key.startsWith("ip:")) {
      const ip = key.slice(3);
      d.label = d.name === ip ? ip : `${mermaidLabel(d.name)}<br/>${ip}`;
    } else if (key.startsWith("owner:")) d.label = `${mermaidLabel(d.name)}<br/>${d.count} host${d.count === 1 ? "" : "s"}`;
    else if (key === "more:internet") d.label = `+${d.count} more internet host${d.count === 1 ? "" : "s"}`;
    else d.label = `${d.count} more ${d.group === "lan" ? "local" : "multicast / broadcast / reserved"} host${d.count === 1 ? "" : "s"}`;
  }
  // One line per pair of drawn nodes.
  const lines = new Map<string, { from: string; to: string; bytes: number; svc: Map<string, number>; flagged: boolean }>();
  let inside = 0;
  for (const e of m.edges) {
    const from = nodeOf.get(e.source)!, to = nodeOf.get(e.target)!;
    if (from === to) { inside++; continue; }
    const k = `${from}\n${to}`;
    const l = lines.get(k) ?? { from, to, bytes: 0, svc: new Map<string, number>(), flagged: false };
    l.bytes += e.bytes;
    l.flagged ||= e.flagged;
    e.services.forEach((s, i) => l.svc.set(s, (l.svc.get(s) ?? 0) + (i === 0 ? e.bytes : 0)));
    lines.set(k, l);
  }
  const all = [...lines.values()].sort((x, y) => y.bytes - x.bytes);
  const shown = all.slice(0, MAP_EDGES);
  const used = new Set(shown.flatMap((l) => [l.from, l.to]));
  const out = ["flowchart LR"];
  const titles: Record<MapGroup, string> = { you: "Your machine", lan: "Local network", internet: "Internet", other: "Multicast / broadcast / reserved" };
  for (const g of ["you", "lan", "internet", "other"] as MapGroup[]) {
    const list = [...draw].filter(([k, d]) => d.group === g && used.has(k));
    if (!list.length) continue;
    out.push(`  subgraph ${g}["${titles[g]}"]`);
    for (const [k, d] of list) out.push(k.startsWith("ip:") ? `    ${d.id}["${d.label}"]` : `    ${d.id}(["${d.label}"])`);
    out.push("  end");
  }
  const max = shown[0]?.bytes || 1;
  const styles: string[] = [];
  shown.forEach((l, i) => {
    const svc = [...l.svc].sort((x, y) => y[1] - x[1]).map(([s]) => s);
    const label = `${svc.slice(0, 3).map(mermaidLabel).join(", ")}${svc.length > 3 ? ` +${svc.length - 3}` : ""} · ${bytes(l.bytes)}`;
    out.push(`  ${draw.get(l.from)!.id} -->|"${label}"| ${draw.get(l.to)!.id}`);
    const w = l.bytes >= max / 4 ? 5 : l.bytes >= max / 50 ? 3 : 1.5;
    styles.push(`  linkStyle ${i} stroke-width:${w}px${l.flagged ? ",stroke:#f87171" : ""}`);
  });
  out.push(...styles);
  const red = [...draw].filter(([k, d]) => d.flagged && used.has(k)).map(([, d]) => d.id);
  if (red.length) out.push("  classDef threat fill:#7f1d1d,stroke:#f87171,color:#fff", `  class ${red.join(",")} threat`);
  const single = [...draw.keys()].filter((k) => k.startsWith("ip:")).length;
  const merged = m.nodes.length - single;
  const parts = [`${m.totals.hosts} host${m.totals.hosts === 1 ? "" : "s"} and ${m.totals.edges} host pair${m.totals.edges === 1 ? "" : "s"} in this capture.`];
  if (m.truncated) parts.push(`The ${m.truncated} least busy pairs are left out of the map.`);
  if (merged) parts.push(`The ${single} busiest hosts and those in a threat finding are drawn on their own; the other ${merged} are merged by owner (internet) or by group (rounded boxes).`);
  if (all.length > shown.length) parts.push(`Only the ${shown.length} busiest of ${all.length} lines are drawn.`);
  if (inside) parts.push(`${inside} conversation${inside === 1 ? "" : "s"} between hosts merged into the same box ${inside === 1 ? "is" : "are"} not drawn.`);
  return { lines: out, note: `_${parts.join(" ")}_` };
}

/** Where the data went, as a Mermaid Sankey diagram: client → service → destination owner (or name), in KiB. */
function mermaidSankey(m: HostMap): string[] {
  const node = new Map(m.nodes.map((n) => [n.ip, n]));
  const clientOf = (ip: string) => { const n = node.get(ip)!; return n.group === "you" ? `Your machine (${n.name === ip ? ip : n.name})` : n.name; };
  const destOf = (ip: string) => { const n = node.get(ip)!; return n.group === "internet" ? n.owner ?? n.name : n.name; };
  const svcOf = (e: HostMap["edges"][number]) => e.services[0] ?? "Unknown";
  const top = (f: (e: HostMap["edges"][number]) => string, other: string) => {
    const t = new Map<string, number>();
    for (const e of m.edges) t.set(f(e), (t.get(f(e)) ?? 0) + e.bytes);
    const keep = new Set([...t].sort((x, y) => y[1] - x[1]).slice(0, SANKEY_PER_COLUMN).map(([k]) => k));
    return (e: HostMap["edges"][number]) => (keep.has(f(e)) ? f(e) : other);
  };
  const col = [top((e) => clientOf(e.source), "Other clients"), top(svcOf, "Other services"), top((e) => destOf(e.target), "Other destinations")];
  // A name may appear in only one column, or the diagram would loop.
  const seen = new Map<string, number>();
  const name = (c: number, s: string) => {
    const label = mermaidLabel(s).replace(/,/g, " ").trim() || "?";
    let v = label;
    for (let i = 1; seen.has(v) && seen.get(v) !== c; i++) v = `${label} (${["from", "service", "to"][c]}${i > 1 ? ` ${i}` : ""})`;
    seen.set(v, c);
    return v;
  };
  const links = new Map<string, number>();
  for (const e of m.edges) {
    const [a, b, c] = [name(0, col[0](e)), name(1, col[1](e)), name(2, col[2](e))];
    links.set(`${a}\n${b}`, (links.get(`${a}\n${b}`) ?? 0) + e.bytes);
    links.set(`${b}\n${c}`, (links.get(`${b}\n${c}`) ?? 0) + e.bytes);
  }
  const out = ["sankey-beta", ""];
  for (const [k, v] of links) {
    const [a, b] = k.split("\n");
    out.push(`"${a}","${b}",${Math.max(1, Math.round(v / 1024))}`);
  }
  return out;
}

/** Severity counts as plain-text pills: inline code spans "HIGH 3", "MEDIUM 0", ... The web UI styles code spans that
 *  match /^(HIGH|MEDIUM|LOW|INFO) \d+$/ as coloured badges; other viewers show them as short code text. */
function severityPills(count: (s: string) => number): string {
  return (["high", "medium", "low", "info"] as const).map((s) => `\`${s.toUpperCase()} ${count(s)}\``).join(" ");
}

/** Markdown report. `map` is the host map built once by the caller (it is also stored for the web UI). */
export function renderReport(a: Analysis, originalName: string, generatedAt: Date, map: HostMap): string {
  const { ex, hosts, flows, findings, me } = a;
  const threats = findings.filter((f) => f.severity === "high" || f.severity === "medium");
  const worth = findings.filter((f) => f.severity === "low" || f.severity === "info");
  const ext = [...hosts.values()].filter((h) => h.scope === "public");
  const lan = [...hosts.values()].filter((h) => h.scope === "private" || h.scope === "link-local");
  const flagged = flaggedHosts(a);
  const redPairs = flaggedPairs(a);
  const count = (s: string) => findings.filter((f) => f.severity === s).length;
  const dur = ex.lastTime - ex.firstTime;
  const L: string[] = [];

  L.push(`# Capture report: ${esc(originalName)}`, "");
  // Viewers that honour embedded CSS (VS Code, Typora, Obsidian, browsers) stretch the page and tables to the window
  // width; viewers that strip it (GitHub and others) keep their own layout and do not show this block.
  L.push(
    "<style>",
    "body, .markdown-body, .markdown-preview, .markdown-preview-sizer, .markdown-preview-view, #write, article, main { max-width: none !important; }",
    ".markdown-preview-view { --file-line-width: 100%; }",
    "table { display: table !important; width: 100% !important; max-width: 100% !important; }",
    "</style>",
    "",
  );
  L.push(
    `${severityPills(count)} · Packets: ${ex.packetCount}`,
    "",
  );
  L.push("## Table of Contents", "");
  for (const [title, anchor] of TOC) L.push(`- [${title}](#${anchor})`);
  L.push("");

  // ---------------------------------------------------------------- summary
  L.push("## Summary", "");
  L.push(`| | |\n|---|---|`);
  L.push(`| Capture | ${esc(originalName)} |`);
  L.push(`| Time span | ${t(ex.firstTime)} → ${t(ex.lastTime)} (${duration(dur)}, times in ${REPORT_TZ}) |`);
  L.push(`| Packets / data | ${ex.packetCount} packets, ${bytes(ex.totalBytes)} |`);
  L.push(`| Your machine | ${me ? esc(hosts.get(me)!.label) : "could not tell"} |`);
  L.push(`| Hosts | ${lan.length} on the local network, ${ext.length} on the internet |`);
  L.push(`| Findings | ${count("high")} high, ${count("medium")} medium, ${count("low")} low, ${count("info")} info |`);
  L.push("");
  const talk = flows.filter((f) => hosts.get(f.flow.server)!.scope === "public").slice(0, 5);
  const loop = flows.filter((f) => hosts.get(f.flow.server)!.scope === "loopback").reduce((s, f) => s + f.flow.bytes, 0);
  L.push("**In plain words:**", "");
  if (threats.length) L.push(`- ⚠ **${threats.length} thing(s) need attention**. See [Threats and red flags](#threats-and-red-flags).`);
  else L.push("- ✅ No blocklist hits, IDS alerts or high-risk patterns were found.");
  if (talk.length) L.push(`- Most internet traffic went to: ${talk.map((f) => `${esc(hosts.get(f.flow.server)!.owner ?? hosts.get(f.flow.server)!.label)} (${esc(f.service)}, ${bytes(f.flow.bytes)})`).join("; ")}.`);
  if (loop > ex.totalBytes * 0.3) L.push(`- ${Math.round((loop / ex.totalBytes) * 100)}% of the data never left this computer: programs talking to each other over loopback (127.0.0.1 / ::1).`);
  const noDns = ext.filter((h) => h.noDns);
  if (noDns.length) L.push(`- ${noDns.length} internet address(es) were contacted without a DNS lookup in this capture. Their countries are listed [below](#contacted-without-a-dns-lookup).`);
  if (lan.length > 1) L.push(`- Other devices seen on your network: ${lan.filter((h) => h.ip !== me).slice(0, 8).map((h) => esc(h.label)).join(", ")}.`);
  L.push(back);

  // ---------------------------------------------------------------- threats
  L.push("## Threats and red flags", "");
  L.push("High and medium findings from blocklists, the Suricata IDS, VirusTotal, AbuseIPDB and the built-in rules. Lower-risk items are under [Things worth a look](#things-worth-a-look).", "");
  L.push(findingRows(threats, a));
  L.push(back);

  // ---------------------------------------------------------------- who's who
  L.push("## Who's who", "");
  L.push("| Host | Role | Name(s) seen | Owner / organisation | Country | Reputation | Data |\n|---|---|---|---|---|---|---|");
  const order = { private: 0, "link-local": 1, loopback: 2, public: 3, multicast: 4, broadcast: 5, reserved: 6, unspecified: 7 } as const;
  const hostList = [...hosts.values()].sort((x, y) => Number(y.ip === me) - Number(x.ip === me) || order[x.scope] - order[y.scope] || y.bytes - x.bytes);
  for (const h of hostList) {
    const names = h.names.slice(0, 4).map((n) => `${n.name} _(${n.kind})_`);
    if (h.rdns && !h.names.length) names.push(`${h.rdns} _(reverse DNS)_`);
    if (h.mac) names.push(`MAC ${h.mac}`);
    const rep: string[] = [];
    if (h.blocklists.length) rep.push(`⛔ blocklisted (${h.blocklists.join(", ")})`);
    if (h.vt && !h.vt.error) rep.push(`VT ${h.vt.malicious}/${h.vt.malicious + h.vt.suspicious + h.vt.harmless + h.vt.undetected}`);
    if (h.abuse && !h.abuse.error) rep.push(`AbuseIPDB ${h.abuse.score}%`);
    if (flagged.has(h.ip) && !rep.length) rep.push("⚠ see threats");
    L.push(
      `| ${h.ip === me ? `**${h.ip}**` : h.ip} | ${h.role} | ${names.map(esc).join("<br>") || "—"} | ${esc(h.owner ?? "—")} | ${h.scope === "public" ? esc(country(h)) : "—"} | ${rep.join("<br>") || (h.scope === "public" ? "no flags" : "—")} | ${bytes(h.bytes)} |`,
    );
  }
  L.push(back);

  // ---------------------------------------------------------------- no DNS
  L.push("## Contacted without a DNS lookup", "");
  L.push(
    `Internet addresses your devices talked to without a DNS answer for them in this capture. Often harmless (the lookup was cached before the capture started, or the app uses a fixed address), but malware frequently uses hard-coded IPs. ${GEO_LOOKUP ? "**Located** comes from IP geolocation (ip-api.com)" : "**Located** was not looked up: IP geolocation is turned off (GEO_LOOKUP=off)"}; **registered** is the country of the organisation that owns the block (RDAP).`,
    "",
  );
  if (!noDns.length) L.push("_None. Every internet address was looked up via DNS first._");
  else {
    // First contact per host in one pass over the flows (not one pass per host).
    const firstSeen = new Map<string, number>();
    for (const { flow: f } of flows)
      for (const ip of [f.client, f.server]) if (f.first < (firstSeen.get(ip) ?? Infinity)) firstSeen.set(ip, f.first);
    L.push("| Address | Located in | Registered in | Owner / network | Name known from | First contact | Data |\n|---|---|---|---|---|---|---|");
    for (const h of noDns.sort((x, y) => y.bytes - x.bytes)) {
      const located = !GEO_LOOKUP
        ? "not looked up (geolocation turned off)"
        : h.geo?.country ? `${h.geo.country}${h.geo.city ? `, ${h.geo.city}` : ""}` : h.geo?.error ? `lookup failed (${h.geo.error})` : "—";
      const known = h.names.filter((n) => n.kind === "TLS SNI" || n.kind === "HTTP Host").map((n) => `${n.name} (${n.kind})`);
      L.push(
        `| ${h.blocklists.length ? "⛔ " : ""}${h.ip} | ${esc(located)} | ${esc(h.rdap?.country ?? "—")} | ${esc([h.geo?.isp, h.rdap?.org ?? h.rdap?.network].filter(Boolean).filter((v, i, arr) => arr.indexOf(v) === i).join(" / ") || "—")} | ${esc(known.join(", ")) || "nothing (IP only)"} | ${t(firstSeen.get(h.ip))} | ${bytes(h.bytes)} |`,
      );
    }
  }
  L.push(back);

  // ---------------------------------------------------------------- conversations
  L.push("## Conversations explained", "");
  L.push(`Who started talking to whom, and why. Sorted by data volume${flows.length > MAX_FLOWS ? `; the top ${MAX_FLOWS} of ${flows.length} are shown` : ""}.`, "");
  L.push("| From | To | Service | Why | Sessions | Data (sent / received) | When |\n|---|---|---|---|---|---|---|");
  for (const e of flows.slice(0, MAX_FLOWS)) {
    const f = e.flow;
    const c = hosts.get(f.client)!;
    const s = hosts.get(f.server)!;
    const warn = redPairs.has(pairKey(f.client, f.server)) ? "⚠ " : "";
    L.push(
      `| ${esc(c.label)} | ${warn}${esc(s.label)} | ${esc(e.service)} | ${esc(e.why)} | ${Math.max(f.starts.length, 1)} | ${bytes(f.bytesToServer)} / ${bytes(f.bytesToClient)} | ${tShort(f.first)}${f.last - f.first >= 1 ? ` (${duration(f.last - f.first)})` : ""} |`,
    );
  }
  L.push(back);

  // ---------------------------------------------------------------- map
  L.push("## Host map", "");
  L.push(
    "Arrows point from the side that started the conversation. Each line is one pair of hosts, labelled with its services and the data it carried; thicker lines carried more. Red hosts and lines are part of a threat finding. The web view has an interactive version of this map with filters, a radial view, a matrix and host details.",
    "",
  );
  if (!map.edges.length) L.push("_Only loopback traffic: nothing to draw._");
  else {
    const drawn = mermaidMap(map);
    L.push(drawn.note, "", "```mermaid", ...drawn.lines, "```", "");
    L.push("**Where the data went**: from the hosts that started the conversations, through the service, to who runs the destination (sizes in KiB).", "");
    L.push("```mermaid", ...mermaidSankey(map), "```");
  }
  L.push(back);

  // ---------------------------------------------------------------- timeline
  L.push("## Timeline", "");
  type Ev = { time: number; text: string };
  const evs: Ev[] = [];
  for (const e of flows) {
    const s = hosts.get(e.flow.server)!;
    if (s.scope === "loopback") continue;
    evs.push({ time: e.flow.first, text: `${hosts.get(e.flow.client)!.label} → ${s.label}: ${e.service}` });
  }
  const seenDns = new Set<string>();
  for (const q of ex.dns) {
    if (seenDns.has(q.name)) continue;
    seenDns.add(q.name);
    evs.push({ time: q.time, text: `DNS lookup: ${q.name}${q.rcode === 3 ? " (no such domain)" : q.answers.length ? ` → ${q.answers.slice(0, 3).join(", ")}` : ""}` });
  }
  for (const f of findings) if (f.time && f.severity !== "info") evs.push({ time: f.time, text: `${icon[f.severity]}: ${f.title}` });
  evs.sort((x, y) => x.time - y.time);
  L.push(`First contact with each host, each new DNS name, and findings${evs.length > MAX_TIMELINE ? ` (first ${MAX_TIMELINE} of ${evs.length} events)` : ""}. Loopback traffic is left out.`, "");
  L.push("| Time | Event |\n|---|---|");
  for (const e of evs.slice(0, MAX_TIMELINE)) L.push(`| ${t(e.time)} | ${esc(e.text)} |`);
  L.push(back);

  // ---------------------------------------------------------------- worth a look
  L.push("## Things worth a look", "");
  L.push("Low-risk and informational items: probably fine, but check that you recognise them.", "");
  L.push(findingRows(worth, a));
  L.push(back);

  // ---------------------------------------------------------------- method
  L.push("## How this report was made", "");
  L.push(`- Generated ${formatInZone(generatedAt)} (${REPORT_TZ}) by tool_wireshark, using rules only (no AI).`);
  L.push("- Packets read with tshark. Names come from DNS answers, TLS SNI, HTTP Host, mDNS, DHCP and NetBIOS seen in the capture, then reverse DNS.");
  L.push(
    GEO_LOOKUP
      ? "- Owners and registered countries come from RDAP. Locations of addresses used without DNS come from ip-api.com."
      : "- Owners and registered countries come from RDAP. IP geolocation (ip-api.com) was turned off (GEO_LOOKUP=off), so no locations were looked up.",
  );
  const lists = a.blocklists.filter((b) => b.entries > 0).map((b) => b.label);
  L.push(`- Blocklists used: ${lists.length ? lists.join("; ") : "none (none could be loaded)"}.`);
  L.push("- Other threat sources: Suricata with Emerging Threats Open rules" + (a.suricata.rulesUpdated ? ` (rules updated ${formatInZone(new Date(a.suricata.rulesUpdated))})` : "") + ", VirusTotal and AbuseIPDB (when a key is set), and built-in heuristics.");
  L.push("- \"Why\" explanations are educated guesses from ports, protocols and names. Encrypted traffic shows who was contacted, not what was said.");
  for (const n of a.notes) L.push(`- Note: ${n}`);
  L.push(back);
  L.push("---", "", "© 2026 UncleJS — Licensed under [AGPL-3.0-or-later](https://www.gnu.org/licenses/agpl-3.0.txt)", "");
  return L.join("\n");
}
