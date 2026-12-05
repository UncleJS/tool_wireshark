// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Renders an Analysis as a human-readable Markdown report.

import type { Analysis, Host } from "./analyse.js";
import { sourceLabel } from "./blocklists.js";
import type { Flow } from "./extract.js";
import { portMeaning, upTo, type Finding } from "./heuristics.js";
import { bytes, duration, formatInZone, fromEpoch, REPORT_TZ } from "./time.js";

const MAX_FLOWS = 100;
const MAX_TIMELINE = 150;
const MAX_MAP_EDGES = 40;

/** Make text from the capture safe in Markdown: no raw HTML, no links, no column breaks. */
const esc = (s: string) =>
  s
    .replace(/\\/g, "\\\\")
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

export function renderReport(a: Analysis, originalName: string, generatedAt: Date): string {
  const { ex, hosts, flows, findings, me } = a;
  const threats = findings.filter((f) => f.severity === "high" || f.severity === "medium");
  const worth = findings.filter((f) => f.severity === "low" || f.severity === "info");
  const ext = [...hosts.values()].filter((h) => h.scope === "public");
  const lan = [...hosts.values()].filter((h) => h.scope === "private" || h.scope === "link-local");
  const flagged = new Set(threats.flatMap((f) => f.hosts));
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
    `${icon.high}: ${count("high")} · ${icon.medium}: ${count("medium")} · ${icon.low}: ${count("low")} · Packets: ${ex.packetCount}`,
    "",
  );
  L.push("## Table of Contents", "");
  for (const [title, anchor] of TOC) L.push(`- [${title}](#${anchor})`);
  L.push("");

  // ---------------------------------------------------------------- summary
  L.push("## Summary", "");
  L.push(`| | |\n|---|---|`);
  L.push(`| Capture | \`${esc(originalName)}\` |`);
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
  const order = { private: 0, "link-local": 1, loopback: 2, public: 3, multicast: 4, broadcast: 5, unspecified: 6 } as const;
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
    "Internet addresses your devices talked to without a DNS answer for them in this capture. Often harmless (the lookup was cached before the capture started, or the app uses a fixed address), but malware frequently uses hard-coded IPs. **Located** comes from IP geolocation (ip-api.com); **registered** is the country of the organisation that owns the block (RDAP).",
    "",
  );
  if (!noDns.length) L.push("_None. Every internet address was looked up via DNS first._");
  else {
    L.push("| Address | Located in | Registered in | Owner / network | Name known from | First contact | Data |\n|---|---|---|---|---|---|---|");
    for (const h of noDns.sort((x, y) => y.bytes - x.bytes)) {
      const firstFlow = flows.filter((f) => f.flow.server === h.ip || f.flow.client === h.ip).map((f) => f.flow.first);
      const located = h.geo?.country ? `${h.geo.country}${h.geo.city ? `, ${h.geo.city}` : ""}` : h.geo?.error ? `lookup failed (${h.geo.error})` : "—";
      const known = h.names.filter((n) => n.kind === "TLS SNI" || n.kind === "HTTP Host").map((n) => `${n.name} (${n.kind})`);
      L.push(
        `| ${h.blocklists.length ? "⛔ " : ""}${h.ip} | ${esc(located)} | ${esc(h.rdap?.country ?? "—")} | ${esc([h.geo?.isp, h.rdap?.org ?? h.rdap?.network].filter(Boolean).filter((v, i, arr) => arr.indexOf(v) === i).join(" / ") || "—")} | ${esc(known.join(", ")) || "nothing (IP only)"} | ${t(firstFlow.reduce((a, b) => (b < a ? b : a), Infinity))} | ${bytes(h.bytes)} |`,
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
    const warn = flagged.has(f.server) || flagged.has(f.client) ? "⚠ " : "";
    L.push(
      `| ${esc(c.label)} | ${warn}${esc(s.label)} | ${esc(e.service)} | ${esc(e.why)} | ${Math.max(f.starts.length, 1)} | ${bytes(f.bytesToServer)} / ${bytes(f.bytesToClient)} | ${tShort(f.first)}${f.last - f.first >= 1 ? ` (${duration(f.last - f.first)})` : ""} |`,
    );
  }
  L.push(back);

  // ---------------------------------------------------------------- map
  L.push("## Host map", "");
  L.push("Arrows point from the side that started the conversation. Red nodes appear in a threat finding. The map shows the busiest conversations only.", "");
  const edges = flows.filter((e) => hosts.get(e.flow.server)!.scope !== "loopback").slice(0, MAX_MAP_EDGES);
  const ids = new Map<string, string>();
  const idFor = (ip: string) => {
    if (!ids.has(ip)) ids.set(ip, mermaidId(ids.size));
    return ids.get(ip)!;
  };
  edges.forEach((e) => {
    idFor(e.flow.client);
    idFor(e.flow.server);
  });
  const groups: Record<string, string[]> = { you: [], lan: [], internet: [], other: [] };
  for (const ip of ids.keys()) {
    const h = hosts.get(ip)!;
    const g = ip === me ? "you" : h.scope === "private" || h.scope === "link-local" ? "lan" : h.scope === "public" ? "internet" : "other";
    groups[g].push(ip);
  }
  const node = (ip: string) => {
    const h = hosts.get(ip)!;
    const name = h.names.length || h.rdns ? h.label.replace(/ \(.*\)$/, "") : h.owner ? `${h.owner}` : ip;
    return name === ip ? `    ${idFor(ip)}["${ip}"]` : `    ${idFor(ip)}["${mermaidLabel(name)}<br/>${ip}"]`;
  };
  L.push("```mermaid", "flowchart LR");
  const titles: Record<string, string> = { you: "Your machine", lan: "Local network", internet: "Internet", other: "Multicast / broadcast" };
  for (const g of ["you", "lan", "internet", "other"]) {
    if (!groups[g].length) continue;
    L.push(`  subgraph ${g}["${titles[g]}"]`);
    groups[g].forEach((ip) => L.push(node(ip)));
    L.push("  end");
  }
  for (const e of edges) L.push(`  ${idFor(e.flow.client)} -->|"${mermaidLabel(e.service)}"| ${idFor(e.flow.server)}`);
  const red = [...ids.keys()].filter((ip) => flagged.has(ip)).map(idFor);
  if (red.length) L.push("  classDef threat fill:#7f1d1d,stroke:#f87171,color:#fff", `  class ${red.join(",")} threat`);
  L.push("```");
  if (!edges.length) L.push("", "_Only loopback traffic: nothing to draw._");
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
  L.push("- Owners and registered countries come from RDAP. Locations of addresses used without DNS come from ip-api.com.");
  const lists = a.blocklists.filter((b) => b.entries > 0).map((b) => b.label);
  L.push(`- Blocklists used: ${lists.length ? lists.join("; ") : "none (none could be loaded)"}.`);
  L.push("- Other threat sources: Suricata with Emerging Threats Open rules" + (a.suricata.rulesUpdated ? ` (rules updated ${formatInZone(new Date(a.suricata.rulesUpdated))})` : "") + ", VirusTotal and AbuseIPDB (when a key is set), and built-in heuristics.");
  L.push("- \"Why\" explanations are educated guesses from ports, protocols and names. Encrypted traffic shows who was contacted, not what was said.");
  for (const n of a.notes) L.push(`- Note: ${n}`);
  L.push(back);
  L.push("---", "", "© 2026 UncleJS — Licensed under [AGPL-3.0-or-later](https://www.gnu.org/licenses/agpl-3.0.txt)", "");
  return L.join("\n");
}
