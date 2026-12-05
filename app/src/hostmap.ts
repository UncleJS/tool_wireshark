// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// The host map as data: one node per host, one edge per client → server pair. Stored with the report as JSON for
// the interactive map in the web UI, and used to draw the static Mermaid diagrams in the Markdown report.

import type { Analysis, Host } from "./analyse.js";
import { isoUtc, fromEpoch } from "./time.js";

export type MapGroup = "you" | "lan" | "internet" | "other";

export interface MapNode {
  ip: string;
  /** Short display name: a DNS / reverse-DNS name, else the owner, else the IP. */
  name: string;
  names: string[];
  owner: string | null;
  scope: string;
  group: MapGroup;
  country: string | null;
  bytes: number;
  peers: number;
  flagged: boolean;
  blocklists: string[];
  noDns: boolean;
}

export interface MapEdge {
  source: string;
  target: string;
  /** Services seen on this pair, busiest first. */
  services: string[];
  /** proto/port of the server side, busiest first (tcp/443, udp/53, icmp). */
  ports: string[];
  bytes: number;
  bytesToServer: number;
  bytesToClient: number;
  packets: number;
  /** Flows (proto/port combinations) merged into this edge. */
  flows: number;
  /** Individual connections / sessions. */
  connections: number;
  resets: number;
  established: boolean;
  flagged: boolean;
  first_UTC: string;
  last_UTC: string;
}

export interface HostMap {
  version: 1;
  me: string | null;
  nodes: MapNode[];
  edges: MapEdge[];
  /** Counts for the whole capture; `edges` may hold fewer (see STORED_EDGES). */
  totals: { hosts: number; edges: number; bytes: number };
  /** Host pairs left out of `edges` because of the cap. */
  truncated: number;
}

/** Host pairs stored for the interactive map: the busiest ones, plus every pair in a threat finding. Keeps the JSON
 *  (and the DB row) a few MB at most even for scans with tens of thousands of targets. */
const STORED_EDGES = 5000;

const isSerious = (f: Analysis["findings"][number]) => f.severity === "high" || f.severity === "medium";

/** Hosts named in a high or medium finding: drawn red. Your own machine is in most findings, so it is left out
 *  (otherwise every line from it would look suspicious). */
export function flaggedHosts(a: Analysis): Set<string> {
  return new Set(a.findings.filter(isSerious).flatMap((f) => f.hosts).filter((ip) => ip !== a.me));
}

/** Unordered key of a host pair. */
export const pairKey = (x: string, y: string) => (x < y ? `${x}\n${y}` : `${y}\n${x}`);

/** Host pairs that a high or medium finding is about: the conversations it lists, or its two hosts. A line is drawn
 *  red only when the conversation itself is in a finding, not because one end appears in some other finding. */
export function flaggedPairs(a: Analysis): Set<string> {
  const out = new Set<string>();
  for (const f of a.findings.filter(isSerious)) {
    for (const x of f.flows ?? []) out.add(pairKey(x.client, x.server));
    if (f.hosts.length === 2) out.add(pairKey(f.hosts[0], f.hosts[1]));
  }
  return out;
}

export function groupOf(h: Host, me: string | undefined): MapGroup {
  if (h.ip === me) return "you";
  if (h.scope === "private" || h.scope === "link-local") return "lan";
  if (h.scope === "public") return "internet";
  return "other";
}

/** The name a host goes by on the map (without the IP). */
export function hostName(h: Host): string {
  if (h.names.length || h.rdns) return h.label.replace(/ \(.*\)$/, "");
  return h.owner ?? h.ip;
}

interface Acc {
  edge: Omit<MapEdge, "services" | "ports" | "first_UTC" | "last_UTC">;
  svc: Map<string, number>;
  prt: Map<string, number>;
  first: number;
  last: number;
}

export function buildHostMap(a: Analysis): HostMap {
  const flagged = flaggedHosts(a);
  const redPairs = flaggedPairs(a);
  const pairs = new Map<string, Acc>();
  for (const { flow: f, service } of a.flows) {
    const c = a.hosts.get(f.client);
    const s = a.hosts.get(f.server);
    if (!c || !s || c.scope === "loopback" || s.scope === "loopback") continue;
    const key = `${f.client}\n${f.server}`;
    let acc = pairs.get(key);
    if (!acc) {
      acc = {
        edge: {
          source: f.client, target: f.server, bytes: 0, bytesToServer: 0, bytesToClient: 0, packets: 0, flows: 0, connections: 0,
          resets: 0, established: false, flagged: redPairs.has(pairKey(f.client, f.server)),
        },
        svc: new Map(), prt: new Map(), first: f.first, last: f.last,
      };
      pairs.set(key, acc);
    }
    const e = acc.edge;
    e.bytes += f.bytes;
    e.bytesToServer += f.bytesToServer;
    e.bytesToClient += f.bytesToClient;
    e.packets += f.packets;
    e.flows++;
    e.connections += Math.max(1, f.starts.length);
    e.resets += f.resets;
    e.established ||= f.established;
    acc.svc.set(service, (acc.svc.get(service) ?? 0) + f.bytes);
    const port = f.port ? `${f.proto}/${f.port}` : f.proto;
    acc.prt.set(port, (acc.prt.get(port) ?? 0) + f.bytes);
    acc.first = Math.min(acc.first, f.first);
    acc.last = Math.max(acc.last, f.last);
  }
  const byValue = (m: Map<string, number>) => [...m].sort((x, y) => y[1] - x[1]).map(([k]) => k);
  const edges: MapEdge[] = [...pairs.values()]
    .map((acc) => ({
      ...acc.edge,
      services: byValue(acc.svc),
      ports: byValue(acc.prt),
      first_UTC: isoUtc(fromEpoch(acc.first)),
      last_UTC: isoUtc(fromEpoch(acc.last)),
    }))
    .sort((x, y) => y.bytes - x.bytes);
  const allHosts = new Set(edges.flatMap((e) => [e.source, e.target])).size;
  const allBytes = edges.reduce((s, e) => s + e.bytes, 0);
  const allEdges = edges.length;
  if (edges.length > STORED_EDGES) {
    const keep = edges.filter((e, i) => i < STORED_EDGES || e.flagged);
    edges.length = 0;
    edges.push(...keep);
  }
  const used = new Set(edges.flatMap((e) => [e.source, e.target]));
  const nodes: MapNode[] = [...used].map((ip) => {
    const h = a.hosts.get(ip)!;
    return {
      ip,
      name: hostName(h),
      names: h.names.slice(0, 10).map((n) => n.name),
      owner: h.owner ?? null,
      scope: h.scope,
      group: groupOf(h, a.me),
      country: h.geo?.countryCode ?? h.rdap?.country ?? null,
      bytes: h.bytes,
      peers: h.peers,
      flagged: flagged.has(ip),
      blocklists: h.blocklists,
      noDns: h.noDns,
    };
  });
  nodes.sort((x, y) => y.bytes - x.bytes);
  return { version: 1, me: a.me ?? null, nodes, edges, totals: { hosts: allHosts, edges: allEdges, bytes: allBytes }, truncated: allEdges - edges.length };
}
