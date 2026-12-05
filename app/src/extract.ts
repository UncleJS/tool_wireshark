// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// One streaming tshark pass over the capture, aggregated into hosts, flows, names and events.

import { spawn } from "node:child_process";
import readline from "node:readline";
import { serviceFor } from "./services.js";

const FIELDS = [
  "frame.number",
  "frame.time_epoch",
  "frame.len",
  "ip.src",
  "ip.dst",
  "ipv6.src",
  "ipv6.dst",
  "tcp.srcport",
  "tcp.dstport",
  "udp.srcport",
  "udp.dstport",
  "tcp.flags.syn",
  "tcp.flags.ack",
  "tcp.flags.reset",
  "_ws.col.protocol",
  "dns.flags.response",
  "dns.flags.rcode",
  "dns.qry.name",
  "dns.qry.type",
  "dns.a",
  "dns.aaaa",
  "dns.cname",
  "dns.ptr.domain_name",
  "tls.handshake.extensions_server_name",
  "http.host",
  "http.request.method",
  "http.request.uri",
  "http.authorization",
  "http.user_agent",
  "http.server",
  "http.response.code",
  "ftp.request.command",
  "ftp.request.arg",
  "pop.request.command",
  "imap.request",
  "smtp.req.command",
  "telnet.data",
  "nbns.name",
  "nbns.addr",
  "dhcp.option.hostname",
  "dhcp.option.dhcp",
  "dhcp.hw.mac_addr",
  "dhcp.ip.client",
  "dhcp.ip.your",
  "dhcp.option.requested_ip_address",
  "arp.src.proto_ipv4",
  "arp.src.hw_mac",
  "icmp.type",
] as const;

type Field = (typeof FIELDS)[number];
const AGG = "\u001f";
/** Kill tshark when one capture takes longer than this, so a stuck read cannot block the queue for ever. */
export const ANALYSE_TIMEOUT_MIN = Math.max(1, Number(process.env.ANALYSE_TIMEOUT_MIN || 120) || 120);

export interface Flow {
  key: string;
  proto: string; // tcp | udp | icmp | other
  client: string;
  server: string;
  port: number; // server port (0 for icmp/other)
  packets: number;
  bytes: number;
  bytesToServer: number;
  bytesToClient: number;
  first: number;
  last: number;
  /** Start times of individual connections/sessions (TCP SYNs, or UDP gaps > 30 s). */
  starts: number[];
  synNoReply: number;
  resets: number;
  established: boolean;
  protocols: Set<string>;
  names: Set<string>; // SNI / HTTP host seen on this flow
  /** Client-side (source) ports used, up to 1000. */
  clientPorts: Set<number>;
  firstFrame: number;
  /** Internal: a SYN was seen, and the last SYN time per client port (to skip retransmissions). */
  synSeen?: boolean;
  synPorts?: Map<number, number>;
}

export interface DnsQuery {
  frame: number;
  time: number;
  client: string;
  name: string;
  type: string;
  rcode: number | null;
  answers: string[];
}

export interface Credential {
  frame: number;
  time: number;
  client: string;
  server: string;
  /** Client (source) and server (destination) port. */
  sport: number;
  dport: number;
  protocol: string;
  detail: string;
  /** Plain-HTTP requests only: the request, and the server's reply when it was seen. */
  http?: { method: string; host: string; uri: string; userAgent: string; status?: number; server?: string };
  /** What the Authorization header says, without anything secret (no password, token or signature). */
  auth?: string;
}

/** Mask an identifier: first 4 and last 4 characters. */
const mask = (v: string) => (v.length > 10 ? `${v.slice(0, 4)}…${v.slice(-4)}` : "…");

/** Summarise an HTTP Authorization header without its secret parts. */
export function describeAuth(header: string): string {
  const scheme = header.split(" ")[0];
  const rest = header.slice(scheme.length).trim();
  const lower = scheme.toLowerCase();
  if (lower.startsWith("aws4-")) {
    const m = /Credential=([^/,\s]+)\/(\d{8})\/([^/]+)\/([^/]+)\//.exec(rest);
    return m ? `signed for service "${m[4]}", region "${m[3]}", access key ID ${mask(m[1])}` : "AWS signature (credential scope not readable)";
  }
  if (lower === "aws") return `access key ID ${mask(rest.split(":")[0])}`;
  if (lower === "basic") {
    try {
      const dec = Buffer.from(rest, "base64").toString("utf8");
      const user = dec.includes(":") ? dec.slice(0, dec.indexOf(":")) : "";
      return user ? `username "${user.slice(0, 60)}" (password not shown)` : "username not readable";
    } catch {
      return "username not readable";
    }
  }
  if (lower === "digest") {
    const u = /username="([^"]*)"/.exec(rest);
    return u ? `username "${u[1].slice(0, 60)}"` : "Digest (no username)";
  }
  if (lower === "bearer") return "bearer token (not shown)";
  return `${scheme} (contents not shown)`;
}

export interface HttpRequest {
  frame: number;
  time: number;
  client: string;
  server: string;
  host: string;
  method: string;
  uri: string;
  /** The request URI up to 4096 characters, for exact URL blocklist matching. */
  fullUri: string;
  userAgent: string;
}

export interface Extract {
  packetCount: number;
  firstTime: number;
  lastTime: number;
  totalBytes: number;
  flows: Map<string, Flow>;
  /** ip -> names observed in the capture, with the evidence kind. */
  names: Map<string, Map<string, string>>;
  dns: DnsQuery[];
  /** ip that appeared as a DNS answer -> first time it was resolved. */
  resolvedAt: Map<string, number>;
  credentials: Credential[];
  http: HttpRequest[];
  macs: Map<string, string>;
  protocols: Map<string, number>;
  ipBytes: Map<string, number>;
  icmpUnreachable: number;
  /** Set when tshark stopped with an error after reading part of the file: the report covers only that part. */
  warning?: string;
}

const first = (v: string) => (v.includes(AGG) ? v.split(AGG)[0] : v);
const all = (v: string) => (v ? v.split(AGG).flatMap((x) => x.split(",")).filter(Boolean) : []);

function addName(ex: Extract, ip: string, name: string, kind: string) {
  if (!ip || !name) return;
  const n = name.replace(/\.$/, "").toLowerCase();
  if (!n) return;
  let m = ex.names.get(ip);
  if (!m) ex.names.set(ip, (m = new Map()));
  if (!m.has(n)) m.set(n, kind);
}

export async function extract(file: string, onProgress?: (packets: number) => void): Promise<Extract> {
  const args = ["-r", file, "-n", "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", `aggregator=${AGG}`, "-E", "quote=n"];
  for (const f of FIELDS) args.push("-e", f);
  const child = spawn("tshark", args, { stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  // Listen before reading: "close" can fire before the read loop below finishes.
  const closed = new Promise<number>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", (code) => resolve(code ?? -1));
  });
  closed.catch(() => {});
  child.stderr.on("data", (d) => (stderr += d.toString()).length > 20000 && (stderr = stderr.slice(-20000)));
  let timedOut = false;
  const watchdog = setTimeout(() => {
    timedOut = true;
    child.kill("SIGKILL");
  }, ANALYSE_TIMEOUT_MIN * 60 * 1000);
  watchdog.unref();

  const ex: Extract = {
    packetCount: 0,
    firstTime: Infinity,
    lastTime: 0,
    totalBytes: 0,
    flows: new Map(),
    names: new Map(),
    dns: [],
    resolvedAt: new Map(),
    credentials: [],
    http: [],
    macs: new Map(),
    protocols: new Map(),
    ipBytes: new Map(),
    icmpUnreachable: 0,
  };
  const pendingDns = new Map<string, DnsQuery>();
  /** HTTP credentials waiting for the server's reply, by "client:port>server:port". */
  const pendingCreds = new Map<string, Credential[]>();
  /** Telnet client→server pairs already reported (one credential entry per pair). */
  const telnetSeen = new Set<string>();
  /** DHCP hostnames by client MAC, named on the address the server hands out (the request comes from 0.0.0.0). */
  const dhcpNames = new Map<string, string>();
  const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });

  for await (const line of rl) {
    const cols = line.split("\t");
    const r = {} as Record<Field, string>;
    FIELDS.forEach((f, i) => (r[f] = cols[i] ?? ""));
    const frame = Number(r["frame.number"]);
    const time = Number(r["frame.time_epoch"]);
    const len = Number(r["frame.len"]) || 0;
    ex.packetCount++;
    ex.totalBytes += len;
    if (time < ex.firstTime) ex.firstTime = time;
    if (time > ex.lastTime) ex.lastTime = time;
    if (onProgress && ex.packetCount % 5000 === 0) onProgress(ex.packetCount);
    const proto = r["_ws.col.protocol"] || "unknown";
    ex.protocols.set(proto, (ex.protocols.get(proto) ?? 0) + 1);

    if (r["arp.src.proto_ipv4"] && r["arp.src.hw_mac"]) ex.macs.set(first(r["arp.src.proto_ipv4"]), first(r["arp.src.hw_mac"]));

    const src = first(r["ip.src"]) || first(r["ipv6.src"]);
    const dst = first(r["ip.dst"]) || first(r["ipv6.dst"]);
    if (!src || !dst) continue;
    ex.ipBytes.set(src, (ex.ipBytes.get(src) ?? 0) + len);
    ex.ipBytes.set(dst, (ex.ipBytes.get(dst) ?? 0) + len);

    // ---- transport and flow
    let l4 = "other";
    let sport = 0;
    let dport = 0;
    if (r["tcp.srcport"]) {
      l4 = "tcp";
      sport = Number(first(r["tcp.srcport"]));
      dport = Number(first(r["tcp.dstport"]));
    } else if (r["udp.srcport"]) {
      l4 = "udp";
      sport = Number(first(r["udp.srcport"]));
      dport = Number(first(r["udp.dstport"]));
    } else if (r["icmp.type"]) {
      l4 = "icmp";
      if (["3", "11"].includes(first(r["icmp.type"]))) ex.icmpUnreachable++;
    }
    const syn = first(r["tcp.flags.syn"]) === "1" || first(r["tcp.flags.syn"]) === "True";
    const ack = first(r["tcp.flags.ack"]) === "1" || first(r["tcp.flags.ack"]) === "True";
    const rst = first(r["tcp.flags.reset"]) === "1" || first(r["tcp.flags.reset"]) === "True";

    // Decide client/server: an existing flow in either direction wins; then SYN; then the lower port is the server.
    const fwd = `${l4}|${src}|${dst}|${dport}`;
    const rev = `${l4}|${dst}|${src}|${sport}`;
    let flow = ex.flows.get(fwd);
    let toServer = true;
    if (!flow && ex.flows.get(rev)) {
      flow = ex.flows.get(rev);
      toServer = false;
    }
    if (!flow) {
      let client = src;
      let server = dst;
      let port = dport;
      if (l4 === "tcp" && syn && ack) {
        client = dst;
        server = src;
        port = sport;
        toServer = false;
      } else if (l4 === "tcp" && syn) {
        // keep src as client
      } else if ((l4 === "tcp" || l4 === "udp") && sport < dport && (sport < 1024 || serviceFor(l4, sport)) && !(dport < 1024 || serviceFor(l4, dport))) {
        // No handshake seen: the sender is the client, unless only its own port is a known service.
        client = dst;
        server = src;
        port = sport;
        toServer = false;
      }
      if (l4 === "icmp" || l4 === "other") port = 0;
      const key = `${l4}|${client}|${server}|${port}`;
      flow = ex.flows.get(key);
      if (!flow) {
        flow = {
          key,
          proto: l4,
          client,
          server,
          port,
          packets: 0,
          bytes: 0,
          bytesToServer: 0,
          bytesToClient: 0,
          first: time,
          last: time,
          starts: [],
          synNoReply: 0,
          resets: 0,
          established: false,
          protocols: new Set(),
          names: new Set(),
          clientPorts: new Set(),
          firstFrame: frame,
        };
        ex.flows.set(key, flow);
      }
    }
    flow.packets++;
    flow.bytes += len;
    if ((l4 === "tcp" || l4 === "udp") && flow.clientPorts.size < 1000) flow.clientPorts.add(toServer ? sport : dport);
    if (toServer) flow.bytesToServer += len;
    else flow.bytesToClient += len;
    if (proto !== "TCP" && proto !== "UDP") flow.protocols.add(proto);
    if (l4 === "tcp") {
      if (syn && !ack) {
        flow.synSeen = true;
        const ports = (flow.synPorts ??= new Map());
        const prev = ports.get(sport);
        // Same client port within 60 s is a retransmitted SYN, not a new connection.
        if (prev === undefined || time - prev > 60) {
          flow.starts.push(time);
          flow.synNoReply++;
        }
        ports.set(sport, time);
      } else if (!syn && !flow.synSeen && !rst) {
        // Connection was already open when the capture started.
        flow.established = true;
      }
      if (syn && ack) {
        flow.established = true;
        if (flow.synNoReply > 0) flow.synNoReply--;
      }
      if (rst) flow.resets++;
    } else if (l4 === "udp" && (flow.starts.length === 0 || time - flow.last > 30)) {
      flow.starts.push(time);
    }
    if (flow.starts.length === 0) flow.starts.push(time);
    flow.last = time;

    // ---- names seen on the wire
    const sni = first(r["tls.handshake.extensions_server_name"]);
    if (sni) {
      addName(ex, dst, sni, "TLS SNI");
      flow.names.add(sni.toLowerCase());
    }
    const host = first(r["http.host"]);
    if (host && r["http.request.method"]) {
      const h = host.replace(/:\d+$/, "");
      if (!/^[\d.]+$/.test(h)) addName(ex, dst, h, "HTTP Host");
      flow.names.add(h.toLowerCase());
      ex.http.push({
        frame,
        time,
        client: src,
        server: dst,
        host,
        method: first(r["http.request.method"]),
        uri: r["http.request.uri"].split(AGG)[0].slice(0, 300),
        fullUri: r["http.request.uri"].split(AGG)[0].slice(0, 4096),
        userAgent: first(r["http.user_agent"]).slice(0, 200),
      });
    }
    if (r["http.server"] && !r["http.request.method"]) flow.protocols.add(`server: ${first(r["http.server"]).slice(0, 60)}`);
    // NetBIOS: only answers and registrations say which address has the name; a query comes from whoever asks.
    if (r["nbns.name"] && r["nbns.addr"]) {
      const nb = first(r["nbns.name"]).replace(/<..>$/, "").trim();
      for (const ip of all(r["nbns.addr"])) addName(ex, ip, nb, "NetBIOS");
    }
    // DHCP: the client asks with its hostname, usually from 0.0.0.0; the name belongs to the address it already has
    // (ciaddr), the one it asks for, or the one the server gives it (yiaddr in the ACK).
    const dhcpMac = first(r["dhcp.hw.mac_addr"]).toLowerCase();
    const dhcpType = first(r["dhcp.option.dhcp"]);
    const realIp = (v: string) => (v && v !== "0.0.0.0" ? v : "");
    const hostname = first(r["dhcp.option.hostname"]);
    if (hostname && ["1", "3", "8"].includes(dhcpType)) {
      // Discover, Request, Inform: sent by the client.
      if (dhcpMac) dhcpNames.set(dhcpMac, hostname);
      // Not the requested address: the server may refuse it (NAK) while another host holds it. The ACK below names it.
      const ip = realIp(first(r["dhcp.ip.client"])) || realIp(src);
      if (ip) addName(ex, ip, hostname, "DHCP hostname");
    }
    const yiaddr = realIp(first(r["dhcp.ip.your"]));
    if (yiaddr && dhcpType === "5") {
      // ACK from the server: the address now belongs to the client that asked.
      const hn = hostname || dhcpNames.get(dhcpMac);
      if (hn) addName(ex, yiaddr, hn, "DHCP hostname");
    }

    // ---- DNS / mDNS
    if (r["dns.qry.name"]) {
      const isResponse = first(r["dns.flags.response"]) === "1" || first(r["dns.flags.response"]) === "True";
      const name = first(r["dns.qry.name"]).toLowerCase();
      const isMdns = dport === 5353 || sport === 5353;
      if (isMdns) {
        if (isResponse) {
          all(r["dns.a"]).concat(all(r["dns.aaaa"])).forEach((ip) => addName(ex, ip, name, "mDNS"));
          if (name.endsWith(".local") && !name.startsWith("_")) addName(ex, src, name, "mDNS");
        }
      } else if (!isResponse) {
        const q: DnsQuery = { frame, time, client: src, name, type: first(r["dns.qry.type"]), rcode: null, answers: [] };
        ex.dns.push(q);
        pendingDns.set(`${src}|${name}`, q);
      } else {
        const q = pendingDns.get(`${dst}|${name}`);
        const answers = [...all(r["dns.a"]), ...all(r["dns.aaaa"])];
        const cnames = all(r["dns.cname"]);
        for (const ip of answers) {
          addName(ex, ip, name, "DNS");
          cnames.forEach((c) => addName(ex, ip, c, "DNS CNAME"));
          if (!ex.resolvedAt.has(ip)) ex.resolvedAt.set(ip, time);
        }
        if (q && q.rcode === null) {
          q.rcode = Number(first(r["dns.flags.rcode"]) || 0);
          q.answers = [...answers, ...cnames];
        }
      }
    }

    // ---- plaintext credentials
    const auth = first(r["http.authorization"]);
    if (auth) {
      const c: Credential = {
        frame,
        time,
        client: src,
        server: dst,
        sport,
        dport,
        protocol: "HTTP",
        detail: `Authorization header (${auth.split(" ")[0]}) sent without encryption`,
        auth: describeAuth(auth),
        http: {
          method: first(r["http.request.method"]),
          host: first(r["http.host"]),
          uri: (r["http.request.uri"] ?? "").split(AGG)[0].slice(0, 200),
          userAgent: first(r["http.user_agent"]).slice(0, 200),
        },
      };
      ex.credentials.push(c);
      const k = `${src}:${sport}>${dst}:${dport}`;
      const waiting = pendingCreds.get(k);
      if (waiting) waiting.push(c);
      else pendingCreds.set(k, [c]);
    }
    const respCode = first(r["http.response.code"]);
    if (respCode) {
      const rk = `${dst}:${dport}>${src}:${sport}`;
      const waiting = pendingCreds.get(rk);
      const c = waiting?.shift();
      if (waiting && !waiting.length) pendingCreds.delete(rk);
      if (c?.http) {
        c.http.status = Number(respCode);
        c.http.server = first(r["http.server"]).slice(0, 100) || undefined;
      }
    }
    const ftpCmd = first(r["ftp.request.command"]).toUpperCase();
    if (ftpCmd === "USER" || ftpCmd === "PASS")
      ex.credentials.push({ frame, time, client: src, server: dst, sport, dport, protocol: "FTP", detail: ftpCmd === "USER" ? `FTP username "${first(r["ftp.request.arg"]).slice(0, 40)}"` : "FTP password sent in clear text" });
    const popCmd = first(r["pop.request.command"]).toUpperCase();
    if (popCmd === "USER" || popCmd === "PASS") ex.credentials.push({ frame, time, client: src, server: dst, sport, dport, protocol: "POP3", detail: `POP3 ${popCmd} sent in clear text` });
    if (/\bLOGIN\b/i.test(first(r["imap.request"]))) ex.credentials.push({ frame, time, client: src, server: dst, sport, dport, protocol: "IMAP", detail: "IMAP LOGIN sent in clear text" });
    if (/^AUTH$/i.test(first(r["smtp.req.command"])) && dport !== 465) ex.credentials.push({ frame, time, client: src, server: dst, sport, dport, protocol: "SMTP", detail: "SMTP AUTH (check whether STARTTLS was used first)" });
    if (r["telnet.data"]) {
      const tk = `${src}|${dst}`;
      if (!telnetSeen.has(tk)) {
        telnetSeen.add(tk);
        ex.credentials.push({ frame, time, client: src, server: dst, sport, dport, protocol: "Telnet", detail: "Telnet session: everything typed, including passwords, is readable" });
      }
    }
  }

  const code = await closed.finally(() => clearTimeout(watchdog));
  if (timedOut) throw new Error(`tshark took longer than ${ANALYSE_TIMEOUT_MIN} minutes (ANALYSE_TIMEOUT_MIN) and was stopped after ${ex.packetCount} packets.`);
  if (code !== 0 && ex.packetCount === 0) throw new Error(`tshark could not read the file: ${stderr.trim().slice(0, 500) || `exit ${code}`}`);
  if (ex.packetCount === 0) throw new Error("The capture contains no packets.");
  if (code !== 0) {
    const why = stderr.trim().split("\n").filter(Boolean).pop()?.slice(0, 300) ?? `exit ${code}`;
    ex.warning = `tshark stopped with an error after ${ex.packetCount} packets (${why}). The file is probably cut off or damaged; this report covers only the packets read before that point.`;
  }
  return ex;
}
