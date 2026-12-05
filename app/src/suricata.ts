// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 UncleJS
// Client for the Suricata scan service in the same pod.

import http from "node:http";

const URL_BASE = process.env.SURICATA_URL || "http://127.0.0.1:10351";

export interface SuricataAlert {
  timestamp: string;
  src_ip: string;
  src_port?: number;
  dest_ip: string;
  dest_port?: number;
  proto: string;
  app_proto?: string;
  signature: string;
  signature_id: number;
  category: string;
  severity: number;
  /** HTTP request, TLS name or DNS name the alert was about, when logged. */
  matched?: string[];
}

export interface SuricataResult {
  alerts: SuricataAlert[];
  error?: string;
  rulesUpdated?: string;
}

export async function suricataScan(pcap: string, outDir: string): Promise<SuricataResult> {
  try {
    let rulesUpdated: string | undefined;
    try {
      const h = await fetch(`${URL_BASE}/health`, { signal: AbortSignal.timeout(5000) });
      rulesUpdated = (await h.json()).rules_updated_UTC;
    } catch {
      /* health is informational */
    }
    // node:http, not fetch: fetch gives up after 5 min without response headers, and big scans take longer.
    const body = await postJson(`${URL_BASE}/scan`, { pcap, out: outDir }, 35 * 60 * 1000);
    return { alerts: body.alerts ?? [], error: body.error, rulesUpdated };
  } catch (err) {
    return { alerts: [], error: `Suricata service unreachable: ${(err as Error).message}` };
  }
}

function postJson(url: string, data: unknown, timeoutMs: number): Promise<any> {
  const payload = Buffer.from(JSON.stringify(data));
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method: "POST", headers: { "Content-Type": "application/json", "Content-Length": payload.length } }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch {
          reject(new Error(`bad response (HTTP ${res.statusCode})`));
        }
      });
      res.on("error", reject);
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error("scan timed out")));
    req.on("error", reject);
    req.end(payload);
  });
}
