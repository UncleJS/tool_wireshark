# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
"""Tiny HTTP wrapper around `suricata -r`.

POST /scan  {"pcap": "/data/captures/x.pcapng", "out": "/data/suricata/x"}
            -> {"alerts": [...], "rules_loaded": n}
GET  /health -> {"ok": true, "rules_file": ..., "rules_updated_UTC": ...}

Only listens on 127.0.0.1 inside the pod. Scans run one at a time.
"""
import json
import os
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("SCAN_PORT", "10351"))
DATA_DIR = os.path.realpath(os.environ.get("DATA_DIR", "/data"))
RULES = "/var/lib/suricata/rules/suricata.rules"
REFRESH_SECONDS = 24 * 3600
SCAN_LOCK = threading.Lock()


def utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg: str) -> None:
    print(f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC {msg}", flush=True)


def update_rules() -> None:
    log("updating Emerging Threats Open rules")
    try:
        subprocess.run(["suricata-update", "--no-test", "--no-reload"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=900)
        log("rules updated")
    except Exception as exc:  # keep the old rules
        log(f"rules update failed: {exc}")


def refresher() -> None:
    while True:
        age = time.time() - os.path.getmtime(RULES) if os.path.exists(RULES) else None
        if age is None or age > REFRESH_SECONDS:
            update_rules()
        time.sleep(3600)


def strictly_under(path: str, sub: str) -> bool:
    """True only for paths strictly below DATA_DIR/sub (never the folder itself)."""
    base = os.path.join(DATA_DIR, sub)
    return os.path.realpath(path).startswith(base + os.sep)


def matched(ev):
    """What the alert was about: HTTP request, TLS name or DNS name, when Suricata logged it."""
    out = []
    h = ev.get("http") or {}
    if h.get("hostname") or h.get("url"):
        out.append("HTTP %s %s%s" % (h.get("http_method") or "", h.get("hostname") or "", (h.get("url") or "")[:200]))
    if h.get("http_user_agent"):
        out.append("User-Agent %s" % h["http_user_agent"][:120])
    t = ev.get("tls") or {}
    if t.get("sni"):
        out.append("TLS name %s" % t["sni"])
    d = ev.get("dns") or {}
    qs = d.get("queries") or d.get("query") or []
    if isinstance(qs, dict):
        qs = [qs]
    names = [q.get("rrname") for q in qs if isinstance(q, dict) and q.get("rrname")]
    if d.get("rrname"):
        names.append(d["rrname"])
    if names:
        out.append("DNS name %s" % ", ".join(sorted(set(names))[:3]))
    return out


def scan(pcap: str, out: str) -> dict:
    if not os.path.exists(RULES):
        return {"error": "no Suricata rules available yet", "alerts": []}
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out, exist_ok=True)
    cmd = ["suricata", "-r", pcap, "-l", out, "-S", RULES, "-k", "none",
           "--set", "outputs.1.eve-log.enabled=yes"]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=1800)
    alerts = []
    eve = os.path.join(out, "eve.json")
    if os.path.exists(eve):
        with open(eve, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("event_type") != "alert":
                    continue
                a = ev.get("alert", {})
                alerts.append({
                    "timestamp": ev.get("timestamp"),
                    "src_ip": ev.get("src_ip"), "src_port": ev.get("src_port"),
                    "dest_ip": ev.get("dest_ip"), "dest_port": ev.get("dest_port"),
                    "proto": ev.get("proto"), "app_proto": ev.get("app_proto"),
                    "signature": a.get("signature"), "signature_id": a.get("signature_id"),
                    "category": a.get("category"), "severity": a.get("severity"),
                    "matched": matched(ev),
                })
    result = {"alerts": alerts, "exit_code": proc.returncode}
    if proc.returncode != 0:
        result["error"] = proc.stdout[-2000:]
    return result


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path != "/health":
            return self._send(404, {"error": "not found"})
        info = {"ok": True, "rules_file": RULES, "rules_present": os.path.exists(RULES)}
        if info["rules_present"]:
            info["rules_updated_UTC"] = utc(os.path.getmtime(RULES))
        self._send(200, info)

    def do_POST(self):  # noqa: N802
        if self.path != "/scan":
            return self._send(404, {"error": "not found"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
            pcap, out = body["pcap"], body["out"]
            if not (isinstance(pcap, str) and isinstance(out, str)):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"error": "expected JSON {pcap, out}"})
        if not (strictly_under(pcap, "captures") and strictly_under(out, "work")) or not os.path.isfile(pcap):
            return self._send(400, {"error": "pcap must be under /data/captures and out under /data/work"})
        with SCAN_LOCK:
            try:
                self._send(200, scan(pcap, out))
            except Exception as exc:
                self._send(500, {"error": str(exc), "alerts": []})

    def log_message(self, fmt, *args):
        log("http " + fmt % args)


if __name__ == "__main__":
    threading.Thread(target=refresher, daemon=True).start()
    log(f"scan service on 127.0.0.1:{PORT}")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
