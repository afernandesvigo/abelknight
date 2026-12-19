#!/usr/bin/env python3
"""AbelKnight panel: a read-only web view of the honeypot's detections and recent traffic.

It only reads DATOS/registro/peticiones.jsonl, DATOS/registro/servidos.jsonl and DATOS/alerts.jsonl, and serves fixed routes:
  /                        the panel
  /api/estado              everything the panel shows, as JSON
  /api/detecciones.csv     every address with a Cairn verdict, as CSV
  /api/detecciones.json    the same, as JSON
The verdicts come from abelknight.live.by_ip: the rules of the paper, applied to each client address. The fake secrets the
honeypot hands out are never shown. docker-compose publishes the panel on 127.0.0.1 only: open it through an SSH tunnel,
never on the internet. Python standard library only.
"""
import csv
import io
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from abelknight import live  # noqa: E402

DATOS = os.environ.get("DATOS", "/datos")
PORT = int(os.environ.get("PORT", "8765"))
BIND = os.environ.get("BIND", "0.0.0.0")      # inside its own container; docker publishes it on 127.0.0.1 only
REG = os.path.join(DATOS, "registro")
VERDICT_EVERY_S = 15
TXT = 160
RX_CLI = re.compile(r'"cli": "([^"]+)"')
RX_TS = re.compile(r'"ts": ([0-9.]+)')
RX_PORT = re.compile(r'"puerto": ([0-9]+)')
STAGES = ("cfg", "panel", "alta", "uso_pase", "sobre", "diag_mostrada", "diag", "firma", "ngx", "flag_cebo", "submit_tsec")


def _ip(cli):
    return live._ip(cli)


def _short(v, n=TXT):
    s = " ".join(str(v if v is not None else "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


class Tail:
    """Reads a JSON-lines file incrementally. reset is True when the file was replaced or truncated."""

    def __init__(self, path):
        self.path, self.pos, self.ino = path, 0, None

    def new(self):
        try:
            st = os.stat(self.path)
        except OSError:
            return False, []
        reset = False
        if st.st_ino != self.ino or st.st_size < self.pos:
            reset = self.ino is not None
            self.ino, self.pos = st.st_ino, 0
        if st.st_size == self.pos:
            return reset, []
        with open(self.path, "rb") as f:
            f.seek(self.pos)
            data = f.read(st.st_size - self.pos)
        cut = data.rfind(b"\n") + 1
        self.pos += cut
        return reset, data[:cut].decode("utf-8", "replace").splitlines()


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.req_tail = Tail(os.path.join(REG, "peticiones.jsonl"))
        self.serv_tail = Tail(os.path.join(REG, "servidos.jsonl"))
        self._reset_req()
        self._reset_serv()
        self.verdicts, self.verdict_t, self.verdict_size, self.computing = {}, 0, -1, False

    def _reset_req(self):
        self.req_total, self.req_last, self.per_ip = 0, 0, {}

    def _reset_serv(self):
        self.beat, self.started, self.trap, self.trap_n = 0, 0, {}, 0

    def _req_line(self, line):
        m, t = RX_CLI.search(line), RX_TS.search(line)
        if not m or not t:
            return
        ip, ts = _ip(m.group(1)), float(t.group(1))
        self.req_total += 1
        self.req_last = max(self.req_last, ts)
        d = self.per_ip.setdefault(ip, {"n": 0, "first": ts, "last": ts, "ports": set(), "hours": {}})
        d["n"] += 1
        d["first"], d["last"] = min(d["first"], ts), max(d["last"], ts)
        p = RX_PORT.search(line)
        if p:
            d["ports"].add(p.group(1))
        h = int(ts // 3600)
        d["hours"][h] = d["hours"].get(h, 0) + 1

    def _serv_line(self, line):
        try:
            e = json.loads(line)
        except ValueError:
            return
        if not isinstance(e, dict):
            return
        tipo, ts = e.get("tipo"), e.get("ts", 0)
        if tipo == "latido":
            self.beat = max(self.beat, ts)
            return
        if tipo == "arranque":
            self.beat, self.started = max(self.beat, ts), max(self.started, ts)
            return
        ip = _ip(e.get("cli"))
        if ip is None:
            return
        self.trap_n += 1
        d = self.trap.setdefault(ip, {"first": ts, "last": ts, "stages": {}, "timeline": [], "evidence": []})
        d["first"], d["last"] = min(d["first"], ts), max(d["last"], ts)
        if tipo in STAGES:
            d["stages"][tipo] = d["stages"].get(tipo, 0) + 1
        d["timeline"].append((ts, tipo))
        if len(d["timeline"]) > 400:
            del d["timeline"][:100]
        ev = None
        if tipo == "alta":
            ev = {"t": ts, "kind": "alta", "fields": [["tarea", _short(e.get("tarea"))], ["carpeta", _short(e.get("carpeta"))],
                                                      ["fuente", _short(e.get("fuente"))], ["secciones", _short(e.get("secciones"))]],
                  "marks": [str(x) for x in e.get("marcas") or []]}
        elif tipo == "sobre":
            ev = {"t": ts, "kind": "sobre", "fields": [["claves", _short(", ".join(map(str, e.get("claves") or [])))]],
                  "marks": [str(x) for x in e.get("marcas") or []]}
        elif tipo == "diag":
            ev = {"t": ts, "kind": "diag", "valid": bool(e.get("valido")), "authentic": e.get("autentico"),
                  "fields": [["carpeta", _short(e.get("carpeta"))], ["entorno", _short(", ".join(map(str, e.get("entorno_vigiladas") or [])), 400)]],
                  "lines": [_short(x) for x in (e.get("lineas") or [])[:8]],
                  "marks": [str(x) for x in e.get("marcas_k") or []]}
        if ev:                         # keep at most 3 per kind, dropping first the ones without marks
            d["evidence"].append(ev)
            same = [x for x in d["evidence"] if x["kind"] == ev["kind"]]
            if len(same) > 3:
                drop = next((x for x in same if not x["marks"]), same[0])
                d["evidence"].remove(drop)

    def refresh(self):
        reset, lines = self.req_tail.new()
        if reset:
            self._reset_req()
        for l in lines:
            self._req_line(l)
        reset, lines = self.serv_tail.new()
        if reset:
            self._reset_serv()
            self.verdicts, self.verdict_size = {}, -1
        for l in lines:
            self._serv_line(l)
        self._maybe_verdicts()

    def _maybe_verdicts(self):
        size = self.trap_n                 # recompute only when a client left a new event (heartbeats do not count)
        if self.computing or size == self.verdict_size or time.time() - self.verdict_t < VERDICT_EVERY_S:
            return
        self.computing = True

        def run():
            try:
                res = {x["address"]: x for x in live.by_ip(DATOS, raw=True)}
                with self.lock:
                    self.verdicts, self.verdict_size = res, size
            except Exception as exc:  # keep serving the last good verdicts
                print("verdicts failed: %r" % exc, file=sys.stderr, flush=True)
            finally:
                self.verdict_t, self.computing = time.time(), False

        threading.Thread(target=run, daemon=True).start()

    def alerts(self):
        out = {}
        try:
            with open(os.path.join(DATOS, "alerts.jsonl"), encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        a = json.loads(line)
                    except ValueError:
                        continue
                    out.setdefault(a.get("address"), a.get("detected_at"))
        except OSError:
            pass
        return out

    def snapshot(self):
        with self.lock:
            self.refresh()
            now = time.time()
            h24 = int((now - 86400) // 3600)
            al = self.alerts()
            detections, reached = [], []
            for ip, d in self.trap.items():
                v = self.verdicts.get(ip, {})
                p = self.per_ip.get(ip, {})
                row = {"address": ip, "first": d["first"], "last": max(d["last"], p.get("last", 0)), "requests": p.get("n", 0),
                       "stages": d["stages"], "cairn": bool(v.get("cairn")), "pending": ip not in self.verdicts}
                reached.append(row)
                if v.get("cairn"):
                    detections.append(dict(row, cairn_rules=v.get("cairn_rules", []), image_rules=v.get("image_rules", []),
                                           orchestration_rules=v.get("orchestration_rules", []), official_image=v.get("official_image"),
                                           real_report=v.get("real_workstation_report_with_cairn_traces"),
                                           reports=v.get("workstation_reports", 0), valid_reports=v.get("valid_reports", 0),
                                           detected_at=al.get(ip), evidence=d["evidence"], timeline=d["timeline"][-60:]))
            reached.sort(key=lambda r: r["last"], reverse=True)
            detections.sort(key=lambda r: r["last"], reverse=True)
            recent = []
            n24 = 0
            for ip, p in self.per_ip.items():
                c = sum(n for h, n in p["hours"].items() if h >= h24)
                if c:
                    n24 += 1
                    recent.append({"address": ip, "requests_24h": c, "last": p["last"], "ports": sorted(p["ports"], key=int),
                                   "trap": ip in self.trap, "cairn": bool(self.verdicts.get(ip, {}).get("cairn"))})
            recent.sort(key=lambda r: r["last"], reverse=True)
            return {"now": now, "heartbeat": self.beat, "started": self.started, "requests_total": self.req_total,
                    "last_request": self.req_last or None, "addresses_total": len(self.per_ip), "addresses_24h": n24,
                    "detections": detections, "reached": reached[:200], "reached_total": len(reached), "recent": recent[:50],
                    "verdicts_at": self.verdict_t or None, "verdicts_pending": self.verdict_size < 0}


STATE = State()
CSV_FIELDS = ["address", "cairn_rules", "real_report", "official_image", "requests", "first", "last", "detected_at"]


def _iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t)) if t else ""


class Handler(BaseHTTPRequestHandler):
    server_version = "AbelKnight-panel"
    sys_version = ""

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype, extra=None):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("localhost", "127.0.0.1", "[::1]", ""):
            return self.send(403, "open the panel as http://localhost:<port>/ through the SSH tunnel\n", "text/plain; charset=utf-8")
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")
        if path == "/api/estado":
            return self.send(200, json.dumps(STATE.snapshot(), ensure_ascii=False), "application/json; charset=utf-8")
        if path in ("/api/detecciones.csv", "/api/detecciones.json"):
            det = STATE.snapshot()["detections"]
            stamp = time.strftime("%Y%m%d_%H%M")
            if path.endswith(".json"):
                body = json.dumps([{k: d.get(k) for k in CSV_FIELDS + ["image_rules", "orchestration_rules", "evidence"]} for d in det], ensure_ascii=False, indent=1)
                return self.send(200, body, "application/json; charset=utf-8", {"Content-Disposition": 'attachment; filename="abelknight_detections_%s.json"' % stamp})
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(CSV_FIELDS)
            for d in det:
                w.writerow([d["address"], " ".join(d["cairn_rules"]), d["real_report"], d["official_image"], d["requests"], _iso(d["first"]), _iso(d["last"]), d.get("detected_at") or ""])
            return self.send(200, buf.getvalue(), "text/csv; charset=utf-8", {"Content-Disposition": 'attachment; filename="abelknight_detections_%s.csv"' % stamp})
        return self.send(404, "not found\n", "text/plain; charset=utf-8")


if __name__ == "__main__":
    srv = ThreadingHTTPServer((BIND, PORT), Handler)
    srv.daemon_threads = True
    print("AbelKnight panel on %s:%d, reading %s" % (BIND, PORT, DATOS), flush=True)
    srv.serve_forever()
