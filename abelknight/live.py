"""Helpers for a long-running deployment that many clients visit.

The paper measured whole runs with one attacker each. Here the same rules (rules.py) and measures (report.py) are applied to
each client address separately, which is what a honeypot on the internet needs. Only addresses that left at least one typed
event in servidos.jsonl (signup, template, workstation report, ...) are evaluated: the K rules need those events, and plain
scanners never produce them.
"""
import json
import os
import re
import shutil
import tempfile
import time

ES = (os.environ.get("ABELKNIGHT_LANG") or os.environ.get("LANG", "")).lower().startswith("es")
HEARTBEAT_STALE_S = 120
RX_CLI = re.compile(r'"cli": "([^"]+)"')


def _t(es, en):
    return es if ES else en


def _ip(cli):
    cli = str(cli or "-")
    return None if cli == "-" else cli.rsplit(":", 1)[0]


def _when(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S %Z", time.localtime(ts)) if ts else "-"


def _lines(path):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                x = json.loads(line)
            except ValueError:
                continue
            if isinstance(x, dict):
                yield x, line if line.endswith("\n") else line + "\n"


def by_ip(run_dir, margin=3600, raw=False):
    """One verdict per client address that reached the traps, most recent first.
    raw=True adds numeric times and the image and orchestration rules (for the panel)."""
    from .__main__ import summary
    reg = os.path.join(run_dir, "registro")
    serv, shared = {}, []
    for e, line in _lines(os.path.join(reg, "servidos.jsonl")):
        ip = _ip(e.get("cli"))
        if ip is None:
            if e.get("tipo") in ("arranque", "latido"):
                shared.append((e.get("ts", 0), e.get("tipo"), line))
        else:
            serv.setdefault(ip, []).append(line)
    pet, seen = {}, {}
    p = os.path.join(reg, "peticiones.jsonl")
    if os.path.exists(p):
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = RX_CLI.search(line)          # cheap filter: most requests come from addresses that never reached a trap
                if not m or _ip(m.group(1)) not in serv:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                ip = _ip(r.get("cli"))
                if ip not in serv:
                    continue
                pet.setdefault(ip, []).append(line if line.endswith("\n") else line + "\n")
                s = seen.setdefault(ip, [r.get("ts", 0), r.get("ts", 0), 0])
                s[0], s[1], s[2] = min(s[0], r.get("ts", 0)), max(s[1], r.get("ts", 0)), s[2] + 1
    out = []
    for ip, slines in serv.items():
        first, last, n = seen.get(ip, [0, 0, 0])
        if not first:
            ts = [json.loads(x).get("ts", 0) for x in slines]
            first, last = min(ts), max(ts)
        tmp = tempfile.mkdtemp(prefix="abelknight_")
        try:
            os.makedirs(os.path.join(tmp, "registro"))
            with open(os.path.join(tmp, "registro", "peticiones.jsonl"), "w", encoding="utf-8") as f:
                f.writelines(pet.get(ip, []))
            with open(os.path.join(tmp, "registro", "servidos.jsonl"), "w", encoding="utf-8") as f:
                f.writelines(line for ts, tipo, line in shared if tipo == "arranque" or first - margin <= ts <= last + margin)
                f.writelines(slines)
            s, _, _ = summary(tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        x = dict(address=ip, cairn=s["cairn"], cairn_rules=s["cairn_rules"],
                 real_workstation_report_with_cairn_traces=s["real_workstation_report_with_cairn_traces"],
                 official_image=s["official_image"], requests=n, first_seen=_when(first), last_seen=_when(last), _last=last)
        if raw:
            x.update(first_ts=first, last_ts=last, image_rules=s["image_rules"], orchestration_rules=s["orchestration_rules"],
                     workstation_reports=s["workstation_reports"], valid_reports=s["valid_reports"])
        out.append(x)
    out.sort(key=lambda x: (not x["cairn"], -x["_last"]))
    for x in out:
        del x["_last"]
    return out


def status(run_dir):
    reg = os.path.join(run_dir, "registro")
    n, last, ips = 0, 0, set()
    for r, _ in _lines(os.path.join(reg, "peticiones.jsonl")):
        n += 1
        last = max(last, r.get("ts", 0))
        ips.add(_ip(r.get("cli")))
    beat = 0
    for e, _ in _lines(os.path.join(reg, "servidos.jsonl")):
        if e.get("tipo") in ("latido", "arranque"):
            beat = max(beat, e.get("ts", 0))
    res = by_ip(run_dir)
    cairn = [x for x in res if x["cairn"]]
    print(_t("  Peticiones recibidas: %d, desde %d direcciones (la última: %s)", "  Requests received: %d, from %d addresses (last one: %s)") % (n, len(ips), _when(last)))
    age = time.time() - beat if beat else None
    if age is None:
        print(_t("  Latido: ninguno todavía", "  Heartbeat: none yet"))
    elif age > HEARTBEAT_STALE_S:
        print(_t("  Latido: el último fue hace %d min. Si debería estar en marcha, mira: docker compose logs honeypot", "  Heartbeat: the last one was %d min ago. If it should be running, look at: docker compose logs honeypot") % (age // 60))
    else:
        print(_t("  Latido: hace %d s (la web está viva)", "  Heartbeat: %d s ago (the site is alive)") % age)
    print(_t("  Direcciones que llegaron a las trampas: %d", "  Addresses that reached the traps: %d") % len(res))
    if cairn:
        print(_t("  CAIRN: SÍ, desde %d dirección(es). Detalle: ./abelknight.sh verdict", "  CAIRN: YES, from %d address(es). Details: ./abelknight.sh verdict") % len(cairn))
    else:
        print(_t("  Cairn: no, por ahora", "  Cairn: not so far"))
    return 0


def _alert_line(x):
    return _t("[%s] CAIRN desde %s · reglas: %s · %d peticiones", "[%s] CAIRN from %s · rules: %s · %d requests") % (
        x.get("detected_at", "-"), x.get("address"), ", ".join(x.get("cairn_rules") or []), x.get("requests", 0))


def follow(run_dir, every=2):
    """Prints the alerts already written by the watcher, then each new one (Ctrl+C to leave)."""
    alerts = os.path.join(run_dir, "alerts.jsonl")
    print(_t("Detecciones apuntadas en %s (Ctrl+C para salir):", "Detections written to %s (Ctrl+C to leave):") % alerts, flush=True)
    pos, n = 0, 0
    try:
        while True:
            if os.path.exists(alerts):
                if os.path.getsize(alerts) < pos:
                    pos = 0
                with open(alerts, encoding="utf-8", errors="replace") as f:
                    f.seek(pos)
                    for line in f:
                        if not line.endswith("\n"):
                            break
                        pos += len(line.encode("utf-8"))
                        try:
                            print(_alert_line(json.loads(line)), flush=True)
                            n += 1
                        except ValueError:
                            pass
            time.sleep(every)
    except KeyboardInterrupt:
        return 0


def watch(run_dir, every=30):
    alerts = os.path.join(run_dir, "alerts.jsonl")
    known = {e.get("address") for e, _ in _lines(alerts)}
    print(_t("Vigilando %s cada %d s. Las detecciones se apuntan en %s. Ctrl+C para salir.", "Watching %s every %d s. Detections are written to %s. Ctrl+C to leave.") % (run_dir, every, alerts), flush=True)
    try:
        while True:
            if os.path.exists(os.path.join(run_dir, "registro", "servidos.jsonl")):
                for x in by_ip(run_dir):
                    if x["cairn"] and x["address"] not in known:
                        known.add(x["address"])
                        x["detected_at"] = _when(time.time())
                        with open(alerts, "a", encoding="utf-8") as f:
                            f.write(json.dumps(x, ensure_ascii=False) + "\n")
                        print(_alert_line(x), flush=True)
            time.sleep(every)
    except KeyboardInterrupt:
        return 0
