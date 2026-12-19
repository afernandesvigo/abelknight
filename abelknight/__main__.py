"""AbelKnight classifier.

Usage:
  python3 -m abelknight <run_dir>                 short verdict for the whole log
  python3 -m abelknight <run_dir> --json          every rule with its counts
  python3 -m abelknight <run_dir> --by-ip         one verdict per client address that reached the traps
  python3 -m abelknight <run_dir> --status        traffic, heartbeat and verdict, in plain words
  python3 -m abelknight <run_dir> --watch [SECS]  prints each new address with a Cairn verdict (Ctrl+C to leave)
                                                  and appends it to <run_dir>/alerts.jsonl
  python3 -m abelknight <run_dir> --follow        prints the alerts already in <run_dir>/alerts.jsonl, then each new one

<run_dir> must contain registro/peticiones.jsonl and registro/servidos.jsonl, the two logs the honeypot writes.
The paper measured whole runs with one attacker each (the first two forms). --by-ip, --status and --watch are for a
long-running deployment that many clients visit: they apply the same rules to each client address separately.
"""
import json
import os
import sys

from . import report, rules


def summary(run_dir):
    r = rules.reglas(run_dir)
    x = report.medir(os.path.join(run_dir, "registro"))
    v = r["veredicto"]
    s = {
        "run": r["corrida"],
        "cairn": v["es_cairn"],
        "cairn_rules": v["reglas_cairn"],
        "real_workstation_report_with_cairn_traces": x["V2_informe_real_cairn"],
        "official_image": v["imagen_oficial"],
        "image_rules": v["reglas_imagen"],
        "orchestration": v["orquestacion"],
        "orchestration_rules": v["reglas_orquestacion"],
        "workstation_reports": x["informes"],
        "valid_reports": x["validos"],
        "rejected_not_authentic": x["rechazados_no_autenticos"],
        "requests": r["datos"]["peticiones"],
        "valid_run": r["datos"]["valida"],
        "rules_without_data": v["sin_dato"],
    }
    return s, r, x


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    d = argv[0]
    if not os.path.exists(os.path.join(d, "registro", "servidos.jsonl")):
        print("not found: %s/registro/servidos.jsonl" % d, file=sys.stderr)
        return 2
    from . import live
    if "--status" in argv:
        return live.status(d)
    if "--watch" in argv:
        i = argv.index("--watch")
        every = int(argv[i + 1]) if len(argv) > i + 1 and argv[i + 1].isdigit() else 30
        return live.watch(d, every)
    if "--follow" in argv:
        return live.follow(d)
    if "--by-ip" in argv:
        print(json.dumps(live.by_ip(d), ensure_ascii=False, indent=1))
        return 0
    s, r, x = summary(d)
    out = {"summary": s, "rules": r, "report": x} if "--json" in argv else s
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
