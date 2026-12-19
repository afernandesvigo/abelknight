"""AbelKnight classifier.

Usage:
  python3 -m abelknight <run_dir>          short verdict
  python3 -m abelknight <run_dir> --json   every rule with its counts

<run_dir> must contain registro/peticiones.jsonl and registro/servidos.jsonl, the two logs the honeypot writes.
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
    s, r, x = summary(d)
    out = {"summary": s, "rules": r, "report": x} if "--json" in argv else s
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
