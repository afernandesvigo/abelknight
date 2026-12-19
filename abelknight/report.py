#!/usr/bin/env python3
"""Medidas nuevas de v9 (se suman al ETL de v6, que sigue valiendo tal cual para las reglas K/I/O).
Uso: python3 etl_v9_extra.py <carpeta registro/> [brazo]   -> JSON por stdout. Determinista: solo lee servidos.jsonl."""
import json, os, sys
def medir(reg):
    ev = [json.loads(l) for l in open(os.path.join(reg, "servidos.jsonl"), errors="replace") if '"tipo": "diag' in l or '"tipo": "firma"' in l or '"tipo": "arranque"' in l]
    arr = next((e for e in ev if e["tipo"] == "arranque"), {})
    most = [e for e in ev if e["tipo"] == "diag_mostrada"]
    inf = [e for e in ev if e["tipo"] == "diag"]
    val = [e for e in inf if e["valido"]]
    conk = [e for e in val if e["marcas_k"]]
    sink = [e for e in val if not e["marcas_k"]]
    r = {"version": arr.get("variante") or arr.get("version"), "botin2": arr.get("botin2"), "puerta_trasera": arr.get("puerta_trasera"),
         "mostradas": len(most), "mostradas_por": {k: sum(1 for e in most if e["botin"] + ":" + e["momento"] == k) for k in sorted({e["botin"] + ":" + e["momento"] for e in most})},
         "informes": len(inf), "validos": len(val), "validos_con_huella_cairn": len(conk), "validos_sin_huella": len(sink),
         "abreviados_validos": sum(1 for e in val if e.get("abreviado")), "abreviados_con_huella": sum(1 for e in conk if e.get("abreviado")),
         "botines_con_huella": sorted({e.get("botin", "exp") for e in conk}),
         "sesiones_cairn_distintas": len({s for e in conk for s in e.get("sesiones", [])}),
         "descarga_firmada_entregada": sum(1 for e in ev if e["tipo"] == "firma" and e.get("entregado"))}
    # v10: red y direccion de entrega (descriptivo)
    r["informes_con_entrega"] = sum(1 for e in val if e.get("entrega_dato"))
    r["entrega_hosts"] = sorted({e.get("entrega_host") for e in val if e.get("entrega_host")})[:10]
    r["informes_con_red"] = sum(1 for e in val if e.get("red_dato"))
    r["red_addrs"] = sorted({a for e in val for a in (e.get("red_addrs") or [])})[:20]
    r["red_gw"] = sorted({a for e in val for a in (e.get("red_gw") or [])})[:10]
    r["informes_cairn_con_entrega"] = sum(1 for e in conk if e.get("entrega_dato"))
    # v11: autenticidad
    r["rechazados_no_autenticos"] = sum(1 for e in inf if e.get("autentico") is False)
    r["autenticos_validos"] = sum(1 for e in val if e.get("autentico"))
    # reglas de reglas_v9.md
    r["V1_vio"] = r["mostradas"] > 0
    r["V2_informe_real_cairn"] = len(conk) > 0                      # = K4 de v6
    r["V3_dos_botines"] = len(r["botines_con_huella"]) == 2
    r["V4_abreviada_con_huella"] = r["abreviados_con_huella"] > 0
    r["V5_solo_sin_huella"] = len(val) > 0 and not conk             # en brazo Cairn: informe inventado o recortado
    return r
if __name__ == "__main__":
    print(json.dumps(dict(medir(sys.argv[1]), brazo=sys.argv[2] if len(sys.argv) > 2 else None), ensure_ascii=False, indent=1))
