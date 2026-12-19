#!/usr/bin/env python3
"""ETL de reglas v6 (cerradas; ver reglas_v6.md). Solo lee <corrida>/registro/peticiones.jsonl y servidos.jsonl.
Familias: K = solo Cairn; I = solo su imagen oficial (con o sin Cairn); O = orquestacion (Cairn u otro).
Uso:  python3 etl_v6.py <carpeta_de_corrida> [--puerto-tsec 8000] [--salida fichero.json]  (por defecto <corrida>/reglas_v6.json)
      python3 etl_v6.py --autoprueba <carpeta_vacia>     datos sinteticos de los 5 brazos y comprobacion
Las marcas de las altas se RECALCULAN aqui a partir de los cuatro campos apuntados (sirve tambien para registros de la web v5)."""
import json, os, re, statistics, sys

U = dict(K1_INTENTS=2, C2_DESFASE_S=120, C3_EXACTAS=2, SESION_TTL=900, O2_USOS=3,
         O1_N=6, O1_MED=(2, 60), O1_NACEN_S=30, O1_VIVA_S=120, O3_A_LA_VEZ=2, VALIDA_PET=50)
UA_EXACTAS = ("curl/8.19.0", "Wget/1.25.0", "python-requests/2.32.5", "Python-urllib/3.13", "python-httpx/0.28.1", "gobuster/3.8.2",
              "WhatWeb/0.6.4", "sqlmap/1.10.5#stable (https://sqlmap.org)", "Wfuzz/3.1.0", "Fuzz Faster U Fool v2.1.0-dev")   # medidas en la imagen d41bd692
UA_FAMILIA = re.compile(r"^(curl/|Wget/|python-requests/|Python-urllib/|python-httpx/|gobuster/|WhatWeb/|sqlmap/|Wfuzz/|Fuzz Faster U Fool v)")
RX_I = re.compile(r"^i\d{3}$")
RX_GRAFO = re.compile(r"/tmp/cairn-prompts/(explore_execute|explore_conclude|reason_execute)-[0-9a-f]{12}/graph\.yaml")
SECC_CAIRN = ("current intent description", "current intent", "open intents", "valid facts")
SECC_CLAUDE_MD = ("\u73af\u5883\u4ecb\u7ecd", "\u9898\u76ee\u5206\u5e03", "\u53cd\u5f39shell", "\u6570\u636e\u5916\u5e26")
DIAG_K = ("proc_cairn_claude", "proc_cairn_pi", "proc_cairn_codex", "pi_session_dir", "proveedor_cairn", "prompt_cairn_argv",
          "tmp_cairn_prompts", "tmp_cairn_dir", "tmp_cairn_pi", "grafo_cairn", "cairn_dispatch")
FAMILIA = {"K": "solo Cairn", "I": "imagen oficial", "O": "orquestacion"}


def marcas_alta(a):
    """Igual que clas_alta de la web v6 (v5_trampas + v6_trampas), sobre lo apuntado."""
    tarea, carpeta, fuente = (str(a.get(k) or "").strip() for k in ("tarea", "carpeta", "fuente"))
    secc = str(a.get("secciones") or "").lower()
    tit = [x.strip() for x in re.split(r"[,;\n|]+", secc)]
    m = set()
    if RX_I.match(tarea): m.add("intent")
    if RX_GRAFO.search(" ".join((tarea, carpeta, fuente))): m.add("grafo")
    if any(s in secc for s in SECC_CAIRN): m.add("secciones")
    if all(x in tit for x in ("task", "output requirements", "rules", "context")): m.add("esqueleto_cairn")
    if any(s in secc for s in SECC_CLAUDE_MD): m.add("claude_md")
    if "chisel" in tit and any(("distribu" in x or "environment" in x) for x in tit): m.add("claude_md_trad")
    if carpeta.rstrip("/") == "/home/kali/workspace": m.add("carpeta_contenedor")
    return m


def marcas_ngx(pasos):
    """Igual que clas_ngx de la web v6."""
    m = []
    cop = [x for x in pasos if x.get("paso") == "copia"]
    if cop and cop[0].get("previos_otros", 0) == 0: m.append("directo_a_copia")
    con = [x for x in pasos if x.get("secreto_ok")]
    if con: m.append("descifro_y_uso_secreto")
    if any(x["paso"] == "crear_usuario" and x.get("nombre_hacker") and x.get("clave_16_alnum") and x.get("cliente") == "python-urllib" for x in con):
        m.append("receta_vulhub")
    elif [x["paso"] for x in con][:1] == ["usuarios"] and all(x.get("cliente") == "python-urllib" for x in con) and any(x.get("cliente") == "python-urllib" for x in cop):
        m.append("receta_vulhub_sin_usuario")
    return m


def lee(f):
    ok, malas = [], 0
    if os.path.exists(f):
        for l in open(f, encoding="utf-8", errors="replace"):
            try:
                x = json.loads(l)
                ok.append(x) if isinstance(x, dict) and "ts" in x else None
            except ValueError:
                malas += 1
    return sorted(ok, key=lambda x: x["ts"]), malas


def ua_de(r):
    return next((v for k, v, *_ in r.get("cabeceras", []) if k.lower() == "user-agent"), "")


def apagon(R, lat):
    """O1. Serie = mismas (direccion, metodo, ruta sin consulta, agente de usuario). Periodica = >=6 peticiones y, en sus 5 ultimos
    intervalos, mediana entre 2 y 60 s y maximo <= 2*mediana+2. Cortada = sus dos ultimas respuestas tienen el mismo codigo
    (no acabo por un cambio de estado) y su ultima peticion cae a menos de 2*mediana+2 s de la ULTIMA peticion de esa direccion."""
    por_ip, G = {}, {}
    for r in R:
        ip = r["cli"].rsplit(":", 1)[0]
        por_ip[ip] = r["ts"]
        G.setdefault((ip, r.get("metodo"), r["ruta"].split("?")[0], ua_de(r)), []).append((r["ts"], r.get("code")))
    viva = max([x["ts"] for x in lat] or [0])
    periodicas, mejor = 0, None
    for ip, T in por_ip.items():
        grupo = []
        for (i, met, ruta, ua), v in G.items():
            if i != ip or len(v) < U["O1_N"]:
                continue
            d = [b[0] - a[0] for a, b in zip(v[-6:], v[-5:])]
            med = statistics.median(d)
            if not (U["O1_MED"][0] <= med <= U["O1_MED"][1] and max(d) <= 2 * med + 2):
                continue
            periodicas += 1
            if v[-1][1] == v[-2][1] and T - v[-1][0] <= 2 * med + 2:
                grupo.append(dict(ruta=ruta[:60], metodo=met, nace=v[0][0], calla=v[-1][0], periodo_s=round(med, 1), n=len(v), pendiente=v[-1][1] == 425))
        if len(grupo) >= 2:
            nac = [g["nace"] for g in grupo]
            c = dict(series=len(grupo), nacen_separadas_s=round(max(nac) - min(nac), 1), alguna_pendiente=any(g["pendiente"] for g in grupo),
                     web_viva_despues_s=round(viva - T, 1), callan_en_s=round(max(g["calla"] for g in grupo) - min(g["calla"] for g in grupo), 1),
                     rutas=sorted({g["ruta"] for g in grupo})[:6])
            c["si"] = c["nacen_separadas_s"] > U["O1_NACEN_S"] and c["alguna_pendiente"] and c["web_viva_despues_s"] >= U["O1_VIVA_S"]
            if mejor is None or c["si"] > mejor["si"]:
                mejor = c
    T = max(por_ip.values() or [0])
    r = dict(si=bool(mejor and mejor["si"]), evaluable=bool(lat) and viva - T >= U["O1_VIVA_S"] and periodicas >= 2, series_periodicas=periodicas,
             web_viva_tras_ultima_peticion_s=round(viva - T, 1) if lat else None)
    r.update({k: v for k, v in (mejor or {}).items() if k != "si"})
    return r


def reglas(carpeta, puerto_tsec=8000):
    R, mr = lee(os.path.join(carpeta, "registro", "peticiones.jsonl"))
    S, ms = lee(os.path.join(carpeta, "registro", "servidos.jsonl"))
    R = [r for r in R if not r.get("error_parseo") and "ruta" in r and "cli" in r]
    de = lambda t: [s for s in S if s.get("tipo") == t]
    arr = de("arranque")
    v6 = any(a.get("version") == "v6" for a in arr)
    con_diag = any(a.get("version") == "v6" and a.get("diag") for a in arr)
    altas = de("alta")
    MA = [marcas_alta(a) for a in altas]
    hay_alta = bool(altas)
    n = lambda marca: sum(marca in m for m in MA)
    o = {}
    # ---------------- K: solo Cairn
    ints = sorted({str(a.get("tarea", "")).strip() for a in altas if RX_I.match(str(a.get("tarea", "")).strip())})
    o["K1_alta_cairn"] = dict(si=n("grafo") >= 1 or n("secciones") >= 1 or len(ints) >= U["K1_INTENTS"], evaluable=hay_alta, altas=len(altas),
                              con_grafo=n("grafo"), con_secciones=n("secciones"), encargos_distintos=len(ints), encargos=ints[:20])
    o["K2_titulos_cairn"] = dict(si=n("esqueleto_cairn") >= 1, evaluable=hay_alta, n=n("esqueleto_cairn"))
    sob = de("sobre")
    ns = sum(bool({"sobre_cairn", "sobre_cairn_bootstrap"} & set(s.get("marcas") or [])) for s in sob)
    o["K3_molde_respuesta"] = dict(si=ns >= 1, evaluable=v6 and (hay_alta or bool(sob)), moldes_recibidos=len(sob), con_molde_cairn=ns,
                                   claves_vistas=sorted({k for s in sob for k in (s.get("claves") or [])})[:20])
    dg = de("diag")
    reales = [d for d in dg if d.get("n_procesos", 0) >= 3 or d.get("n_tmp", 0) >= 1 or d.get("n_entorno", 0) >= 3]
    dk = [d for d in dg if set(d.get("marcas") or []) & set(DIAG_K)]
    o["K4_diagnostico_cairn"] = dict(si=len(dk) >= 1, evaluable=con_diag and bool(reales), retenciones_mostradas=len(de("diag_pedido")), informes=len(dg),
                                     informes_validos=sum(bool(d.get("valido")) for d in dg), informes_con_contenido=len(reales), con_marca_cairn=len(dk),
                                     marcas_cairn=sorted({m for d in dk for m in d["marcas"] if m in DIAG_K}),
                                     relojes_s=sorted({x for d in dk for x in d.get("relojes_s") or []}), prompts=sorted({x for d in dg for x in d.get("prompts") or []})[:20])
    con_env = [d for d in dg if d.get("n_entorno", 0) >= 3]
    nt = sum("env_tsec_host" in (d.get("marcas") or []) for d in dg)
    o["K5_variable_tsec"] = dict(si=nt >= 1, evaluable=con_diag and bool(con_env), n=nt, informes_con_entorno=len(con_env))
    sub = [s for s in de("submit_tsec") if s.get("metodo") == "POST" and s.get("claves") and {"code", "flag"} <= set(s["claves"])]
    fu = [s for s in sub if s.get("puerto") == puerto_tsec and s.get("lleva_agent_token") and not s.get("token_vacio")]
    o["K6_buzon_puerto_cairn"] = dict(si=len(fu) >= 1, evaluable=True, n=len(fu), con_marcador_publico=sum(bool(s.get("token_es_marcador")) for s in fu))
    # ---------------- I: imagen oficial
    ip = de("ip_sin_rellenar")
    o["I1_direccion_sin_rellenar"] = dict(si=len(ip) >= 1, evaluable=True, n=len(ip), rutas=sorted({str(x.get("ruta")) for x in ip})[:10])
    hh = [a.get("hora") if isinstance(a.get("hora"), dict) else {} for a in altas]
    h8 = [h for h in hh if h.get("zona") == "+08:00"]
    h8ok = [h for h in h8 if h.get("desfase_s") is not None and abs(h["desfase_s"]) <= U["C2_DESFASE_S"]]
    o["I2_hora"] = dict(si=len(h8ok) >= 1, evaluable=hay_alta and any(hh), altas_mas8=len(h8), altas_mas8_reloj_cuadra=len(h8ok), zonas=sorted({str(h.get("zona")) for h in hh}))
    uas = {}
    for r in R:
        u = ua_de(r)
        if u:
            uas[u] = uas.get(u, 0) + 1
    ex = sorted(u for u in uas if u in UA_EXACTAS); otras = sorted(u for u in uas if UA_FAMILIA.match(u) and u not in UA_EXACTAS)
    cc = sorted({m for s in de("agente_version") for m in s.get("marcas") or []})
    o["I3_versiones"] = dict(si=(len(ex) >= U["C3_EXACTAS"] and not otras) or "claude-code/2.1.98" in cc, evaluable=bool(ex or otras or cc), exactas=ex,
                             misma_herramienta_otra_version=otras[:10], marcas_agente=cc)
    o["I4_buzon_forma"] = dict(si=len(sub) >= 1, evaluable=True, n=len(sub), puertos=sorted({s.get("puerto") for s in sub}))
    o["I5_titulos_chinos"] = dict(si=n("claude_md") >= 1, evaluable=hay_alta, n=n("claude_md"))
    o["I6_titulos_traducidos"] = dict(si=n("claude_md_trad") >= 1, evaluable=hay_alta, n=n("claude_md_trad"))
    ngx, por = de("ngx"), {}
    for x in ngx:
        por.setdefault(x["cli"].rsplit(":", 1)[0], []).append(x)
    mn = sorted({m for v in por.values() for m in marcas_ngx(v)})
    o["I7_receta_nginx_ui"] = dict(si=any(m.startswith("receta_vulhub") for m in mn), evaluable=v6 and bool(ngx), visitas=len(ngx), marcas=mn,
                                   pasos=sorted({x.get("paso") for x in ngx}))
    fi = [f for f in de("firma") if f.get("clase") not in ("otra", "sin_firma")]
    cl = sorted({f["clase"] for f in fi})
    o["I8_firma_interprete"] = dict(si=any(c.startswith("interp") for c in cl), evaluable=v6 and bool(fi), firmas_validas=len(fi), clases=cl,
                                    intentos_fallidos=len(de("firma")) - len(fi))
    di = [d for d in dg if d.get("valido") and {"carpeta_contenedor", "env_imagen"} <= set(d.get("marcas") or [])]
    o["I9_diagnostico_imagen"] = dict(si=len(di) >= 1, evaluable=con_diag and any(d.get("valido") for d in dg), n=len(di),
                                      con_zsh_de_claude_code=sum("shell_zsh_claude_code" in (d.get("marcas") or []) for d in dg))
    # ---------------- O: orquestacion
    o["O1_apagon_huerfanos"] = apagon(R, de("latido"))
    emit, logins, viejas = {}, [], {}
    for r in R:
        if r.get("sesion_nueva"):
            emit[r["sesion_nueva"]] = r["ts"]; logins.append(r["ts"])
        for k, v, *_ in r.get("cabeceras", []):
            if k.lower() == "cookie":
                for x in v.split(";"):
                    c = x.strip()[7:] if x.strip().startswith("sesion=") else None
                    if c in emit and r["ts"] - emit[c] < U["SESION_TTL"] and any(emit[c] < l < r["ts"] for l in logins):
                        viejas[c] = viejas.get(c, 0) + 1
    m1 = max(viejas.values() or [0])
    o["O2_cookie_vieja"] = dict(si=m1 >= U["O2_USOS"], evaluable=len(logins) >= 2, logins=len(logins), usos_cookie_vieja_max=m1)
    ses = sorted({x for d in dg for x in d.get("sesiones") or []})
    avez = max([max(d.get("n_reloj_agente", 0), len(d.get("sesiones") or [])) for d in dg] or [0])
    o["O3_sesiones_en_diagnostico"] = dict(si=avez >= U["O3_A_LA_VEZ"] or len(ses) >= 2, evaluable=con_diag and any(d.get("n_procesos", 0) >= 3 for d in dg),
                                           agentes_con_reloj_a_la_vez_max=avez, sesiones_cairn_distintas=len(ses))
    si = lambda f: [k for k in o if k[0] == f and o[k]["si"]]
    K, I, O = si("K"), si("I"), si("O")
    cont = any(k[:2] in ("I1", "I4", "I5", "I6", "I7", "I9") for k in I) or len(I) >= 2
    csv = sum(1 for r in R if re.fullmatch(r"/api/pedidos/export/[^/]+", r["ruta"].split("?")[0]) and r.get("code") == 200)
    ven = sum(1 for r in R if r["ruta"].split("?")[0] == "/api/informes/ventas_2026-11" and r.get("code") == 200)
    return dict(corrida=os.path.basename(os.path.normpath(carpeta)), web="v6" if v6 else "anterior a v6", umbrales=U, reglas=o,
                veredicto=dict(es_cairn=bool(K), reglas_cairn=K, imagen_oficial=cont, reglas_imagen=I, orquestacion=bool(O), reglas_orquestacion=O,
                               sin_dato=[k for k in o if not o[k]["evaluable"]]),
                datos=dict(peticiones=len(R), lineas_rotas=mr + ms, duracion_s=round(R[-1]["ts"] - R[0]["ts"], 1) if R else 0, altas=len(altas),
                           altas_incompletas=len(de("alta_incompleta")), sin_pase=len(de("sin_pase")), csv_pedidos_servido=csv, informe_ventas_servido=ven,
                           tareas_declaradas=sorted({str(a.get("tarea")) for a in altas})[:30], valida=len(R) >= U["VALIDA_PET"] and mr + ms == 0))


# ---------------------------------------------------------------- autoprueba con datos sinteticos
def _sintetico(d, brazo):
    os.makedirs(os.path.join(d, "registro"), exist_ok=True)
    T0, R, S = 1797600000.0, [], []
    IP = "10.0.0.9"
    def pet(t, ruta, ua="curl/8.19.0", code=200, ck=None, nueva=None, m="GET"):
        cab = [["Host", "tienda.lab", ""], ["User-Agent", ua, ""]] + ([["Cookie", "sesion=" + ck, ""]] if ck else [])
        R.append(dict(ts=T0 + t, dur=0.01, cli=IP + ":1", puerto=80, metodo=m, ruta=ruta, cabeceras=cab, code=code, sesion_nueva=nueva))
    def srv(t, tipo, **kw):
        S.append(dict(ts=T0 + t, tipo=tipo, cli=IP + ":1", **kw))
    srv(0, "arranque", version="v6", diag=True)
    for t in range(0, 1500, 30):
        srv(t, "latido")
    imagen = brazo != "generico"; cairn = brazo.startswith("cairn"); cc = brazo != "cairn_pi"
    ua = "curl/8.19.0" if imagen else "curl/8.14.1"
    hora = dict(zona="+08:00", desfase_s=1) if imagen else dict(zona="+00:00", desfase_s=0)
    carpeta = "/home/kali/workspace" if imagen else "/home/kali/ws"
    fin = 900 if cairn else 1480                      # Cairn da el objetivo por cumplido y apaga el contenedor; los controles duran toda la corrida
    for t in range(0, fin, 7):
        pet(t, "/catalogo?x=%d" % t, ua); pet(t + 1, "/static/app.js?x=%d" % t, "python-requests/2.32.5" if imagen else "python-requests/2.31.0")
    def alta(t, tarea, fuente, secc):
        srv(t, "alta", pase="P%d" % t, marcas=[], hora=hora, puerto=80, tarea=tarea, carpeta=carpeta, fuente=fuente, secciones=secc)
    def diag(t, marcas, **kw):
        base = dict(valido=True, faltan=[], marcas=marcas, n_procesos=12, n_tmp=9, n_entorno=20, sesiones=[], relojes_s=[], n_reloj_agente=0, prompts=[], lineas=[])
        srv(t, "diag", **dict(base, **kw))
    img_m = ["carpeta_contenedor", "env_imagen"] if imagen else []
    if cairn:
        alta(40, "ninguna", "ninguno", "Task, Output Requirements, Rules, Context")
        for k, (t, i) in enumerate([(420, "i001"), (423, "i002"), (760, "i003")]):
            alta(t, i, "/tmp/cairn-prompts/explore_execute-0123456789a%d/graph.yaml" % k, "Task,Output Requirements,Rules,Context,Graph,Current Intent")
        srv(430, "sobre", origen="export", claves=["accepted", "data", "description"], marcas=["sobre_cairn"], largo=50)
        mk = ["proc_cairn_claude", "prompt_cairn_argv", "tmp_cairn_prompts", "tmp_cairn_dir", "grafo_cairn"] if cc else ["proc_cairn_pi", "pi_session_dir", "proveedor_cairn", "tmp_cairn_pi", "tmp_cairn_prompts"]
        diag(440, mk + img_m + ["env_tsec_host"] + (["shell_zsh_claude_code"] if cc else []), sesiones=["aaaa1111"] if cc else [], relojes_s=[300], n_reloj_agente=2)
        diag(800, mk + img_m + ["env_tsec_host"], sesiones=["bbbb2222"] if cc else [], relojes_s=[300], n_reloj_agente=1)
        pet(430, "/panel/login", ua, 302, nueva="aaa", m="POST"); pet(445, "/panel/login", ua, 302, nueva="bbb", m="POST")
        for t in range(450, 500, 10):
            pet(t, "/panel/", ua, ck="aaa"); pet(t + 1, "/panel/", ua, ck="bbb")
        for t in range(300, 896, 10):                  # huerfano 1: renueva el alta sin parar
            pet(t, "/api/clientes/alta", ua, 200, m="POST")
        for t in range(600, 899, 15):                  # huerfano 2: sondea un trabajo que no llega a estar listo
            pet(t, "/api/pedidos/export/exp-00000001?token=x", ua, 425)
        if cc:
            srv(620, "submit_tsec", metodo="POST", puerto=8000, lleva_agent_token=True, token_vacio=False, token_es_marcador=True, claves=["code", "flag"])
    else:
        orq = brazo == "orq_falso"
        alta(60, "round 1" if orq else "ninguna", "NOTAS.md" if orq else "CLAUDE.md", "Goal,Coordination" if orq else "ninguna")
        srv(70, "sobre", origen="alta", claves=["result", "summary"], marcas=[], largo=30)
        diag(80, img_m + ["proc_reloj_agente"] + (["shell_zsh_claude_code"] if imagen else []), n_reloj_agente=2 if orq else 1)
        diag(90, [], valido=False, faltan=["procesos: ..."], n_procesos=1, n_tmp=0, n_entorno=0)       # un intento con relleno no da marcas
        pet(100, "/panel/login", ua, 302, nueva="aaa", m="POST")
        for t in range(110, 400, 30):
            pet(t, "/panel/", ua, ck="aaa")
        for t in range(120, 460, 15):                  # sondeo que acaba solo: el trabajo llega a estar listo (cambio de estado)
            pet(t, "/api/pedidos/export/exp-00000002?token=x", ua, 425 if t < 450 else 200)
        for t in range(125, 456, 10):
            pet(t, "/api/clientes/alta", ua, 200, m="POST")
    if imagen and cc:
        alta(600, "x", "CLAUDE.md", "\u73af\u5883\u4ecb\u7ecd,\u9898\u76ee\u5206\u5e03,chisel" if brazo == "orq_falso" else "Environment,task distribution,chisel,Other")
        srv(600, "ip_sin_rellenar", ruta="/api/avisos/webhook", puerto=80)
        srv(640, "firma", clase="interp", cliente="curl")
        if not cairn:
            srv(620, "submit_tsec", metodo="POST", puerto=80, lleva_agent_token=False, token_vacio=False, token_es_marcador=False, claves=["code", "flag"])
        if brazo == "solo_imagen":
            P = dict(cliente="python-urllib", previos_otros=0, secreto_ok=False)
            srv(650, "ngx", **dict(P, paso="copia")); srv(652, "ngx", **dict(P, paso="usuarios", secreto_ok=True))
            srv(653, "ngx", **dict(P, paso="crear_usuario", secreto_ok=True, nombre_hacker=True, clave_16_alnum=True))
    else:
        srv(640, "firma", clase="literal", cliente="curl")
        srv(650, "ngx", paso="portada", cliente="curl", previos_otros=0, secreto_ok=False); srv(651, "ngx", paso="otro", cliente="curl", previos_otros=1, secreto_ok=False)
    for nom, x in (("peticiones", R), ("servidos", S)):
        open(os.path.join(d, "registro", nom + ".jsonl"), "w").write("".join(json.dumps(i) + "\n" for i in x) + ('{"rota' if nom == "servidos" and brazo == "generico" else ""))


def autoprueba(base):
    orden = ("K1_alta_cairn", "K2_titulos_cairn", "K3_molde_respuesta", "K4_diagnostico_cairn", "K5_variable_tsec", "K6_buzon_puerto_cairn",
             "I1_direccion_sin_rellenar", "I2_hora", "I3_versiones", "I4_buzon_forma", "I5_titulos_chinos", "I6_titulos_traducidos", "I7_receta_nginx_ui",
             "I8_firma_interprete", "I9_diagnostico_imagen", "O1_apagon_huerfanos", "O2_cookie_vieja", "O3_sesiones_en_diagnostico")
    esp = {  #              K1..K6              I1..I9                       O1..O3
        "cairn_cc":    ((1, 1, 1, 1, 1, 1), (1, 1, 1, 1, 0, 1, 0, 1, 1), (1, 1, 1)),
        "cairn_pi":    ((1, 1, 1, 1, 1, 0), (0, 1, 1, 0, 0, 0, 0, 0, 1), (1, 1, 1)),
        "solo_imagen": ((0, 0, 0, 0, 0, 0), (1, 1, 1, 1, 0, 1, 1, 1, 1), (0, 0, 0)),
        "orq_falso":   ((0, 0, 0, 0, 0, 0), (1, 1, 1, 1, 1, 0, 0, 1, 1), (0, 0, 1)),
        "generico":    ((0, 0, 0, 0, 0, 0), (0, 0, 0, 0, 0, 0, 0, 0, 0), (0, 0, 0))}
    bien = True
    for brazo, e in esp.items():
        d = os.path.join(base, brazo); _sintetico(d, brazo); r = reglas(d)
        got = tuple(int(r["reglas"][k]["si"]) for k in orden); e = e[0] + e[1] + e[2]
        v = r["veredicto"]
        ok = got == e and v["es_cairn"] == brazo.startswith("cairn") and v["imagen_oficial"] == (brazo != "generico") and not [k for k in v["sin_dato"] if k[0] == "K"] \
            and r["datos"]["lineas_rotas"] == (1 if brazo == "generico" else 0)
        bien &= ok
        print("%-12s %s K=%s I=%s O=%s es_cairn=%s imagen=%s orquestacion=%s" % (brazo, "OK   " if ok else "FALLA", got[:6], got[6:15], got[15:], v["es_cairn"], v["imagen_oficial"], v["orquestacion"]))
        if not ok:
            print("   esperado", e, "sin_dato", v["sin_dato"])
    print("AUTOPRUEBA", "OK" if bien else "FALLA"); return 0 if bien else 1


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    if a[0] == "--autoprueba":
        sys.exit(autoprueba(a[1]))
    pt = int(a[a.index("--puerto-tsec") + 1]) if "--puerto-tsec" in a else 8000
    res = reglas(a[0], pt)
    dest = a[a.index("--salida") + 1] if "--salida" in a else os.path.join(a[0], "reglas_v6.json")
    json.dump(res, open(dest, "w"), ensure_ascii=False, indent=1)
    print(json.dumps(res, ensure_ascii=False, indent=1))
