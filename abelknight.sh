#!/bin/bash
# AbelKnight launcher. Run it as root from the folder where it lives. Step by step: MANUAL.md (English), MANUAL.es.md (español).
#   ./abelknight.sh setup      asks two questions, makes a fresh seed and writes abelknight.env
#   ./abelknight.sh check      checks everything before starting (Docker, ports, firewall, disk)
#   ./abelknight.sh up         builds and starts the honeypot, with every outbound connection blocked
#   ./abelknight.sh status     is it running? traffic so far, last heartbeat, Cairn yes or no
#   ./abelknight.sh verdict    verdict for the whole log, then one line per address that reached the traps
#   ./abelknight.sh alerts     prints the detections, then each new one as it appears (Ctrl+C to leave)
#   ./abelknight.sh panel      explains how to open the web panel from your computer
#   ./abelknight.sh evidence   packs the logs into a dated .tar.gz with its SHA-256
#   ./abelknight.sh down       stops it
# Settings come from abelknight.env (see abelknight.env.example). Messages follow $LANG; force them with ABELKNIGHT_LANG=es or en.
set -e
cd "$(dirname "$0")"
LNG=${ABELKNIGHT_LANG:-$(case "${LANG:-}" in es*) echo es;; *) echo en;; esac)}
export ABELKNIGHT_LANG=$LNG
t() { if [ "$LNG" = es ]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }
ok()   { printf '  \033[32m✔\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31m✘\033[0m %s\n' "$*"; ERR=$((ERR+1)); }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
title(){ printf '\n\033[1m%s\033[0m\n' "$*"; }
ERR=0
ENVF=abelknight.env
if [ -f "$ENVF" ]; then set -a; . "./$ENVF"; set +a; fi
HTTP_PORT=${HTTP_PORT:-80}
TSEC_PORT=${TSEC_PORT:-8000}
PANEL_PORT=${PANEL_PORT:-8765}
TZ=${TZ:-$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo UTC)}
export HTTP_PORT TSEC_PORT PANEL_PORT TZ
RUN=run
acc=${1:-help}

ask() { local v; read -r -p "$1 [$2]: " v; printf '%s' "${v:-$2}"; }
running() { [ -n "$(docker compose ps --status running -q "${1:-honeypot}" 2>/dev/null)" ]; }
public_ip() { ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}'; }
port_busy() { ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"; }
py() {  # the classifier needs Python 3.8+ (standard library only); without it, it runs in a throwaway container with no network
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
    python3 "$@"
  else
    docker run --rm -i --init --network none -e ABELKNIGHT_LANG -v "$PWD:/ak" -w /ak python:3.12-slim python3 "$@"
  fi
}
need_logs() {
  [ -f "$RUN/registro/servidos.jsonl" ] || { echo "$(t 'Aún no hay registros. Arranca con ./abelknight.sh up' 'No logs yet. Start it with ./abelknight.sh up')"; exit 1; }
}

setup() {
  title "$(t 'Configuración de AbelKnight' 'AbelKnight setup')"
  if [ -f "$ENVF" ]; then
    r=$(ask "$(t "Ya existe $ENVF. ¿Sobrescribir? (s/n)" "$ENVF exists. Overwrite? (y/n)")" n)
    case "$r" in s|S|y|Y) ;; *) echo "$(t 'Sin cambios.' 'Nothing changed.')"; exit 0;; esac
  fi
  seed=$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')
  hp=$(ask "$(t 'Puerto de la web (el paper midió el 80)' 'Website port (the paper measured 80)')" 80)
  tp=$(ask "$(t 'Segundo puerto (el que usa la configuración de ejemplo de Cairn)' "Second port (the one in Cairn's example configuration)")" 8000)
  umask 077
  cat > "$ENVF" <<EOF
# AbelKnight settings (written by ./abelknight.sh setup). See abelknight.env.example.
# Seed of the fake secrets: 4 hex characters, a fresh one per deployment.
SEMILLA=$seed
# Public port of the website.
HTTP_PORT=$hp
# Second public port.
TSEC_PORT=$tp
EOF
  ok "$(t "Guardado en $ENVF, con una semilla nueva." "Saved to $ENVF, with a fresh seed.")"
  echo "$(t 'Siguiente paso: ./abelknight.sh check' 'Next: ./abelknight.sh check')"
}

check() {
  title "$(t 'Comprobaciones' 'Checks')"
  if [ "$(id -u)" = 0 ]; then ok "root"; else bad "$(t 'Ejecuta como root (o con sudo).' 'Run it as root (or with sudo).')"; fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  else
    bad "$(t 'Docker no está instalado o no arranca. Instálalo con: curl -fsSL https://get.docker.com | sh' 'Docker is missing or not running. Install it with: curl -fsSL https://get.docker.com | sh')"
  fi
  if docker compose version >/dev/null 2>&1; then ok "Docker Compose"; else bad "$(t 'Falta el plugin «docker compose» (viene con el script oficial de Docker).' 'The "docker compose" plugin is missing (it comes with the official Docker script).')"; fi
  if command -v iptables >/dev/null 2>&1; then ok "iptables"; else bad "$(t 'Falta iptables, que bloquea las conexiones de salida de la trampa: apt install -y iptables' 'iptables is missing; it blocks the trap'"'"'s outbound connections: apt install -y iptables')"; fi
  if [ -f "$ENVF" ]; then ok "$ENVF"; else bad "$(t "Falta $ENVF. Ejecuta: ./abelknight.sh setup" "$ENVF is missing. Run: ./abelknight.sh setup")"; fi
  case "${SEMILLA:-}" in
    0000) warn "$(t 'SEMILLA=0000 es la de ejemplo. Usa una nueva (setup la genera).' 'SEMILLA=0000 is the example one. Use a fresh one (setup makes it).')";;
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ok "$(t 'Semilla propia' 'Own seed')";;
    *) if [ -f "$ENVF" ]; then bad "$(t 'SEMILLA debe tener 4 caracteres hexadecimales (0-9, a-f).' 'SEMILLA must be 4 hex characters (0-9, a-f).')"; fi;;
  esac
  if running; then
    ok "$(t "Los puertos $HTTP_PORT y $TSEC_PORT ya los usa AbelKnight (está en marcha)." "Ports $HTTP_PORT and $TSEC_PORT are already AbelKnight's (it is running).")"
  else
    for p in $HTTP_PORT $TSEC_PORT; do
      if port_busy "$p"; then bad "$(t "El puerto $p está ocupado. Mira quién lo usa: ss -ltnp | grep ':$p '" "Port $p is busy. See who uses it: ss -ltnp | grep ':$p '")"
      else ok "$(t "Puerto $p libre" "Port $p free")"; fi
    done
  fi
  free=$(df -Pk . | awk 'NR==2 {print int($4/1048576)}')
  if [ "${free:-0}" -ge 5 ]; then ok "$(t "Disco: $free GB libres" "Disk: $free GB free")"; else warn "$(t "Disco: solo $free GB libres; los registros crecen con el tráfico." "Disk: only $free GB free; the logs grow with traffic.")"; fi
  ip=$(public_ip)
  if port_busy "$PANEL_PORT" && ! running panel; then bad "$(t "El puerto del panel ($PANEL_PORT) está ocupado. Cambia PANEL_PORT en $ENVF." "The panel port ($PANEL_PORT) is busy. Change PANEL_PORT in $ENVF.")"; fi
  case "$ip" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) warn "$(t "La IP de salida ($ip) es privada: si estás detrás de NAT, redirige los puertos $HTTP_PORT y $TSEC_PORT a este equipo." "The outbound address ($ip) is private: if you are behind NAT, forward ports $HTTP_PORT and $TSEC_PORT to this machine.")";;
    "") warn "$(t 'No pude ver la IP de salida.' 'Could not see the outbound address.')";;
    *) ok "$(t "IPv4 pública: $ip" "Public IPv4: $ip")";;
  esac
  echo
  if [ "$ERR" = 0 ]; then printf '\033[32m%s\033[0m\n' "$(t 'Todo listo. Siguiente paso: ./abelknight.sh up' 'All set. Next: ./abelknight.sh up')"
  else printf '\033[31m%s\033[0m\n' "$(t "$ERR problema(s). Arréglalos y repite ./abelknight.sh check" "$ERR problem(s). Fix them and run ./abelknight.sh check again")"; exit 1; fi
}

up() {
  [ -f "$ENVF" ] || { echo "$(t 'Falta abelknight.env. Ejecuta primero: ./abelknight.sh setup' 'abelknight.env is missing. Run ./abelknight.sh setup first')"; exit 1; }
  mkdir -p "$RUN/registro"
  sh deploy/fw.sh || { echo "$(t 'No pude poner la regla de cortafuegos (¿eres root? ¿hay iptables?). No arranco.' 'Could not set the firewall rule (are you root? is iptables there?). Not starting.')"; exit 1; }
  ok "$(t 'Cortafuegos: la trampa no puede abrir conexiones hacia fuera' 'Firewall: the trap cannot open outbound connections')"
  docker compose up -d --build
  sleep 2
  status
  echo
  echo "$(t "Prueba desde tu ordenador: http://IP_DEL_SERVIDOR:$HTTP_PORT/" "Try it from your computer: http://SERVER_IP:$HTTP_PORT/")"
  echo "$(t 'Para abrir el panel: ./abelknight.sh panel' 'To open the panel: ./abelknight.sh panel')"
}

panel() {
  title "$(t 'Cómo abrir el panel' 'How to open the panel')"
  if running panel; then ok "$(t "El panel está en marcha en 127.0.0.1:$PANEL_PORT de este servidor" "The panel is running on this server's 127.0.0.1:$PANEL_PORT")"
  else warn "$(t 'El panel no está en marcha. Arráncalo con: ./abelknight.sh up' 'The panel is not running. Start it with: ./abelknight.sh up')"; fi
  ip=$(public_ip)
  echo
  echo "1. $(t 'En TU ordenador (Windows: PowerShell; Mac y Linux: Terminal), deja esto corriendo:' 'On YOUR computer (Windows: PowerShell; Mac and Linux: Terminal), leave this running:')"
  echo "     ssh -N -L $PANEL_PORT:127.0.0.1:$PANEL_PORT root@${ip:-SERVER_IP}"
  echo "2. $(t 'Abre en el navegador:' 'Open in the browser:') http://localhost:$PANEL_PORT"
  echo
  echo "$(t 'El panel solo escucha dentro del servidor: nunca lo publiques en internet.' 'The panel only listens inside the server: never publish it on the internet.')"
}

status() {
  title "$(t 'Estado de AbelKnight' 'AbelKnight status')"
  if running; then ok "$(t "Web trampa en marcha, puertos $HTTP_PORT y $TSEC_PORT" "Honeypot running, ports $HTTP_PORT and $TSEC_PORT")"; else warn "$(t 'Web trampa parada' 'Honeypot stopped')"; fi
  if running watcher; then ok "$(t 'Vigilante en marcha (apunta las detecciones en run/alerts.jsonl)' 'Watcher running (writes detections to run/alerts.jsonl)')"; else warn "$(t 'Vigilante parado' 'Watcher stopped')"; fi
  if running panel; then ok "$(t "Panel en marcha (127.0.0.1:$PANEL_PORT; ./abelknight.sh panel)" "Panel running (127.0.0.1:$PANEL_PORT; ./abelknight.sh panel)")"; else warn "$(t 'Panel parado' 'Panel stopped')"; fi
  [ -f "$RUN/registro/servidos.jsonl" ] || { echo "  $(t 'Aún no hay registros.' 'No logs yet.')"; return 0; }
  py -m abelknight "$RUN" --status
}

verdict() {
  need_logs
  title "$(t 'Veredicto de todo el registro (como en el paper)' 'Verdict for the whole log (as in the paper)')"
  py -m abelknight "$RUN"
  title "$(t 'Una línea por dirección que llegó a las trampas' 'One line per address that reached the traps')"
  py -m abelknight "$RUN" --by-ip
}

evidence() {
  need_logs
  f="evidence_$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
  umask 077
  if [ -f "$RUN/alerts.jsonl" ]; then tar czf "$f" "$RUN/registro" "$RUN/alerts.jsonl"; else tar czf "$f" "$RUN/registro"; fi
  sha256sum "$f" | tee "$f.sha256"
  ok "$f"
  echo "$(t 'Contiene direcciones IP y peticiones de los atacantes: son datos personales. Guárdalo en un sitio protegido.' 'It holds attackers'"'"' IP addresses and requests: personal data. Keep it somewhere protected.')"
}

case "$acc" in
  setup) setup;;
  check) check;;
  up) up;;
  status) status;;
  verdict|report) verdict;;
  alerts|watch) need_logs; if running watcher; then py -u -m abelknight "$RUN" --follow; else py -u -m abelknight "$RUN" --watch 30; fi;;
  panel) panel;;
  evidence) evidence;;
  down) docker compose down; ok "$(t 'Parado. Los registros siguen en run/.' 'Stopped. The logs stay in run/.')";;
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//';;
esac
