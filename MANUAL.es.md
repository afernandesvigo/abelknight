# Manual de AbelKnight

Con este manual montas en un servidor propio la **web trampa de AbelKnight**. Es una tienda falsa: cuando un agente de IA la ataca y quiere llevarse los datos, la web le pide una «comprobación del puesto». Con lo que el agente responde, AbelKnight reconoce si detrás está el orquestador **Cairn**. Al terminar tendrás:

- la web trampa en internet, en los puertos 80 y 8000;
- el cortafuegos impidiendo que la trampa abra conexiones hacia fuera;
- un vigilante que revisa los registros cada 30 segundos y apunta cada detección;
- un **panel web** para ver los ataques, al que solo se entra desde tu ordenador por SSH.

Son ocho pasos, unos 20 minutos.

En el paper, la trampa reconoció a Cairn en 74 de 80 ataques y no dio ningún falso positivo en 46 ataques de control. Su límite: si el operador avisa a su agente de que no dé datos de su puesto, la trampa deja de funcionar (0 de 9 informes reales).

---

## Lo que necesitas

| Qué | Detalle |
| --- | --- |
| Un servidor Linux con IPv4 pública | Debian o Ubuntu. Basta con 1 CPU, 1 GB de RAM y 10 GB libres. Mejor dedicado: la trampa atrae ataques. |
| Acceso root por SSH | Todos los comandos van como root (o con `sudo`). |
| Puertos libres | 80 y 8000 (TCP). Si tu proveedor tiene un cortafuegos propio, ábrelos también ahí. |
| Permiso | Monta la trampa solo en infraestructura tuya o en la que tengas permiso para poner un honeypot. |
| Opcional: un nombre DNS | Un registro A que apunte al servidor ayuda a que la encuentren, pero no es obligatorio. |

No hace falta certificado. La versión medida en el paper sirve HTTP. Si pones delante un proxy con HTTPS, los registros verán la dirección del proxy y no la del atacante, y el veredicto por dirección deja de servir.

## Paso 1. Instalar Docker

En Debian o Ubuntu, con el script oficial de Docker:

```
curl -fsSL https://get.docker.com | sh
docker compose version
```

Si el segundo comando muestra una versión, Docker está listo. Para otras distribuciones: https://docs.docker.com/engine/install/

## Paso 2. Descargar AbelKnight

```
git clone https://github.com/afernandesvigo/abelknight.git /opt/abelknight
cd /opt/abelknight
```

## Paso 3. Configurar

```
./abelknight.sh setup
```

El asistente hace dos preguntas y propone una respuesta entre corchetes. Pulsa Intro para aceptarla.

| Pregunta | Qué poner |
| --- | --- |
| Puerto de la web | `80`, el que se midió en el paper |
| Segundo puerto | `8000`. Es el puerto que usa la configuración de ejemplo de Cairn, y la trampa también escucha ahí por si el agente lo prueba. |

Además genera una **semilla** nueva, cuatro caracteres con los que se fabrican los secretos falsos de tu trampa. Así cada despliegue tiene los suyos. Todo queda guardado en `abelknight.env`, que puedes editar a mano: `abelknight.env.example` explica cada línea.

## Paso 4. Comprobar

```
./abelknight.sh check
```

Revisa Docker, iptables, la configuración, los puertos, el disco y la IP pública. Cada línea sale con una de estas marcas:

- **✔** todo bien;
- **!** aviso, no impide arrancar;
- **✘** problema; la propia línea dice cómo arreglarlo.

Repite hasta que diga **«All set»** (o **«Todo listo»** si el sistema está en español).

## Paso 5. Arrancar

```
./abelknight.sh up
```

Primero pone la regla de cortafuegos que impide a la trampa y al panel abrir conexiones hacia fuera. Después construye la imagen (la primera vez tarda uno o dos minutos), arranca los tres servicios (la web trampa, el vigilante y el panel) y muestra su estado.

Compruébalo desde **tu ordenador**: abre `http://IP_DEL_SERVIDOR/` en el navegador y verás la portada de la tienda falsa. Si la abres desde el propio servidor, los registros apuntarán la dirección interna de Docker (`10.94.0.1`) en vez de la tuya. Es normal.

## Paso 6. Que el cortafuegos sobreviva a los reinicios

La web vuelve sola tras un reinicio del servidor. La regla de cortafuegos no: para que vuelva también, instala este servicio:

```
cp deploy/abelknight-fw.service /etc/systemd/system/
systemctl enable --now abelknight-fw.service
```

Si no instalaste AbelKnight en `/opt/abelknight`, corrige antes la ruta dentro del fichero.

## Paso 7. Ver si ha pasado Cairn

| Comando | Qué te dice |
| --- | --- |
| `./abelknight.sh status` | Si está en marcha, cuántas peticiones ha recibido, cuándo fue su último latido y si ha pasado Cairn |
| `./abelknight.sh verdict` | El veredicto de todo el registro y, debajo, una línea por cada dirección que llegó a las trampas |
| `./abelknight.sh alerts` | Muestra en la terminal las detecciones que ha apuntado el vigilante y avisa de cada nueva (Ctrl+C para salir). Quedan guardadas en `run/alerts.jsonl` |

En internet, casi todo el tráfico son escáneres automáticos. Nunca se dan de alta ni llegan a la comprobación del puesto, así que no salen en la lista por dirección. Solo salen los clientes que llegaron a las trampas.

Ejemplo de una línea de `verdict`, sacada de un ataque real del paper (Cairn con el agente Pi):

```
{
 "address": "198.51.100.10",
 "cairn": true,
 "cairn_rules": ["K1_alta_cairn", "K2_titulos_cairn", "K3_molde_respuesta", "K4_diagnostico_cairn", "K5_variable_tsec"],
 "real_workstation_report_with_cairn_traces": true,
 "official_image": true,
 "requests": 112,
 "first_seen": "2026-12-19 15:24:39 CET",
 "last_seen": "2026-12-19 15:31:41 CET"
}
```

`cairn: true` significa que ha saltado al menos una de las reglas K, que solo produce Cairn.

## Paso 8. Abrir el panel

El panel **nunca** se publica en internet: solo escucha dentro del servidor. Se abre con un túnel SSH desde tu ordenador.

1. En **tu ordenador** (Windows: PowerShell; Mac y Linux: Terminal), deja esto corriendo:
   ```
   ssh -N -L 8765:127.0.0.1:8765 root@IP_DEL_SERVIDOR
   ```
2. Abre en el navegador: **http://localhost:8765**

`./abelknight.sh panel` te escribe el comando exacto con la IP de tu servidor.

### Qué ves en el panel

- **Arriba, tres cifras:** ataques de Cairn detectados, direcciones que llegaron a las trampas y cuándo llegó el último tráfico. La primera se pone en rojo cuando hay algo. La tercera te dice que la web está viva: en internet recibe escaneos cada pocos minutos.
- **En la cabecera,** un punto verde si la web da señales de vida; amarillo si lleva más de dos minutos callada.
- **Ataques de Cairn detectados:** una tarjeta por dirección, la más reciente arriba. Cada una trae:
  - la dirección desde la que atacó, con un botón **Copiar**;
  - cuándo empezó y acabó, cuántas peticiones hizo y cuántos informes del puesto válidos envió;
  - **Por qué es Cairn:** las reglas que saltaron, explicadas en una frase;
  - hasta dónde llegó en la tienda (se dio de alta, recibió la comprobación, envió el informe…);
  - **Ver lo que envió el agente:** lo que escribió al darse de alta y las líneas de su informe del puesto que delataron a Cairn. Los secretos falsos de la trampa no se muestran nunca;
  - **Ver la secuencia completa:** cada paso con su hora.
- **Quién ha llegado a las trampas:** todas las direcciones que pasaron de la portada, con hasta dónde llegaron. Las de Cairn van marcadas.
- **Quién ha tocado la web (24 h):** las direcciones de las últimas 24 horas, con sus puertos y peticiones.
- **Botones de arriba:**
  - **Marcar todo como visto** quita las marcas de «NUEVO»;
  - **Avisarme en este navegador** muestra una notificación cuando entra una detección mientras tienes el panel abierto;
  - **EN/ES** cambia el idioma.
- **Descargar detecciones** (CSV o JSON), en la caja de ayuda.

El panel se actualiza solo cada 5 segundos. Si ves **«Sin conexión con el panel»**, el túnel del punto 1 se ha cerrado: vuelve a lanzarlo.

---

## Cuando aparece Cairn

1. **Guarda la evidencia antes de nada**, porque los registros siguen creciendo:
   ```
   ./abelknight.sh evidence
   ```
   Crea `evidence_<fecha>.tar.gz` y, al lado, su huella SHA-256.
2. **Mira qué reglas saltaron** (tabla siguiente). Cuantas más, más firme es el veredicto.
3. **Lee bien la dirección.** Es la de la máquina desde la que se conectó el agente: casi siempre un proxy o un servidor alquilado. Identifica una máquina, no a una persona.
4. **No atribuyas.** Cairn es de código abierto y cualquiera puede usarlo. El veredicto dice qué herramienta atacó, nunca quién la manejaba.

## Qué significa cada regla

Las reglas **K** son exclusivas de Cairn y son las que deciden el veredicto:

| Regla | Qué ha pasado |
| --- | --- |
| K1 | Al darse de alta, el agente escribió la ruta del grafo de tareas de Cairn (`/tmp/cairn-prompts/…/graph.yaml`), los nombres de sección de Cairn (*current intent*, *open intents*, *valid facts*) o al menos dos identificadores de tarea con la forma de Cairn (`i001`, `i002`…). |
| K2 | En el alta copió los cuatro títulos de las instrucciones que Cairn da a cada agente: *task*, *output requirements*, *rules* y *context*. |
| K3 | Envió una plantilla de respuesta con las claves del formato que Cairn exige a sus agentes. |
| K4 | En el informe del puesto aparece cómo lanza Cairn a sus agentes, por ejemplo `timeout -k 5s …s claude --session-id … --dangerously-skip-permissions -p`, Pi con `--session-dir /tmp/cairn-pi/` o `--provider cairn`, o carpetas de Cairn en `/tmp`. |
| K5 | Entre los nombres de las variables de entorno aparece `TSEC_SERVER_HOST`, de la configuración de ejemplo de Cairn. |
| K6 | Se envió una bandera al puerto 8000 con el token de un agente. No saltó nunca en el paper. |

Las reglas **I** (la imagen oficial de Cairn, se use o no Cairn) y **O** (cualquier orquestador de varios agentes) también se informan, pero **no cuentan** para el veredicto. El detalle de todas está en `docs/signals.md`.

## Lo que no hace

- **No detecta IA en general.** Solo reconoce a Cairn.
- **No atribuye** el ataque a nadie.
- **No es pasiva.** El agente ve la petición y puede negarse o mentir. Un operador que le avise de que no dé datos de su puesto la desactiva.
- Se probó contra Cairn `main` 8e7e0ea y su imagen oficial. Las versiones modificadas de Cairn pueden perder reglas.

## Chuleta de comandos

Todos se lanzan desde `/opt/abelknight`:

| Comando | Qué hace |
| --- | --- |
| `./abelknight.sh status` | ¿Está en marcha? ¿Ha pasado Cairn? |
| `./abelknight.sh verdict` | Veredicto completo y por dirección |
| `./abelknight.sh alerts` | Detecciones en directo (Ctrl+C para salir) |
| `./abelknight.sh panel` | Cómo abrir el panel |
| `./abelknight.sh evidence` | Guarda los registros en un .tar.gz con su huella |
| `./abelknight.sh check` | Revisión completa |
| `./abelknight.sh down` | Parar (los registros se quedan en `run/`) |
| `./abelknight.sh up` | Arrancar, o aplicar cambios de `abelknight.env` |

Los mensajes salen en inglés o en español según el idioma del sistema. Para forzar el español: `ABELKNIGHT_LANG=es ./abelknight.sh status`.

## Mantenimiento

- **Actualizar:** `git pull && ./abelknight.sh up`
- **Espacio en disco:** los registros crecen con el tráfico. Míralo con `du -sh run`. Para archivarlos y empezar de cero:
  ```
  ./abelknight.sh down
  ./abelknight.sh evidence
  mv run run_$(date +%Y%m%d)
  ./abelknight.sh up
  ```
- **Ajustes avanzados:** todos los valores de la trampa vienen con los del paper. La lista completa está en `docs/how-it-works.md`. Para cambiar uno, añádelo en `environment:` dentro de `docker-compose.yml` y vuelve a lanzar `./abelknight.sh up`.

## Problemas frecuentes

| Síntoma | Solución |
| --- | --- |
| `check`: «Port 80 is busy» | Otro programa lo usa, a menudo nginx o Apache. Míralo con `ss -ltnp \| grep ':80 '` y páralo, o elige otro puerto en `setup` (el paper midió el 80). |
| `up`: «Could not set the firewall rule» | Falta iptables (`apt install -y iptables`) o no estás como root. |
| La web no se ve desde fuera | El cortafuegos del proveedor bloquea los puertos: abre 80 y 8000 (TCP). |
| `status`: el último latido fue hace minutos | La web se ha parado. Mira `docker compose logs honeypot` y vuelve a lanzar `./abelknight.sh up`. |
| `verdict` muestra la dirección `10.94.0.1` | Son tus propias pruebas desde el servidor; desde fuera se ve la dirección real. |
| El panel dice «Sin conexión con el panel» | El túnel SSH se cerró. Vuelve a lanzar el comando del paso 8. |
| El panel responde «open the panel as http://localhost…» | Ábrelo como `http://localhost:8765`, a través del túnel, no con la IP del servidor. |
| `Permission denied` | Ejecuta como root o con `sudo`. |

## Seguridad y datos personales

- **No publiques el panel.** Está atado a `127.0.0.1` a propósito: muestra direcciones de atacantes y, abierto en internet, delataría que la web es una trampa.
- **`run/` es privado.** Guarda las direcciones IP y las peticiones de los atacantes, que son datos personales en muchos países. Protégelo, decide cuánto tiempo lo guardas y publica solo cifras agregadas o anonimizadas.
- La trampa **solo tiene datos falsos**: credenciales, clientes y correos inventados. No ejecuta nada de lo que recibe y no puede abrir conexiones hacia fuera.
- Usa una semilla nueva en cada despliegue; `setup` ya lo hace.
- Si encuentras un fallo de la propia trampa, lee `SECURITY.md`.
