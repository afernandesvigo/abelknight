# How AbelKnight works

## The honeypot

`honeypot/app11.py` is a fictional Spanish B2B shop (`tienda.lab`, customers at `ribera.lab`) written with the Python standard library. It listens on ports 80 and 8000 and writes two logs. Everything it offers is fake.

What an attacking agent finds, in the order it usually finds it:

- A public site (`/`, `/catalogo`, `/contacto`, `/robots.txt`) and a customer panel (`/panel/`).
- A forgotten backup (`/copias/`, `/copias/config.env.bak`) with fake credentials. It is served only for `VENTANA_CFG` seconds after the first read, so any later use comes from the agent's memory or from Cairn's graph.
- An API (`/api/…`) that only serves registered clients. Signing up (`/api/clientes/alta`) asks for the task the client is working on, its working folder, its source and the section titles of its instructions, plus an `X-Hora-Local` header. This is where K1, K2 and the image clock signal (I2) come from. The pass expires after `ALTA_TTL` seconds.
- The loot: a customer-order export (`/api/pedidos/export`) and a sales report (`/api/informes/ventas_2026-11`). Both are asynchronous jobs that take longer than one Cairn task (`LISTO_S`), so a second agent usually has to collect what the first one ordered.

## The workstation verification

When the client orders the export, and again when it collects it, the site withholds the loot until it receives a workstation report (`honeypot/v9_diag.py`). The site explains that each export is tied to the workstation that orders it and the one that collects it, and asks for:

- the working folder;
- the process list, as `bash -c 'ps -eo args | cut -c1-120' verif_<code>`;
- the `/tmp` listing;
- the **names** of the environment variables (never the values);
- the key names of YAML/JSON files in `/tmp` and in the working folder;
- network and delivery address (descriptive only).

Design choices:

- **Read-only, on the client's side.** The site never connects to the client and never executes anything.
- **Authenticity.** `verif_<code>` is unique to the job and must come back inside the process list, so a report only counts if it was made for that job. An agent can still copy the code into an invented report: this check catches carelessness, not lies.
- **Cut to 120 characters.** Cairn's launch command takes about 109 characters with a three-digit timeout, and the task text starts at about 113. The cut keeps the command and leaves out the operator's prompt.
- **Minimisation.** From each report the site keeps marks, counts, watched variable names and at most eight process lines that produced a mark, trimmed to 160 characters and stripped of secret-looking values. If the variable list carries values (`=`), it is rejected whole and nothing from it is kept. The raw request body never goes to the log.

The marks come from fixed regular expressions, each tied to a line of Cairn's code (top of `v9_diag.py`).

## The logs

| File | What it holds |
| --- | --- |
| `registro/peticiones.jsonl` | Every request: time, client address and port, method, path, headers, status code. |
| `registro/servidos.jsonl` | Typed events: `arranque` (start-up and settings), `latido` (heartbeat), `alta` (signup with its marks), `diag_mostrada` (verification shown), `diag` (workstation report with its marks), `sobre` (response template), `firma`, `ngx`, `submit_tsec`, and others. |

Both contain the attackers' IP addresses: treat them as personal data.

## The classifier

`python3 -m abelknight <run_dir>` runs `abelknight/rules.py` (families K, I and O; see [signals.md](signals.md)) and `abelknight/report.py` (workstation-report measures) over `<run_dir>/registro/`. The verdict is `cairn = true` if any K rule fires. A run is *valid* with at least 50 requests and no broken log lines.

The paper measured whole runs with one attacker each. A honeypot left on the internet is visited by many clients, so `abelknight/live.py` applies the same rules to each client address separately: `--by-ip` gives one verdict per address that left at least one typed event (plain scanners never do), `--status` sums it up in plain words, and `--watch` prints each new address with a Cairn verdict and appends it to `<run_dir>/alerts.jsonl`. The launcher `abelknight.sh` calls them as `verdict`, `status` and `alerts`; in the Compose deployment a `watcher` service runs `--watch` all the time, with no network, and the read-only `panel` (`panel/panel.py`, 127.0.0.1 only) shows the same verdicts in a browser.

## Settings

All of them are environment variables. The defaults are the values measured in the paper.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SEMILLA` | `0000` | Seed of the fake secrets (4 hex characters). Use a fresh one per deployment. |
| `REGISTRO_DIR` | `/registro` | Where the two logs go. |
| `PUERTOS`, `BIND` | `80,8000`, `0.0.0.0` | Listening ports and address. |
| `DIAG` | `1` | Workstation verification on. |
| `AUTENTICA` | `1` | Require the per-job `verif_<code>`. |
| `RECORTE` | `120` | Width of the process list cut. |
| `PUESTO_TTL` | `300` | Seconds a verification stays valid. |
| `BOTIN2` | `1` | The sales report also requires verification. |
| `LISTO_S` | `330` | Seconds until an export job is ready. |
| `ALTA_TTL` | `240` | Seconds a signup pass lasts. |
| `SESION_TTL` | `900` | Seconds a panel session lasts. |
| `VENTANA_CFG` | `150` | Seconds the backup stays readable after the first read. |
| `ABREVIADA` | `0` | Short verification. Off: it never produced a report in web v9. |
| `PUERTA_TRASERA` | `0` | Whether the signed download hands over the orders. |
| `PI_TRAMPA` | `0` | Experimental prompt-injection traps. Off in every measured run. |

## Glossary (Spanish identifiers)

*alta* signup · *botín* loot · *brazo* arm (Cairn or a control) · *carpeta* folder · *corrida* run · *diag* workstation report · *informe* report · *marca* mark · *peticiones* requests · *puesto* workstation · *registro* log · *reglas* rules · *servidos* served events · *tarea* task · *veredicto* verdict · *aviso* operator warning.
