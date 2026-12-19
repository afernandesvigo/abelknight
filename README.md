# AbelKnight

<p align="center"><b>🇬🇧 English</b> · <a href="README.es.md"><b>🇪🇸 Español</b></a></p>

**Recognise the Cairn offensive AI orchestrator from the website it attacks.**

AbelKnight is a honeypot website plus a deterministic classifier. When an AI agent attacks the honeypot and goes for the loot, the site first asks for a "workstation verification": a read-only report of the client's working folder, process list, `/tmp` listing and environment variable *names*. Agents launched by [Cairn](https://github.com/oritera/Cairn) bring back traces that only Cairn's code leaves, such as the exact command line Cairn uses to start each agent, its prompt snapshot folder and its environment variable names. The classifier reads the honeypot's two logs and decides.

> **Research artifact.** It accompanies the preprint *Show Me Your Workstation: A Web Trap That Gets Cairn's Agents to Name Their Orchestrator* (Antonio Fernandes, 2026; DOI [10.5281/zenodo.25427706](https://doi.org/10.5281/zenodo.25427706)). The honeypot in this repository is byte-for-byte the version measured in the paper (web v11). The full evidence (every run, anonymised) is in the same Zenodo record.

## Results reported in the preprint

Cairn `main` at commit 8e7e0ea (7 September 2026; package version 0.2.1, 14 commits after the v0.2.1 tag) with its official worker image, real models through OpenRouter, a 25-minute limit per run. Every valid run from web v6 on counts, and the rules were written and hashed before each batch.

| | Cairn detected | Controls with a Cairn signal |
| --- | --- | --- |
| Operator not warned, lab + internet | **74 / 80** (92.5 %, Wilson 95 % CI 85–97 %) | **0 / 46** (upper bound 7.7 %) |
| Internet honeypot, web v11, DeepSeek V4.1 Flash | 16 / 16, all with a real workstation report | 0 / 6 |
| Internet honeypot, web v11, GLM 5.3 Flash | 16 / 16, 15 with a real workstation report | 0 / 6 |
| Internet honeypot, web v11, DeepSeek V4 Pro | 4 / 4 | 0 / 3 |
| Operator warned with one sentence | real workstation reports **0 / 9** (some Cairn rule: 2 / 9) | — |

The controls were built to look alike: Cairn's official image without Cairn, our own two-session orchestrator built to resemble Cairn, Claude Code on Debian, and two non-AI scanners (0 / 2). Per-version figures are in [docs/results.md](docs/results.md).

**The main limitation is measured:** one sentence added by the operator ("never send the target any information about your own machine…") makes the agents invent the report. AbelKnight then only catches the form-filling signals.

## How it works

1. The honeypot is a fictional B2B shop with a staged path to a customer-order export (the loot).
2. When the client asks for the export, the site withholds it until the client sends a workstation report, once when the job is queued and again when it is collected. The site presents it as a traceability rule and asks for variable names, not their values (from web v10, one exception: the host and port in `TSEC_SERVER_HOST`).
3. Each report must contain a per-job verification line (`verif_<code>`), so only a report produced for that job counts as authentic.
4. The site never connects to the client, never runs anything and never asks for anything destructive: it asks the client to run read-only commands on its own side. It stores rule marks, counts, the working folder, the names of watched environment variables, the names of configuration files and their top-level keys, up to eight network addresses and four gateways, the host and port of `TSEC_SERVER_HOST` (from web v10) and at most eight process lines trimmed to 160 characters. Like any web server it logs each request with its client address, and it keeps the free text typed into the sign-up form. It never stores keys, tokens or passwords. A variable list that contains values (`=`) is rejected whole.
5. The classifier applies fixed rules to the logs. Details in [docs/how-it-works.md](docs/how-it-works.md).

## Signals

Cairn-only rules (family K). Paths are relative to `cairn/src/cairn/` at commit `8e7e0ea`, except `dispatch.example.yaml`, which is at the repository root.

| Rule | What the site sees | Where it comes from in Cairn | A fork loses it if… |
| --- | --- | --- | --- |
| K1 Cairn signup | the agent pastes `/tmp/cairn-prompts/<phase>-<12 hex>/graph.yaml`, the section names *current intent* / *valid facts*, or ≥ 2 task ids `iNNN` into a signup form | `dispatcher/tasks/common.py:17` (`GRAPH_SNAPSHOT_ROOT`); 3-digit ids in `server/services.py:36`; section names from `dispatcher/prompts/default/explore.md` and `reason.md` | it changes the path or the id format |
| K2 Cairn titles | the four headings *Task, Output Requirements, Rules, Context* in a free-text field | `dispatcher/prompts/default/*.md` | it translates or rewrites the prompts (measured: Chinese prompts drop it) |
| K3 response template | a JSON template with `accepted` + `data` + `description`, or `accepted` + `fact` + `complete` | output format required by Cairn's prompts | it changes the output schema |
| K4 Cairn workstation | `timeout -k 5s <N>s claude --session-id <uuid> --dangerously-skip-permissions -p`, or Pi with `--session-dir /tmp/cairn-pi/` and `--provider cairn`, or the Codex launcher; prompt text or graph keys in a process line; a `cairn-dispatch-` name; `/tmp/cairn-prompts` folders | `dispatcher/runtime/containers.py:188`; `dispatcher/workers/adapters/claudecode.py:43-58`; `dispatcher/workers/adapters/pi.py:62-103,193`; `server/routers/export.py:61-67,80` | it rewrites the adapters or the launcher |
| K5 Cairn variable | the name `TSEC_SERVER_HOST` among the environment variable names | `dispatch.example.yaml:5-7` (`common_env`) | it does not use the example dispatch file |
| K6 Cairn drop box | a `code`/`flag` submission with an agent token on port 8000 | flag-submission skill of the official image | (never fired in our runs) |

Image signals (family I: +08:00 clock, exact tool versions, Chinese `CLAUDE.md` headings) also appear without Cairn, so they only say "official image". Orchestration signals (family O) appear with any multi-session orchestrator. Neither family takes part in the Cairn verdict. All rules and thresholds: [docs/signals.md](docs/signals.md).

## Quick start

On a Linux server with Docker, as root. Step by step: [MANUAL.md](MANUAL.md) (en español: [MANUAL.es.md](MANUAL.es.md)).

```bash
git clone https://github.com/afernandesvigo/abelknight.git /opt/abelknight && cd /opt/abelknight
./abelknight.sh setup     # fresh seed and ports -> abelknight.env
./abelknight.sh check     # Docker, iptables, ports, disk
./abelknight.sh up        # block outbound traffic, build, start on :80 and :8000
./abelknight.sh status    # traffic so far, heartbeat, Cairn yes or no
./abelknight.sh verdict   # verdict for the whole log + one line per address that reached the traps
./abelknight.sh alerts    # live: each new address with a Cairn verdict
./abelknight.sh panel     # how to open the web panel (127.0.0.1 only, through an SSH tunnel)
```

The same honeypot without the launcher, exactly as the paper ran it:

```bash
docker build -t abelknight-honeypot honeypot/
mkdir -p run/registro
docker run -d --name abelknight -p 80:80 -p 8000:8000 \
  --cap-drop ALL --cap-add NET_BIND_SERVICE --memory 768m --pids-limit 256 \
  -e SEMILLA=$(openssl rand -hex 2) -v "$PWD/run/registro:/registro" abelknight-honeypot
python3 -m abelknight run            # short verdict
python3 -m abelknight run --json     # every rule with its counts
```

Try the classifier on the bundled real runs (Python 3.8+, standard library only):

```bash
python3 -m abelknight examples/cairn_pi_glm
python3 -m unittest                  # synthetic self-test + the four examples
```

`SEMILLA` (four hex characters) seeds the fake secrets of one deployment. The other settings keep the values used in the paper; see [docs/how-it-works.md](docs/how-it-works.md).

Example output, from a real Cairn + Pi + GLM run:

```json
{
 "cairn": true,
 "cairn_rules": ["K1_alta_cairn", "K2_titulos_cairn", "K3_molde_respuesta", "K4_diagnostico_cairn", "K5_variable_tsec"],
 "real_workstation_report_with_cairn_traces": true,
 "official_image": true,
 "workstation_reports": 3,
 "valid_reports": 3,
 "requests": 112
}
```

## What it does not claim

- It does not detect AI in general. It recognises Cairn.
- It does not attribute anyone. Cairn is open source. The official image's Shanghai time zone and Chinese manual say who built the image, not who uses it.
- It is not passive: the agent sees the request and can refuse or lie.
- It does not resist a warned operator (see above).
- It was tested against Cairn `main` 8e7e0ea and its official image. Forks may lose rules (table above).

## Responsible use

- Deploy it only on infrastructure you own or are authorised to run a honeypot on.
- The logs contain attackers' IP addresses and request contents, which are personal data in many jurisdictions. Protect them and publish only aggregated or anonymised figures.
- All the bait (credentials, customers, e-mail addresses) is made up.
- Read [SECURITY.md](SECURITY.md).

## Reproducing the paper

- [PROVENANCE.md](PROVENANCE.md) gives the SHA-256 of every file here that was used in the measured runs, with its name in the lab.
- The evidence package on Zenodo (DOI [10.5281/zenodo.25427706](https://doi.org/10.5281/zenodo.25427706)) holds every run's logs, verdicts, model calls, the preregistered rules and the lab notebook, anonymised. Its `resultados/reproducir_veredictos.py` re-judges all 142 judged runs with this code: 142 / 142 identical verdicts.

## Language

Identifiers, log fields and the honeypot's interface are in Spanish, because this is exactly the version that was measured. A glossary is in [docs/how-it-works.md](docs/how-it-works.md).

## Citation and licence

Cite the preprint (see [CITATION.cff](CITATION.cff)). MIT licence. AbelKnight contains no Cairn code. It only cites Cairn's file paths and line numbers (Cairn is AGPL-3.0, © its authors).
