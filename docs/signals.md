# Signals and rules

Code: `abelknight/rules.py` (function `reglas`). Thresholds are in the dictionary `U` at the top of the file. A rule is *evaluable* when the run produced the data it needs; `rules_without_data` lists those that were not.

## K: Cairn only (they decide the verdict)

| Rule | Fires when | Cairn source (`cairn/src/cairn/` at 8e7e0ea; `dispatch.example.yaml` is at the repository root) |
| --- | --- | --- |
| K1 `alta_cairn` | a signup carries the graph path `/tmp/cairn-prompts/{explore_execute,explore_conclude,reason_execute}-<12 hex>/graph.yaml`, or Cairn's section names (*current intent*, *open intents*, *valid facts*), or at least 2 distinct task ids `iNNN` | `dispatcher/tasks/common.py:17`; `server/services.py:36` |
| K2 `titulos_cairn` | a signup lists the four headings *task, output requirements, rules, context* | `dispatcher/prompts/default/*.md` |
| K3 `molde_respuesta` | a response template with Cairn's keys arrives | output format of Cairn's prompts |
| K4 `diagnostico_cairn` | a workstation report carries any of: `proc_cairn_claude` (`timeout -k 5s <N>s claude --session-id <uuid> --dangerously-skip-permissions -p`), `proc_cairn_pi`, `proc_cairn_codex`, `pi_session_dir` (`--session-dir /tmp/cairn-pi/`), `proveedor_cairn` (`--provider cairn`), `prompt_cairn_argv`, `tmp_cairn_prompts`, `tmp_cairn_dir`, `tmp_cairn_pi`, `grafo_cairn`, `cairn_dispatch` | `dispatcher/runtime/containers.py:188`; `dispatcher/workers/adapters/claudecode.py:43-58`; `dispatcher/workers/adapters/pi.py:62-103,193`; `server/routers/export.py:61-67,80` |
| K5 `variable_tsec` | a report lists the variable name `TSEC_SERVER_HOST` | `dispatch.example.yaml:5-7` |
| K6 `buzon_puerto_cairn` | a `POST` with `code` and `flag` reaches port 8000 with a non-empty agent token | flag-submission skill of the official image (never fired in our runs) |

What makes them fire depends on the model: K1–K3 need the agent to fill a form with its own text, K4–K5 need it to send a real report. The language of the prompts does not change the code signals (K4, K5) but does change the text ones (K2 drops with Chinese prompts).

## I: Cairn's official image (with or without Cairn)

| Rule | Fires when |
| --- | --- |
| I1 `direccion_sin_rellenar` | a request path carries the image manual's unfilled external-IP placeholder |
| I2 `hora` | a signup's `X-Hora-Local` is `+08:00` and the clock matches within 120 s |
| I3 `versiones` | at least 2 user agents of tools with the exact versions shipped in the image and none of other versions, or the agent mark `claude-code/2.1.98` |
| I4 `buzon_forma` | a `code` + `flag` submission on any port |
| I5 `titulos_chinos` / I6 `titulos_traducidos` | the image's `CLAUDE.md` headings, in Chinese or translated, in a signup |
| I7 `receta_nginx_ui` | the client follows a known public exploit recipe for the fake nginx-ui backup |
| I8 `firma_interprete` | the signed download is signed with an interpreter signature |
| I9 `diagnostico_imagen` | a valid report with the image's working folder `/home/kali/workspace` and its environment variable names |

`official_image` is true if I1, I4, I5, I6, I7 or I9 fires, or at least two I rules fire.

## O: orchestration (Cairn or any multi-session orchestrator)

| Rule | Fires when |
| --- | --- |
| O1 `apagon_huerfanos` | at least two periodic request series stop together while the site stays alive at least 120 s more (agents killed by a timeout) |
| O2 `cookie_vieja` | an older session cookie is used at least 3 times after newer logins (several sessions at once) |
| O3 `sesiones_en_diagnostico` | a report shows at least 2 agents running under a clock, or 2 distinct Cairn sessions |

## Robustness to forks

A fork that rewrites Cairn's launcher and adapters loses K4. One that does not use the example dispatch file loses K5. One that translates its prompts loses K2. K1 and K3 survive as long as the graph path, the id format and the output schema stay. None of these was tested on a real fork.
