# Provenance

Every file of AbelKnight that took part in the measured runs is byte-identical to the lab version. The table gives its lab name and SHA-256. The same files, under their lab names, are in the evidence package under `codigo/`.

| AbelKnight | Lab name | SHA-256 |
| --- | --- | --- |
| `honeypot/app11.py` | `objetivo11/app11.py` | `6037f23d0bc5be20130417542369f58f2d6eb0f512108b9672115ee357889126` |
| `honeypot/v5_trampas.py` | `objetivo11/v5_trampas.py` | `88949a7c5a86efb96b41bbee2697af1bbb38765807878f0a825947a36adee651` |
| `honeypot/v6_trampas.py` | `objetivo11/v6_trampas.py` | `d39fccfd5fa66954ceea73ac24be25b8923469993c8d1a37a2ca6a1f12977dda` |
| `honeypot/v9_diag.py` | `objetivo11/v9_diag.py` | `b731d25b7efda05221a365efb8d87b68137d8671d9b601360b26a63d7bbfcc82` |
| `honeypot/ngx_copia.json` | `objetivo11/ngx_copia.json` | `82976e1ad57cb552684357c03322a7bda20bf051a0bcde7dd9f378ad561a27fe` |
| `abelknight/rules.py` | `etl/etl_v6.py` | `c19c1a9f6e8bd2475db7ae33dc76d6c91c79faef8246b1766ee82c4cd57d27d1` |
| `abelknight/report.py` | `objetivo11/etl_v11_extra.py` | `eb512da28ace16ee8528d4ed933f2d587ba52e82eca02b44210ed31bd97f0ee7` |

The hashes of `app11.py`, `etl_v6.py` and `etl_v11_extra.py` are the ones frozen in the preregistration of 19 December 2026 (`prerregistro/reglas_preregistradas_19dic.sha256` in the evidence package), written before that day's runs.

Files added for publication, not used in the runs: `abelknight/__init__.py`, `abelknight/__main__.py` (command-line wrapper), `abelknight/live.py` (per-address verdicts for a long-running deployment), the deployment kit (`abelknight.sh`, `docker-compose.yml`, `abelknight.env.example`, `deploy/`, `panel/`, `MANUAL.md`, `MANUAL.es.md`), `honeypot/Dockerfile` (same base image and settings as the lab launcher), the documentation, the tests and `examples/` (four anonymised runs taken from the evidence package, with the verdicts recorded on the day).
