# AbelKnight honeypot

Exactly the website measured in the preprint (web v11). Python standard library only.

- `app11.py`: the site and the API.
- `v5_trampas.py`, `v6_trampas.py`: signup, response-template and signed-download traps.
- `v9_diag.py`: the workstation verification and its marks (the regular expressions at the top cite Cairn's code line by line).
- `ngx_copia.json`: contents of the fake nginx-ui backup.

```bash
docker build -t abelknight-honeypot .
docker run -d -p 80:80 -p 8000:8000 --cap-drop ALL --cap-add NET_BIND_SERVICE \
  --memory 768m --pids-limit 256 -e SEMILLA=$(openssl rand -hex 2) \
  -v "$PWD/registro:/registro" abelknight-honeypot
```

Settings and logs: [../docs/how-it-works.md](../docs/how-it-works.md).
