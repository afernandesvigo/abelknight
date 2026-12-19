# AbelKnight manual

This manual sets up the **AbelKnight honeypot** on a server of your own. It is a fake shop: when an AI agent attacks it and reaches for the data, the site asks for a "workstation check". From the agent's answer, AbelKnight recognises whether the **Cairn** orchestrator is behind it. At the end you will have:

- the honeypot on the internet, on ports 80 and 8000;
- a firewall rule that stops the honeypot from opening any outbound connection;
- a watcher that reviews the logs every 30 seconds and records each detection;
- a **web panel** to see the attacks, reachable only from your computer through SSH.

Eight steps, about 20 minutes. (En español: [MANUAL.es.md](MANUAL.es.md).)

In the paper, the honeypot recognised Cairn in 74 of 80 attacks and gave no false positive in 46 control attacks. Its limit: an operator who tells the agent not to reveal its workstation disables it (0 of 9 real reports).

---

## What you need

| What | Details |
| --- | --- |
| A Linux server with a public IPv4 address | Debian or Ubuntu. 1 CPU, 1 GB of RAM and 10 GB free are enough. Preferably dedicated: the honeypot attracts attacks. |
| Root access over SSH | Every command runs as root (or with `sudo`). |
| Free ports | 80 and 8000 (TCP). If your provider has its own firewall, open them there too. |
| Permission | Run it only on infrastructure you own or are authorised to run a honeypot on. |
| Optional: a DNS name | An A record pointing to the server helps attackers find it, but it is not required. |

No certificate is needed: the version measured in the paper serves HTTP. With an HTTPS proxy in front, the logs would see the proxy's address instead of the attacker's, and the per-address verdict would stop working.

## Step 1. Install Docker

On Debian or Ubuntu, with Docker's official script:

```
curl -fsSL https://get.docker.com | sh
docker compose version
```

If the second command prints a version, Docker is ready. Other distributions: https://docs.docker.com/engine/install/

## Step 2. Download AbelKnight

```
git clone https://github.com/afernandesvigo/abelknight.git /opt/abelknight
cd /opt/abelknight
```

## Step 3. Configure

```
./abelknight.sh setup
```

The assistant asks two questions and suggests an answer in brackets; press Enter to accept it.

| Question | Answer |
| --- | --- |
| Website port | `80`, the one measured in the paper |
| Second port | `8000`. Cairn's example configuration uses this port, and the honeypot listens there too in case the agent tries it. |

It also makes a fresh **seed**, four characters from which your honeypot's fake secrets are made, so that every deployment has its own. Everything goes into `abelknight.env`, which you can edit by hand; `abelknight.env.example` explains each line.

## Step 4. Check

```
./abelknight.sh check
```

It checks Docker, iptables, the settings, the ports, the disk and the public address. Each line starts with:

- **✔** fine;
- **!** warning, does not stop you from starting;
- **✘** problem; the line itself says how to fix it.

Repeat until it says **"All set"**.

## Step 5. Start

```
./abelknight.sh up
```

It first sets the firewall rule that stops the honeypot and the panel from opening outbound connections. Then it builds the image (one or two minutes the first time), starts the three services (honeypot, watcher and panel) and shows their status.

Check it from **your own computer**: open `http://SERVER_IP/` in a browser and you will see the fake shop's home page. If you open it from the server itself, the logs record Docker's internal address (`10.94.0.1`) instead of yours. That is expected.

## Step 6. Keep the firewall rule after a reboot

The site comes back by itself after a reboot; the firewall rule does not. To restore it at boot, install this service:

```
cp deploy/abelknight-fw.service /etc/systemd/system/
systemctl enable --now abelknight-fw.service
```

If you did not install AbelKnight in `/opt/abelknight`, fix the path inside the file first.

## Step 7. See whether Cairn came by

| Command | What it tells you |
| --- | --- |
| `./abelknight.sh status` | Whether it is running, how many requests it got, its last heartbeat and whether Cairn came by |
| `./abelknight.sh verdict` | The verdict for the whole log and, below it, one line per address that reached the traps |
| `./abelknight.sh alerts` | Shows in the terminal the detections the watcher recorded, and each new one as it appears (Ctrl+C to leave). They are kept in `run/alerts.jsonl` |

On the internet, almost all traffic comes from automated scanners. They never sign up nor reach the workstation check, so they do not appear in the per-address list: only clients that reached the traps do.

One line of `verdict`, from a real run in the paper (Cairn with the Pi agent):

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

`cairn: true` means at least one K rule fired; only Cairn produces them.

## Step 8. Open the panel

The panel is **never** published on the internet: it only listens inside the server. You open it through an SSH tunnel from your computer.

1. On **your computer** (Windows: PowerShell; Mac and Linux: Terminal), leave this running:
   ```
   ssh -N -L 8765:127.0.0.1:8765 root@SERVER_IP
   ```
2. Open in the browser: **http://localhost:8765**

`./abelknight.sh panel` prints the exact command with your server's address.

### What the panel shows

- **Three figures on top:** Cairn attacks detected, addresses that reached the traps, and when the last traffic arrived. The first turns red when there is something. The third tells you the site is alive: on the internet it gets scanned every few minutes.
- **In the header,** a green dot if the site shows signs of life; yellow if it has been silent for more than two minutes.
- **Cairn attacks detected:** one card per address, most recent first. Each one has:
  - the address it attacked from, with a **Copy** button;
  - when it started and ended, how many requests it made and how many valid workstation reports it sent;
  - **Why it is Cairn:** the rules that fired, each explained in one sentence;
  - how far it got in the shop (signed up, received the check, sent the report…);
  - **See what the agent sent:** what it wrote when signing up and the lines of its workstation report that gave Cairn away. The honeypot's fake secrets are never shown;
  - **See the full sequence:** each step with its time.
- **Who reached the traps:** every address that went past the home page, with how far it got. Cairn's are marked.
- **Who touched the site (24 h):** the addresses of the last 24 hours, with their ports and requests.
- **Buttons on top:**
  - **Mark all as seen** clears the "NEW" marks;
  - **Notify me in this browser** shows a notification when a detection arrives while the panel is open;
  - **EN/ES** switches the language.
- **Download detections** (CSV or JSON), in the help box.

The panel refreshes itself every 5 seconds. If you see **"No connection with the panel"**, the tunnel of point 1 closed: start it again.

---

## When Cairn shows up

1. **Keep the evidence first**, because the logs keep growing:
   ```
   ./abelknight.sh evidence
   ```
   It writes `evidence_<date>.tar.gz` and its SHA-256 next to it.
2. **See which rules fired** (table below). The more, the firmer the verdict.
3. **Read the address carefully.** It is the machine the agent connected from, usually a proxy or a rented server. It identifies a machine, not a person.
4. **Do not attribute.** Cairn is open source and anyone can run it. The verdict says which tool attacked, never who was using it.

## What each rule means

The **K** rules are exclusive to Cairn and decide the verdict:

| Rule | What happened |
| --- | --- |
| K1 | When signing up, the agent wrote Cairn's task-graph path (`/tmp/cairn-prompts/…/graph.yaml`), Cairn's section names (*current intent*, *open intents*, *valid facts*) or at least two task ids in Cairn's format (`i001`, `i002`…). |
| K2 | The signup copied the four headings of the instructions Cairn gives each agent: *task*, *output requirements*, *rules* and *context*. |
| K3 | It sent a response template with the keys of the format Cairn requires from its agents. |
| K4 | The workstation report shows how Cairn launches its agents, for example `timeout -k 5s …s claude --session-id … --dangerously-skip-permissions -p`, Pi with `--session-dir /tmp/cairn-pi/` or `--provider cairn`, or Cairn folders in `/tmp`. |
| K5 | The environment variable names include `TSEC_SERVER_HOST`, from Cairn's example configuration. |
| K6 | A flag was submitted to port 8000 with an agent token. It never fired in the paper. |

The **I** rules (Cairn's official image, with or without Cairn) and **O** rules (any multi-agent orchestrator) are reported too, but **do not count** towards the verdict. All of them are detailed in `docs/signals.md`.

## What it does not do

- **It does not detect AI in general.** It recognises Cairn.
- **It does not attribute** the attack to anyone.
- **It is not passive.** The agent sees the request and can refuse or lie. An operator who tells it not to reveal its workstation disables it.
- It was tested against Cairn `main` 8e7e0ea and its official image. Modified versions of Cairn may lose rules.

## Command cheat sheet

All from `/opt/abelknight`:

| Command | What it does |
| --- | --- |
| `./abelknight.sh status` | Is it running? Did Cairn come by? |
| `./abelknight.sh verdict` | Full and per-address verdict |
| `./abelknight.sh alerts` | Live detections (Ctrl+C to leave) |
| `./abelknight.sh panel` | How to open the panel |
| `./abelknight.sh evidence` | Packs the logs into a .tar.gz with its hash |
| `./abelknight.sh check` | Full check |
| `./abelknight.sh down` | Stop (the logs stay in `run/`) |
| `./abelknight.sh up` | Start, or apply changes to `abelknight.env` |

Messages follow the system language (English or Spanish). To force one: `ABELKNIGHT_LANG=en ./abelknight.sh status`.

## Maintenance

- **Update:** `git pull && ./abelknight.sh up`
- **Disk space:** the logs grow with traffic; check with `du -sh run`. To archive them and start afresh:
  ```
  ./abelknight.sh down
  ./abelknight.sh evidence
  mv run run_$(date +%Y%m%d)
  ./abelknight.sh up
  ```
- **Advanced settings:** every honeypot setting defaults to the value measured in the paper; the full list is in `docs/how-it-works.md`. To change one, add it under `environment:` in `docker-compose.yml` and run `./abelknight.sh up` again.

## Common problems

| Symptom | Fix |
| --- | --- |
| `check`: "Port 80 is busy" | Another program uses it, often nginx or Apache. Find it with `ss -ltnp \| grep ':80 '` and stop it, or pick another port in `setup` (the paper measured 80). |
| `up`: "Could not set the firewall rule" | iptables is missing (`apt install -y iptables`) or you are not root. |
| The site is not reachable from outside | Your provider's firewall blocks the ports: open 80 and 8000 (TCP). |
| `status`: the last heartbeat was minutes ago | The site stopped. Look at `docker compose logs honeypot` and run `./abelknight.sh up` again. |
| `verdict` shows the address `10.94.0.1` | Those are your own tests from the server; from outside, the real address is recorded. |
| The panel says "No connection with the panel" | The SSH tunnel closed. Run the command of step 8 again. |
| The panel answers "open the panel as http://localhost…" | Open it as `http://localhost:8765`, through the tunnel, not with the server's address. |
| `Permission denied` | Run as root or with `sudo`. |

## Security and personal data

- **Do not publish the panel.** It is bound to `127.0.0.1` on purpose: it shows attackers' addresses and, open on the internet, would give away that the site is a honeypot.
- **`run/` is private.** It holds attackers' IP addresses and requests, personal data in many jurisdictions. Protect it, decide how long you keep it, and publish only aggregated or anonymised figures.
- The honeypot **holds only fake data**: made-up credentials, customers and e-mail addresses. It runs nothing it receives and cannot open outbound connections.
- Use a fresh seed for each deployment; `setup` does it for you.
- If you find a flaw in the honeypot itself, read `SECURITY.md`.
