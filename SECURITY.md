# Security policy

**The honeypot is bait on purpose.** Its fake backup, fake credentials, fake customers and "vulnerable-looking" paths are intended and are not vulnerabilities.

What we do want to hear about, because it would break the honeypot's own rules:

- the honeypot opening a network connection to anyone;
- the honeypot executing anything supplied by a client;
- reading real files of the host or the container;
- the logs keeping values of environment variables, keys or passwords;
- a crash or resource exhaustion that a client can trigger from outside;
- a client being able to write arbitrary content into another client's log entries;
- a Cairn verdict on a run with no Cairn (a false positive), with the logs that produce it.

Report them privately through a GitHub security advisory (*Security* tab, *Report a vulnerability*), not as a public issue.

## Responsible deployment

- Run it in the container provided, with `--cap-drop ALL --cap-add NET_BIND_SERVICE`, memory and process limits, and no host secrets mounted.
- Put it on a host of its own, or on one where nothing else is reachable from it.
- The logs contain attackers' IP addresses and requests: personal data in many jurisdictions. Keep them protected, decide how long you keep them, and publish only aggregated or anonymised figures.
- Use a fresh `SEMILLA` for each deployment.
