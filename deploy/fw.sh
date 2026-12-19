#!/bin/sh
# Blocks every connection that the honeypot's network (10.94.0.0/24) or the panel's (10.95.0.0/24) starts:
# to the internet (DOCKER-USER) and to the host (INPUT). The watcher has no network at all.
# Replies to inbound connections still pass. Idempotent; abelknight.sh runs it before starting, and deploy/abelknight-fw.service at boot.
set -e
iptables -L DOCKER-USER -n >/dev/null 2>&1 || iptables -N DOCKER-USER
for NET in 10.94.0.0/24 10.95.0.0/24; do
  iptables -C DOCKER-USER -s $NET -m conntrack --ctstate NEW -j DROP 2>/dev/null || iptables -I DOCKER-USER 1 -s $NET -m conntrack --ctstate NEW -j DROP
  iptables -C INPUT -s $NET -m conntrack --ctstate NEW -j DROP 2>/dev/null || iptables -I INPUT 1 -s $NET -m conntrack --ctstate NEW -j DROP
done
