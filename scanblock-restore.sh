#!/bin/bash
# Восстанавливает набор и правила из снимка при загрузке, до старта Docker.
# Правила должны совпадать с теми, что ставит scanblock.sh, иначе появятся дубли.
set -u
SET=scanblock
SNAP=/var/lib/scanblock/rules
[ -r "$SNAP" ] || exit 0
ipset restore -exist < "$SNAP"
ensure() { c=$1; shift; iptables -C "$c" "$@" 2>/dev/null || iptables -I "$c" 1 "$@"; }
OPEN_TCP=""; OPEN_UDP=""; CHAINS="INPUT"
# shellcheck disable=SC1091
[ -r /etc/scanblock.conf ] && . /etc/scanblock.conf
iptables -N SCANBLOCK 2>/dev/null || iptables -F SCANBLOCK
[ -n "$OPEN_TCP" ] && iptables -A SCANBLOCK -p tcp -m multiport --dports "$OPEN_TCP" -j RETURN
[ -n "$OPEN_UDP" ] && iptables -A SCANBLOCK -p udp -m multiport --dports "$OPEN_UDP" -j RETURN
iptables -A SCANBLOCK -j DROP
# DOCKER-USER при загрузке ещё нет (Docker стартует позже) — его поставит ближайший запуск scanblock.service.
for c in $CHAINS; do
  iptables -S "$c" >/dev/null 2>&1 || continue
  ensure "$c" -m conntrack --ctstate NEW -m set --match-set "$SET" src -j SCANBLOCK
  ensure "$c" -m conntrack --ctstate NEW -m set --match-set "$SET" src -m limit --limit 30/minute --limit-burst 50 -j LOG --log-prefix "SCANBLOCK " --log-level 6
done
