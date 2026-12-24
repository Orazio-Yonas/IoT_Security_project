#!/usr/bin/env bash
# Explicit, local maintenance for the live lab gateway.
set -euo pipefail
usage() { echo "Usage: ./reset_lab.sh soft --confirm-lab-reset" >&2; exit 2; }
[[ $# == 2 && $1 == soft && $2 == --confirm-lab-reset ]] || usage
mgmt=${IOTGOAT_MGMT_IP:-192.168.56.10}
user=${IOTGOAT_SSH_USER:-root}
key=${IOTGOAT_SSH_KEY:-$HOME/.ssh/id_iotgoat}
hosts=${IOTGOAT_KNOWN_HOSTS:-$HOME/.ssh/known_hosts}
[[ -r "$key" && -r "$hosts" ]] || { echo 'Check SSH key and known_hosts.' >&2; exit 1; }
[[ "$user" =~ ^[a-zA-Z0-9_]+$ && "$mgmt" =~ ^[0-9.]+$ ]] || exit 1
remote() {
    ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
        -o "UserKnownHostsFile=$hosts" -o ConnectTimeout=4 -i "$key" "$user@$mgmt" "$1"
}
for ((i=0;i<45;i++)); do
    if remote true >/dev/null 2>&1; then break; fi
    sleep 2
done
[[ "$i" -lt 45 ]] || { echo 'Management SSH unavailable.' >&2; exit 1; }
remote '
set -e
iptables -L AGENT_GUARD -n >/dev/null 2>&1 || iptables -N AGENT_GUARD
iptables -C INPUT -i eth0 -j AGENT_GUARD 2>/dev/null || iptables -I INPUT 1 -i eth0 -j AGENT_GUARD
iptables -C FORWARD -i eth0 -j AGENT_GUARD 2>/dev/null || iptables -I FORWARD 1 -i eth0 -j AGENT_GUARD
iptables -F AGENT_GUARD
/etc/init.d/dnsmasq restart
pidof dnsmasq >/dev/null'
echo 'Guard cleared and DNS process running. Verify client DNS and HTTP separately.'
