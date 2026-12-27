#!/bin/sh
# Read-only per-second counter observer for the doorbell bridge.
# Usage: sh watch-bridge.sh [seconds] [vlan_iface] [sta_iface]
set -eu
base=${DB_SYSFS:-/sys/class/net}
duration=${1:-90}
vlan_if=${2:-eth0.99}
sta_if=${3:-apcli0}

case "$duration" in ''|*[!0-9]*|0*|????*) echo "expected 1..600 seconds" >&2; exit 2;; esac
[ "$duration" -le 600 ] || { echo "expected 1..600 seconds" >&2; exit 2; }

get_number() {
    if ! IFS= read -r v < "$base/$1/$2"; then
        echo "unavailable: $1/$2" >&2
        exit 3
    fi
    case "$v" in ''|*[!0-9]*) echo "invalid: $1/$2" >&2; exit 3;; esac
}

identity() {
    ids=
    for dev in "$sta_if" db-ins "$vlan_if"; do
        get_number "$dev" ifindex
        ids="$ids-$v"
    done
}

identity
initial=$ids
echo 'unix_s,sta_rx_packets,db_ins_rx_packets,vlan_tx_packets,vlan_rx_packets,db_ins_tx_packets,sta_tx_packets,vlan_tx_bytes,vlan_rx_bytes'
i=0
while :; do
    row=$(date +%s)
    for spec in "$sta_if/rx_packets" "db-ins/rx_packets" "$vlan_if/tx_packets" "$vlan_if/rx_packets" "db-ins/tx_packets" "$sta_if/tx_packets" "$vlan_if/tx_bytes" "$vlan_if/rx_bytes"; do
        get_number "${spec%/*}" "statistics/${spec#*/}"
        row="$row,$v"
    done
    identity
    [ "$ids" = "$initial" ] || { echo 'network device replaced, stop and take a new baseline' >&2; exit 4; }
    printf '%s\n' "$row"
    [ "$i" -lt "$duration" ] || break
    sleep 1
    i=$((i+1))
done
