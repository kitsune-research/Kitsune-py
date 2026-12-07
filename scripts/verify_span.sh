#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-enp3s0}"

echo "=== Auditoria de Sonda Pasiva SPAN ($IFACE) ==="
ip -d link show "$IFACE" | grep -E "state|promiscuity"
if ip -4 -br addr show "$IFACE" | grep -qE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"; then
    echo "[ERROR] $IFACE tiene una direccion IPv4 asignada. Debe operar sin IP."
    exit 1
fi
if ip -6 -br addr show "$IFACE" | grep -qE "[0-9a-fA-F]+:"; then
    echo "[AVISO] $IFACE tiene direcciones IPv6 activas. Deshabilitando IPv6 en enlace..."
    sudo sysctl -w "net.ipv6.conf.${IFACE}.disable_ipv6=1" >/dev/null
fi

sudo ip link set "$IFACE" promisc on up
TX_COUNT=$(cat "/sys/class/net/${IFACE}/statistics/tx_packets")
RX_COUNT=$(cat "/sys/class/net/${IFACE}/statistics/rx_packets")
echo "[OK] $IFACE en modo PROMISC=ON | IP=Ninguna | RX=$RX_COUNT | TX=$TX_COUNT"
