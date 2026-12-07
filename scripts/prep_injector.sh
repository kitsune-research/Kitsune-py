#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-eth0}"
IP_CIDR="${2:-192.168.2.50/24}"

echo "=== Preparando Nodo Inyector Aislado ($IFACE -> $IP_CIDR) ==="
if command -v nmcli >/dev/null 2>&1; then
    sudo nmcli radio wifi off || true
fi
sudo systemctl stop ssh 2>/dev/null || true
sudo ip addr flush dev "$IFACE"
sudo ip addr add "$IP_CIDR" dev "$IFACE"
sudo ip link set "$IFACE" up
echo "[OK] Radio Wi-Fi apagada, SSH detenido e interfaz $IFACE lista en $IP_CIDR"
