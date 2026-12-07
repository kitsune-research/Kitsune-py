#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-enp3s0}"

echo "[*] Configurando $IFACE como sensor pasivo SPAN..."
sudo ip link set "$IFACE" up
sudo ip addr flush dev "$IFACE"
sudo sysctl -w net.ipv6.conf."$IFACE".disable_ipv6=1 >/dev/null
sudo ip link set "$IFACE" promisc on

for feat in gro lro tso gso; do
  sudo ethtool -K "$IFACE" "$feat" off 2>/dev/null || true
done

STATE=$(ip -br link show "$IFACE" | awk '{print $2}')
PROMISC=$(ip -d link show "$IFACE" | grep -q "PROMISC" && echo "ON" || echo "OFF")
IPS=$(ip -4 -br addr show "$IFACE" | awk '{print $3}')

echo "[+] $IFACE -> Estado: $STATE | PROMISC=$PROMISC | IPs asignadas=${IPS:-0}"
