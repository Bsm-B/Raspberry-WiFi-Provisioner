#!/usr/bin/env bash
# CandyBar Wi-Fi Provisioning Service — Diagnostic & Log Utility
set -euo pipefail

CFG="${1:-/etc/candybar/wifi.yaml}"

echo "============================================================"
echo " CandyBar Wi-Fi Diagnostics ($(date -u +"%Y-%m-%dT%H:%M:%SZ"))"
echo "============================================================"
echo

if command -v candybar-wifi >/dev/null 2>&1; then
  candybar-wifi --config "${CFG}" diagnose || true
else
  echo "[WARN] candybar-wifi binary not found in PATH"
fi

echo
echo "--- System & Hardware ---"
uname -a
if [[ -f /proc/device-tree/model ]]; then
  printf "Model: "; tr -d '\0' < /proc/device-tree/model; echo
fi

echo
echo "--- systemd Service Status ---"
systemctl --no-pager status candybar-wifi.service 2>&1 | head -n 20 || true

echo
echo "--- Network Interfaces & IPv4 ---"
ip -br addr 2>&1 || true

echo
echo "--- rfkill Status ---"
rfkill list 2>&1 || true

echo
echo "--- NetworkManager Devices & Saved Wi-Fi Profiles ---"
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status 2>&1 || true
echo "Saved profiles:"
nmcli -t -f NAME,TYPE,AUTOCONNECT,AUTOCONNECT-PRIORITY connection show 2>&1 | grep 802-11-wireless || true

echo
echo "--- Active Listening Sockets (:53, :67, :80, :5353) ---"
ss -tulnp 2>&1 | grep -E '(:53 |:67 |:80 |:5353 )' || true

echo
echo "--- Isolated AP Firewall Table (inet candybar_ap) ---"
nft list table inet candybar_ap 2>&1 || echo "(not active — normal in STA mode)"

echo
echo "--- Avahi & mDNS Check ---"
systemctl is-active avahi-daemon.service 2>&1 || true
if command -v avahi-resolve >/dev/null 2>&1; then
  HOST="$(hostname)"
  avahi-resolve -4 -n "${HOST}.local" 2>&1 || true
fi

echo
echo "--- Recent candybar-wifi Logs (last 30 lines) ---"
journalctl -u candybar-wifi.service -n 30 --no-pager 2>&1 || true
