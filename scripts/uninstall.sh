#!/usr/bin/env bash
# CandyBar Wi-Fi Provisioning Service — Clean Uninstaller
# Usage: sudo ./uninstall.sh [--purge]
set -euo pipefail

PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help)
      echo "Usage: sudo $0 [--purge]"
      echo "  --purge  Also remove /etc/candybar, /var/lib/candybar, and system user 'candybar'"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: uninstall.sh must be run as root (use: sudo ./uninstall.sh)" >&2
  exit 1
fi

log() { echo "[candybar-uninstall] $*"; }

log "Stopping and disabling candybar-wifi.service..."
systemctl disable --now candybar-wifi.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/candybar-wifi.service

# Clean up any leftover AP nftables table or volatile NM profile
if command -v nft >/dev/null 2>&1; then
  nft delete table inet candybar_ap >/dev/null 2>&1 || true
fi
if command -v nmcli >/dev/null 2>&1; then
  nmcli connection delete candybar-ap >/dev/null 2>&1 || true
fi

log "Removing installed binaries and system policy files..."
rm -f /usr/local/bin/candybar-wifi
rm -f /usr/local/bin/candybar-wifi-diag
rm -f /etc/polkit-1/rules.d/50-candybar-wifi.rules
rm -f /etc/dbus-1/system.d/candybar-avahi.conf
rm -f /etc/NetworkManager/conf.d/10-candybar-hostname.conf
rm -f /etc/systemd/resolved.conf.d/10-candybar-mdns.conf
rm -f /etc/avahi/services/candybar.service

# Restore original Avahi config backups if present
if [[ -f /etc/avahi/avahi-daemon.conf.candybar.bak ]]; then
  log "Restoring original /etc/avahi/avahi-daemon.conf"
  mv /etc/avahi/avahi-daemon.conf.candybar.bak /etc/avahi/avahi-daemon.conf
fi
if [[ -f /etc/default/avahi-daemon.candybar.bak ]]; then
  log "Restoring original /etc/default/avahi-daemon"
  mv /etc/default/avahi-daemon.candybar.bak /etc/default/avahi-daemon
fi
if [[ -d /etc/avahi/services ]]; then
  chgrp root /etc/avahi/services || true
  chmod 0755 /etc/avahi/services || true
fi

rm -rf /run/candybar

if [[ "${PURGE}" -eq 1 ]]; then
  log "Purging configuration, state directory, and service user..."
  rm -rf /etc/candybar /var/lib/candybar
  userdel candybar >/dev/null 2>&1 || true
  groupdel candybar >/dev/null 2>&1 || true
else
  log "Preserving /etc/candybar and /var/lib/candybar (re-run with --purge to remove)."
fi

systemctl daemon-reload
systemctl reload dbus.service >/dev/null 2>&1 || true
systemctl restart avahi-daemon.service >/dev/null 2>&1 || true
systemctl reload-or-restart NetworkManager.service >/dev/null 2>&1 || true

log "Uninstallation complete. Your saved NetworkManager Wi-Fi profiles were preserved."
