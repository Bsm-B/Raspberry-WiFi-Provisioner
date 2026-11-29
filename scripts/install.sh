#!/usr/bin/env bash
# CandyBar Wi-Fi Provisioning Service — Production Installer
# Usage: sudo ./install.sh [--skip-build] [--no-start] [--hostname candybar] [--ap-ssid CandyBar-Setup]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/Cargo.toml" ]]; then
  REPO_DIR="${SCRIPT_DIR}"
else
  REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

BIN_DEST="/usr/local/bin/candybar-wifi"
DIAG_DEST="/usr/local/bin/candybar-wifi-diag"
CFG_DIR="/etc/candybar"
CFG_FILE="${CFG_DIR}/wifi.yaml"
STATE_DIR="/var/lib/candybar"
RUN_DIR="/run/candybar"
SERVICE_USER="candybar"

SKIP_BUILD=0
NO_START=0
CUSTOM_HOSTNAME=""
CUSTOM_AP_SSID=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-start)   NO_START=1; shift ;;
    --hostname)   CUSTOM_HOSTNAME="${2:?missing value}"; shift 2 ;;
    --ap-ssid)    CUSTOM_AP_SSID="${2:?missing value}"; shift 2 ;;
    -h|--help)
      echo "Usage: sudo $0 [--skip-build] [--no-start] [--hostname NAME] [--ap-ssid SSID]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: install.sh must be run as root (use: sudo ./install.sh)" >&2
  exit 1
fi

log()  { echo "[candybar-install] $*"; }
warn() { echo "[candybar-install] WARN: $*" >&2; }

# Safely update a YAML scalar line without sed delimiter/regex injection
set_yaml_string() {
  local file="$1"
  local key="$2"
  local val="$3"
  python3 - "$file" "$key" "$val" <<'PY'
import sys, re, json
path, key, val = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, "r", encoding="utf-8") as f:
    text = f.read()
escaped = json.dumps(val)
pattern = re.compile(rf'^(\s*{re.escape(key)}:\s*)"[^"]*"', re.MULTILINE)
new_text, count = pattern.subn(lambda m: m.group(1) + escaped, text, count=1)
if count == 0:
    sys.stderr.write(f"Key {key} not found in {path}\n")
    sys.exit(1)
with open(path, "w", encoding="utf-8") as f:
    f.write(new_text)
PY
}

log "Checking system dependencies..."
if command -v apt-get >/dev/null 2>&1; then
  MISSING_PKGS=()
  command -v NetworkManager >/dev/null 2>&1 || MISSING_PKGS+=(network-manager)
  command -v dnsmasq        >/dev/null 2>&1 || MISSING_PKGS+=(dnsmasq-base)
  command -v avahi-daemon   >/dev/null 2>&1 || MISSING_PKGS+=(avahi-daemon avahi-utils libnss-mdns)
  command -v nft            >/dev/null 2>&1 || MISSING_PKGS+=(nftables)

  if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    log "Installing missing packages: ${MISSING_PKGS[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${MISSING_PKGS[@]}"
  fi
else
  warn "apt-get not detected; ensure NetworkManager, dnsmasq, avahi-daemon, and nftables are installed."
fi

# Disable system-wide dnsmasq daemon so it never conflicts with our AP-scoped instance
if systemctl list-unit-files dnsmasq.service >/dev/null 2>&1; then
  log "Disabling global dnsmasq.service (candybar-wifi manages its own AP-only dnsmasq instance)"
  systemctl disable --now dnsmasq.service >/dev/null 2>&1 || true
fi

# Build binary unless --skip-build or running from a prebuilt release tarball (no Cargo.toml)
BUILT_BIN="${REPO_DIR}/target/release/candybar-wifi"
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  if [[ ! -f "${REPO_DIR}/Cargo.toml" && -x "${BUILT_BIN}" ]]; then
    log "Detected prebuilt release binary at ${BUILT_BIN}; skipping source build"
  elif command -v cargo >/dev/null 2>&1 && [[ -f "${REPO_DIR}/Cargo.toml" ]]; then
    log "Building release binary (this may take a few minutes on Raspberry Pi)..."
    if [[ -n "${SUDO_USER:-}" ]]; then
      sudo -u "${SUDO_USER}" bash -lc 'cd "$1" && cargo build --release' _ "${REPO_DIR}"
    else
      (cd "${REPO_DIR}" && cargo build --release)
    fi
  elif [[ -x "${BUILT_BIN}" ]]; then
    log "cargo not installed; using existing prebuilt binary at ${BUILT_BIN}"
  else
    echo "ERROR: cargo not found and no prebuilt binary at ${BUILT_BIN}. Download an ARM64 release tarball or install Rust." >&2
    exit 1
  fi
fi

if [[ ! -x "${BUILT_BIN}" ]]; then
  echo "ERROR: release binary not found at ${BUILT_BIN}" >&2
  exit 1
fi

# Create dedicated system user & group
if ! getent group "${SERVICE_USER}" >/dev/null 2>&1; then
  log "Creating system group '${SERVICE_USER}'"
  groupadd --system "${SERVICE_USER}"
fi
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  log "Creating system user '${SERVICE_USER}'"
  useradd --system --gid "${SERVICE_USER}" --home-dir "${STATE_DIR}" \
    --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

# Install binaries
log "Installing ${BIN_DEST} and ${DIAG_DEST}"
install -m 0755 -o root -g root "${BUILT_BIN}" "${BIN_DEST}"
install -m 0755 -o root -g root "${REPO_DIR}/scripts/candybar-wifi-diag.sh" "${DIAG_DEST}"

# Directories & external configuration (preserve existing user config!)
install -d -m 0750 -o root -g "${SERVICE_USER}" "${CFG_DIR}"
install -d -m 0700 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${STATE_DIR}"
install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${RUN_DIR}"

if [[ ! -f "${CFG_FILE}" ]]; then
  log "Installing default configuration to ${CFG_FILE}"
  install -m 0640 -o root -g "${SERVICE_USER}" "${REPO_DIR}/config/wifi.yaml" "${CFG_FILE}"

  # Generate a fixed-length 15-char per-device WPA2 passphrase (no SIGPIPE under pipefail!)
  if command -v openssl >/dev/null 2>&1; then
    RAND_PSK="CB-$(openssl rand -hex 6)"
  else
    RAND_PSK="CB-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  fi
  set_yaml_string "${CFG_FILE}" "password" "${RAND_PSK}"
  log "Generated per-device AP WPA2 passphrase in ${CFG_FILE} (mode 0640)"
else
  log "Preserving existing configuration at ${CFG_FILE}"
fi

if [[ -n "${CUSTOM_HOSTNAME}" ]]; then
  set_yaml_string "${CFG_FILE}" "hostname" "${CUSTOM_HOSTNAME}"
fi
if [[ -n "${CUSTOM_AP_SSID}" ]]; then
  set_yaml_string "${CFG_FILE}" "ssid" "${CUSTOM_AP_SSID}"
fi

# Enforce strict permissions AFTER all edits
chown root:"${SERVICE_USER}" "${CFG_FILE}"
chmod 0640 "${CFG_FILE}"

# Validate configuration before activating services
log "Validating ${CFG_FILE}..."
"${BIN_DEST}" --config "${CFG_FILE}" validate-config

# Sync /etc/hosts 127.0.1.1 entry as root (daemon runs with ProtectSystem=strict)
TARGET_HOST="$(awk -F'"' '/^[[:space:]]*hostname:/ {print $2; exit}' "${CFG_FILE}")"
if [[ -n "${TARGET_HOST}" ]]; then
  log "Updating /etc/hosts 127.0.1.1 for bare hostname '${TARGET_HOST}' (never .local)..."
  python3 - "${TARGET_HOST}" <<'PY'
import sys, os, tempfile
host = sys.argv[1].strip().lower()
marker = "# managed-by: candybar"
desired = f"127.0.1.1\t{host}\t{marker}"
try:
    with open("/etc/hosts", "r", encoding="utf-8") as f:
        lines = f.read().splitlines()
except FileNotFoundError:
    lines = ["127.0.0.1\tlocalhost"]
replaced = False
out = []
for line in lines:
    toks = line.strip().split()
    if not replaced and ((toks and toks[0] == "127.0.1.1") or marker in line):
        out.append(desired)
        replaced = True
    else:
        out.append(line)
if not replaced:
    out.append(desired)
fd, tmp = tempfile.mkstemp(prefix=".hosts.candybar.", dir="/etc")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, "/etc/hosts")
except Exception:
    os.unlink(tmp)
    raise
PY
fi

# Configure NetworkManager hostname persistence drop-in
install -d -m 0755 /etc/NetworkManager/conf.d
install -m 0644 -o root -g root \
  "${REPO_DIR}/deploy/networkmanager/10-candybar-hostname.conf" \
  /etc/NetworkManager/conf.d/10-candybar-hostname.conf

# Configure systemd-resolved drop-in if resolved is present (prevents mDNS conflict with Avahi)
if systemctl list-unit-files systemd-resolved.service >/dev/null 2>&1; then
  install -d -m 0755 /etc/systemd/resolved.conf.d
  install -m 0644 -o root -g root \
    "${REPO_DIR}/deploy/resolved/10-candybar-mdns.conf" \
    /etc/systemd/resolved.conf.d/10-candybar-mdns.conf
fi

# Configure Avahi (backup original once)
if [[ -f /etc/avahi/avahi-daemon.conf && ! -f /etc/avahi/avahi-daemon.conf.candybar.bak ]]; then
  cp /etc/avahi/avahi-daemon.conf /etc/avahi/avahi-daemon.conf.candybar.bak
fi
install -d -m 0755 /etc/avahi /etc/avahi/services
install -m 0644 -o root -g root \
  "${REPO_DIR}/deploy/avahi/avahi-daemon.conf" \
  /etc/avahi/avahi-daemon.conf
install -m 0644 -o root -g "${SERVICE_USER}" \
  "${REPO_DIR}/deploy/avahi/candybar.service" \
  /etc/avahi/services/candybar.service
chgrp "${SERVICE_USER}" /etc/avahi/services
chmod 0775 /etc/avahi/services

install -d -m 0755 /etc/default
if [[ -f /etc/default/avahi-daemon && ! -f /etc/default/avahi-daemon.candybar.bak ]]; then
  cp /etc/default/avahi-daemon /etc/default/avahi-daemon.candybar.bak
fi
install -m 0644 -o root -g root \
  "${REPO_DIR}/deploy/avahi/default-avahi-daemon" \
  /etc/default/avahi-daemon

# Install least-privilege Polkit & D-Bus policies
install -d -m 0755 /etc/polkit-1/rules.d /etc/dbus-1/system.d
install -m 0644 -o root -g root \
  "${REPO_DIR}/deploy/polkit/50-candybar-wifi.rules" \
  /etc/polkit-1/rules.d/50-candybar-wifi.rules
install -m 0644 -o root -g root \
  "${REPO_DIR}/deploy/dbus/candybar-avahi.conf" \
  /etc/dbus-1/system.d/candybar-avahi.conf

# Install systemd unit
install -m 0644 -o root -g root \
  "${REPO_DIR}/deploy/systemd/candybar-wifi.service" \
  /etc/systemd/system/candybar-wifi.service

log "Reloading systemd, D-Bus, NetworkManager, and Avahi..."
systemctl daemon-reload
systemctl reload dbus.service >/dev/null 2>&1 || true
systemctl enable NetworkManager.service >/dev/null 2>&1 || true
systemctl reload-or-restart NetworkManager.service >/dev/null 2>&1 || true
systemctl enable avahi-daemon.service >/dev/null 2>&1 || true
systemctl restart avahi-daemon.service >/dev/null 2>&1 || true
if systemctl is-active --quiet systemd-resolved.service 2>/dev/null; then
  systemctl restart systemd-resolved.service >/dev/null 2>&1 || true
fi

systemctl enable candybar-wifi.service
if [[ "${NO_START}" -eq 0 ]]; then
  log "Starting candybar-wifi.service..."
  systemctl restart candybar-wifi.service
  sleep 1
  systemctl --no-pager status candybar-wifi.service || true
fi

log "Installation complete!"
log "  Config:      ${CFG_FILE}"
log "  Service:     sudo systemctl status candybar-wifi"
log "  Logs:        sudo journalctl -u candybar-wifi -f"
log "  Diagnostics: sudo candybar-wifi-diag"
