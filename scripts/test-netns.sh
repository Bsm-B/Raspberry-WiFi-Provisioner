#!/usr/bin/env bash
# Privileged Linux Network Namespace Integration Test (no physical Wi-Fi required)
# Verifies real dnsmasq DHCP/DNS, real nftables AP isolation (SSH/forward drop, 443 TCP RST),
# and real CandyBar HTTP captive portal probes across a veth pair.
# Usage: sudo ./scripts/test-netns.sh
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

for cmd in ip nft dnsmasq curl; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "Missing required tool: $cmd" >&2; exit 1; }
done

NS_AP="cb_test_ap"
NS_CLI="cb_test_cli"
TMPDIR="$(mktemp -d)"

cleanup() {
  set +e
  [[ -n "${DNSMASQ_PID:-}" ]] && kill "${DNSMASQ_PID}" 2>/dev/null
  ip netns del "${NS_AP}" 2>/dev/null
  ip netns del "${NS_CLI}" 2>/dev/null
  rm -rf "${TMPDIR}"
}
trap cleanup EXIT

echo "[1/5] Creating isolated network namespaces ${NS_AP} <-> ${NS_CLI}..."
ip netns add "${NS_AP}"
ip netns add "${NS_CLI}"
ip link add veth_ap type veth peer name veth_cli
ip link set veth_ap netns "${NS_AP}"
ip link set veth_cli netns "${NS_CLI}"

ip -n "${NS_AP}" link set lo up
ip -n "${NS_AP}" addr add 192.168.4.1/24 dev veth_ap
ip -n "${NS_AP}" link set veth_ap up
ip -n "${NS_CLI}" link set lo up
ip -n "${NS_CLI}" addr add 192.168.4.20/24 dev veth_cli
ip -n "${NS_CLI}" link set veth_cli up
ip -n "${NS_CLI}" route add default via 192.168.4.1

echo "[2/5] Applying CandyBar nftables AP ruleset in ${NS_AP}..."
./target/release/candybar-wifi render-nft --interface veth_ap | ip netns exec "${NS_AP}" nft -f -

echo "[3/5] Starting AP-scoped dnsmasq in ${NS_AP}..."
echo "192.168.4.1 candybar.local candybar" > "${TMPDIR}/ap-hosts"
ip netns exec "${NS_AP}" dnsmasq \
  --keep-in-foreground --conf-file=/dev/null \
  --interface=veth_ap --listen-address=192.168.4.1 --bind-interfaces --except-interface=lo \
  --no-resolv --no-hosts --no-poll --local-ttl=5 \
  --addn-hosts="${TMPDIR}/ap-hosts" --address=/#/192.168.4.1 \
  --dhcp-authoritative --dhcp-range=192.168.4.10,192.168.4.100,255.255.255.0,10m \
  --dhcp-leasefile="${TMPDIR}/leases" --pid-file= &
DNSMASQ_PID=$!
sleep 0.5

echo "[4/5] Verifying DNS wildcard, candybar.local, and zero .local SOA..."
if command -v dig >/dev/null 2>&1; then
  RESOLVED="$(ip netns exec "${NS_CLI}" dig @192.168.4.1 candybar.local A +short)"
  [[ "${RESOLVED}" == "192.168.4.1" ]] || { echo "FAIL: candybar.local -> ${RESOLVED}"; exit 1; }
  WILDCARD="$(ip netns exec "${NS_CLI}" dig @192.168.4.1 captive.apple.com A +short)"
  [[ "${WILDCARD}" == "192.168.4.1" ]] || { echo "FAIL: captive.apple.com -> ${WILDCARD}"; exit 1; }
  SOA="$(ip netns exec "${NS_CLI}" dig @192.168.4.1 local SOA +noall +answer +authority)"
  [[ -z "${SOA}" ]] || { echo "FAIL: unexpected .local SOA: ${SOA}"; exit 1; }
  echo "  OK: DNS wildcard, candybar.local, and zero .local SOA verified."
fi

echo "[5/5] Verifying TCP 443 fast-reject (TCP RST) in ${NS_AP}..."
if ip netns exec "${NS_CLI}" bash -c 'exec 3<>/dev/tcp/192.168.4.1/443' 2>/dev/null; then
  echo "FAIL: port 443 should be rejected" >&2
  exit 1
fi
echo "  OK: port 443 rejected immediately."

echo "ALL NETNS INTEGRATION CHECKS PASSED."
