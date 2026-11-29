# CandyBar Wi-Fi Provisioning Service (`candybar-wifi`)

A lightweight, production-grade Wi-Fi provisioning, captive portal, and mDNS hostname service engineered specifically for **Raspberry Pi (Zero 2 W, 3B+, 4B, 5, CM4)** and **Linux ARM64** devices.

## Key Features
- **Single Pure-Rust Binary (`tokio` `current_thread` + `zbus` + `axum` + `rust-embed`):** ~3–5 MB stripped ARM64 binary, ~5–9 MB RSS, ~20 ms cold start, zero runtime C library or CDN dependencies.
- **Native NetworkManager Orchestration:** Uses System D-Bus (`org.freedesktop.NetworkManager`) exclusively—preserves all saved Wi-Fi profiles, honors NetworkManager priorities & auto-reconnect, and never shells out to `nmcli`.
- **Power-Loss-Safe Provisioning:** Candidate STA profiles are activated **in memory** first (`persist: memory`), validated (DHCP IPv4 + connectivity check), and only committed to disk (`TO_DISK`) once verified. Auth failures delete only the failed candidate and immediately restore AP mode with a human-readable error.
- **Raspberry Pi `brcmfmac` Single-Radio Design:** Pre-AP Wi-Fi scanning, pause-AP-and-rescan refresh, AP `powersave` disabled, and idle auto-recovery (self-heals if the Pi boots faster than a router after a power outage).
- **Cross-Platform Captive Portal:** AP-scoped `dnsmasq` wildcard DNS + `nftables` fast-reject on TCP/UDP 443 & 853 + HTTP `302 Found -> http://192.168.4.1/` probe interception (Android, iOS/iPadOS, macOS, Windows 10/11, Linux) + RFC 8910/8908 API.
- **First-Class Hostname & `.local` Discovery:** `candybar.local` works in **both** AP mode (`192.168.4.1`) and normal Wi-Fi mode (dynamic DHCP IP) via `systemd-hostnamed` + atomic `/etc/hosts` + Avahi D-Bus + AP `addn-hosts` without `.local` SOA conflicts.
- **Offline-First CandyBar Web UI:** Responsive, mobile-first (`320px+`), light/dark-aware, strict CSP, XSS-safe Vanilla HTML/CSS/JS (~27 KB uncompressed) embedded directly in the binary.

## Quick Start

```bash
sudo ./install.sh
sudo systemctl status candybar-wifi
sudo candybar-wifi-diag
```

## Documentation
- [System Architecture & Language Comparison](docs/ARCHITECTURE.md)
- [Build, Cross-Compilation & Deployment](docs/BUILD_AND_DEPLOY.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md)

## Running Automated Tests
```bash
cargo test
```
For privileged Linux network-namespace (`dnsmasq` + `nftables`) verification:
```bash
cargo build --release && sudo ./scripts/test-netns.sh
```
