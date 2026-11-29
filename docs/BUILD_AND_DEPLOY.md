# Build, Cross-Compilation & Deployment Guide

## 1. Prerequisites on Target Raspberry Pi / Linux ARM64

Supported OSes:
- **Raspberry Pi OS Bookworm / Trixie (64-bit ARM64)** *(recommended)*
- **Ubuntu Server / Desktop 22.04+ / 24.04 ARM64** (with NetworkManager enabled)
- **Debian 12 / 13 ARM64**

System packages (installed automatically by `install.sh` on Debian/Ubuntu/RPi OS):
```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  network-manager dnsmasq-base avahi-daemon avahi-utils libnss-mdns nftables
```

> **Raspberry Pi Country Code (rfkill):** Ensure your Wi-Fi regulatory domain is set so the radio is not soft-blocked on first boot:
> ```bash
> sudo raspi-config nonint do_wifi_country US   # Replace US with your ISO-3166 country code
> sudo rfkill unblock wifi
> ```

---

## 2. Building (CI, Cross-Compilation, or Native)

### Option A: Automated GitHub Actions CI & Releases (Recommended)
- Every push / PR runs [`.github/workflows/ci.yml`](../.github/workflows/ci.yml): `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --all-targets`, shell script checks, and cross-compiled release tarballs for:
  - `linux-arm64-gnu` (`aarch64-unknown-linux-gnu.2.31` — Raspberry Pi OS 64-bit Bullseye/Bookworm/Trixie & Ubuntu ARM64)
  - `linux-arm64-musl` (`aarch64-unknown-linux-musl` — static ARM64 binary)
  - `linux-armv7-armhf-gnu` (`armv7-unknown-linux-gnueabihf.2.31` — 32-bit Raspberry Pi OS)
  - `linux-x86_64-gnu` (`x86_64-unknown-linux-gnu`)
- Pushing a version tag (`git tag v0.1.0 && git push origin v0.1.0`) triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml) and publishes ready-to-install tarballs + `SHA256SUMS` to GitHub Releases.

To deploy a prebuilt ARM64 tarball on Raspberry Pi:
```bash
tar -xzf candybar-wifi-*-linux-arm64-gnu.tar.gz
cd candybar-wifi-*-linux-arm64-gnu
sudo ./install.sh
```

### Option B: Fast Local ARM64 Cross-Compilation from x86_64 Host
Because `candybar-wifi` uses a **100% pure-Rust stack** (`tokio`, `zbus`, `axum`, `rust-embed`, `sd-notify`) with **zero C library dependencies**, cross-compiling for Raspberry Pi ARM64 requires no Debian ARM64 sysroot:

```bash
# Portable glibc 2.31+ (compatible with RPi OS Bullseye, Bookworm, Trixie, Ubuntu 20.04–24.04+)
rustup target add aarch64-unknown-linux-gnu
cargo install cargo-zigbuild
cargo zigbuild --release --target aarch64-unknown-linux-gnu.2.31
```

Or fully static musl binary:
```bash
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

### Option C: Native Build on Raspberry Pi (or x86_64 Linux)
```bash
cargo build --release
```
The optimized stripped binary is produced at `target/release/candybar-wifi` (~2.9 MB).

---

## 3. Installation & Service Management

```bash
sudo ./install.sh
```

Useful installer flags:
- `--skip-build`: Install prebuilt `target/release/candybar-wifi` without running `cargo` on the Pi.
- `--hostname my-candybar`: Set a device-specific hostname during install.
- `--ap-ssid CandyBar-Kitchen`: Set a custom provisioning AP SSID.
- `--no-start`: Install and enable the unit without starting it immediately.

### Service Control
```bash
sudo systemctl status candybar-wifi
sudo systemctl restart candybar-wifi
sudo systemctl stop candybar-wifi
sudo journalctl -u candybar-wifi -f
```

### Configuration & Validation
Edit `/etc/candybar/wifi.yaml` (must stay `0640 root:candybar` when `ap.password` is set), validate, and restart:
```bash
sudo candybar-wifi --config /etc/candybar/wifi.yaml validate-config
sudo systemctl restart candybar-wifi
```

### Uninstallation
```bash
sudo ./uninstall.sh           # Removes service & restores Avahi backups; preserves /etc/candybar & saved Wi-Fi
sudo ./uninstall.sh --purge   # Also removes /etc/candybar, /var/lib/candybar, and candybar user
```

---

## 4. Hardware Acceptance Test Plan (Raspberry Pi + Real Clients)

Run this checklist on physical Raspberry Pi hardware:

1. Boot Raspberry Pi without saved Wi-Fi (or out of range of saved Wi-Fi).
2. Confirm `CandyBar-Setup` AP broadcasts with WPA2-PSK and `192.168.4.1`.
3. Connect smartphone (iOS / Android) -> confirm automatic captive portal popup opens `http://192.168.4.1/`.
4. Open `http://candybar.local` -> confirm resolution to `192.168.4.1`.
5. Test an **incorrect password** first -> confirm AP returns within ~35s with `AUTH_FAILED` banner and one-tap Retry.
6. Submit valid home Wi-Fi credentials -> confirm AP stops, `dnsmasq` stops, `inet candybar_ap` table removed, dynamic DHCP IP assigned on home LAN.
7. From another device on the same LAN, open `http://candybar.local` -> confirm resolution to the Pi's dynamic DHCP IP.
8. Reboot Raspberry Pi (`sudo reboot`) -> verify hostname persists (`hostnamectl status`), Pi auto-connects via NetworkManager, and `candybar.local` resolves.
9. Test power-outage resilience: boot Pi with router off -> verify AP opens -> power router back on -> wait `idle_recovery_secs` (with 0 AP clients) -> verify Pi auto-reconnects to saved Wi-Fi!
10. Run `sudo candybar-wifi-diag` and confirm all critical checks pass.
