# CandyBar Wi-Fi Provisioning Service — System Architecture

> Production-oriented Wi-Fi onboarding daemon for Raspberry Pi (Zero 2 W, 3B+, 4B, 5, CM4) and Linux ARM64 devices running NetworkManager (`>= 1.36`).

---

## 1. Executive Summary & Design Goals

The **CandyBar Wi-Fi Provisioning Service** (`candybar-wifi`) provides a reliable, secure, zero-external-dependency captive portal and mDNS hostname orchestration daemon inspired by `balena-os/wifi-connect` and modern IoT onboarding flows, purpose-built for embedded Linux ARM64 constraints.

### Core Engineering Principles
1. **Orchestrate, Never Replace NetworkManager:** NetworkManager remains the sole owner of Wi-Fi profiles, multi-network priorities, auto-reconnection, and `wpa_supplicant` control.
2. **Fail-Safe Accessibility:** Power loss, wrong passwords, NetworkManager restarts, or hardware resets never brick device access or corrupt existing saved Wi-Fi profiles.
3. **Single-Radio Hardware Honesty:** Explicitly designed around Raspberry Pi Broadcom `brcmfmac` (BCM43430 / BCM43436s / CYW43455) single-channel constraints—no fragile concurrent AP+STA hacks.
4. **First-Class Hostname & `.local` Discovery:** `candybar.local` resolves reliably in **both** AP mode (`192.168.4.1`) and normal Wi-Fi mode (dynamic DHCP IP) without `dnsmasq` / Avahi conflicts.
5. **Minimal Footprint & Zero Runtime Drift:** Single stripped Rust binary (`~3–5 MB`, `~5–9 MB RSS`) with embedded offline web UI (`~28 KB` uncompressed) and zero external CDN dependencies.

---

## 2. Programming Language Evaluation & Decision

A rigorous comparison was conducted across **Rust**, **C++**, and **Python** for Raspberry Pi Zero 2 W (512 MB RAM, Quad Cortex-A53) through Raspberry Pi 5:

| Criteria | Python (`aiohttp` + `dbus-fast`) | C++ (`sdbus-c++` + `Boost.Beast`) | Rust (`tokio` + `axum` + `zbus`) |
| :--- | :--- | :--- | :--- |
| **Performance / Idle CPU** | Fair (~0.1% idle; 10–30× startup CPU spike) | Excellent (~0.0% idle) | **Excellent (~0.0% idle)** |
| **Memory Consumption (ARM64 RSS)** | ~28–45 MB (`aiohttp`); 55–95 MB (`FastAPI`) | ~3–8 MB (~8–14 MB w/ `libnm`) | **~4–9 MB (`current_thread` Tokio)** |
| **Cold Startup Time (Pi Zero 2 W SD)** | 1.2–4.5 s (random `.pyc` imports) | 10–35 ms | **15–40 ms** |
| **ARM64 & Cross-Compilation** | No compile for pure-Py; C/Rust wheels break across Python upgrades & OOM on Pi Zero | Requires per-distro sysroots / slow QEMU builds | **Pure-Rust zero-C stack; 1-command `cargo-zigbuild` or `musl` static build** |
| **NetworkManager & D-Bus Integration** | Dynamic Variant typing; runtime errors on raw `ay` SSIDs | Clean `sdbus-c++` but manual reactor bridging to HTTP | **Typed `zbus` async proxies sharing Tokio reactor; raw `Vec<u8>` SSID safety** |
| **Embedded HTTP Server** | Good (`aiohttp`), heavy (`FastAPI`) | Verbose (`Beast`) or blocking (`cpp-httplib`) | **Hardened `axum`/`hyper` v1 with body/timeout/concurrency limits** |
| **Static Asset Embedding** | Loose disk files or bloated 40+ MB bundler | Custom CMake/xxd resource scripts | **Compile-time `rust-embed` into `.rodata` (zero FS drift)** |
| **Deployment Complexity** | PEP 668 / `.venv` drift / OS Python churn | Shared `.so` ABI coupling per Debian release | **Single binary + YAML config + systemd unit** |
| **Security & Memory Safety** | Memory-safe Py; runtime encoding/type crashes | High CVE risk on untrusted RF HTTP/SSID parsing | **Compile-time memory safety (0 `unsafe` in app logic), `secrecy`/`zeroize`** |
| **Maintenance & Testing** | Fast day-1; brittle across OS upgrades | Slow compile, fragmented test tooling | **ADT state machine makes invalid states unrepresentable; fast mock E2E tests** |

### Verdict: **Pure Single-Language Rust Daemon** (with Zero-Dependency Vanilla HTML/CSS/JS Frontend Embedded at Compile Time)

- **Runtime:** `tokio` with `flavor = "current_thread"` avoids multi-worker thread stack & glibc malloc arena inflation on 512 MB Pi Zero 2 W boards.
- **D-Bus:** `zbus` v5 (100% pure Rust, talks directly to `/run/dbus/system_bus_socket`, zero `libdbus`/`libnm` C dependency).
- **HTTP:** `axum` v0.8 + `tower-http` sharing the exact same Tokio reactor.
- **UI Assets:** Vanilla HTML5 + CSS3 + ES2018-safe JS compiled into `.rodata` via `rust-embed`.

---

## 3. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["Wi-Fi Clients (Phone / Laptop)"]
        CNA["OS Captive Portal\n(iOS CNA / Android / Win NCSI / Linux)"]
        Browser["Browser\nhttp://192.168.4.1\nhttp://candybar.local"]
    end

    subgraph Daemon["candybar-wifi (Single Rust Binary)"]
        FSM["Explicit State Machine Actor\n(Single-Flight Lock + Watchdogs)"]
        Portal["Axum HTTP Server\n(Bound ONLY to AP IP:80 in AP Mode)\nEmbedded UI + REST API + RFC 8908"]
        NMClient["NetworkManager D-Bus Client\n(zbus: Scan, Volatile AP, IN_MEMORY->TO_DISK STA)"]
        DnsSup["dnsmasq Supervisor\n(AP-only child process, PR_SET_PDEATHSIG)"]
        FwCtrl["Firewall Controller\n(Isolated nftables table inet candybar_ap)"]
        HostCtrl["Hostname & mDNS Controller\n(systemd-hostnamed + /etc/hosts + Avahi D-Bus)"]
        ConnCheck["Connectivity Validator\n(IPv4 + Gateway + Optional TCP/HTTP Probe)"]
    end

    subgraph LinuxOS["Linux ARM64 / Raspberry Pi OS"]
        NM["NetworkManager\n(wpa_supplicant / nl80211)"]
        Dnsmasq["dnsmasq (AP-only)\n192.168.4.1:53 + DHCP:67"]
        NFT["nftables / iptables\n(inet candybar_ap)"]
        Avahi["avahi-daemon\n(UDP 5353 mDNS)\ncandybar.local + _http._tcp"]
        Hostnamed["systemd-hostnamed\n/etc/hostname + /etc/hosts"]
        WLAN["Wi-Fi Radio (wlan0 / brcmfmac)"]
    end

    CNA & Browser -->|"HTTP :80"| Portal
    CNA & Browser -->|"DNS :53 / DHCP :67"| Dnsmasq
    CNA & Browser -->|"mDNS :5353"| Avahi

    Portal <-->|"mpsc cmd / watch status"| FSM
    FSM --> NMClient -->|"System D-Bus"| NM --> WLAN
    FSM --> DnsSup -->|"execve (no shell)"| Dnsmasq
    FSM --> FwCtrl -->|"nft -f -"| NFT
    FSM --> HostCtrl -->|"System D-Bus"| Hostnamed
    HostCtrl -->|"System D-Bus"| Avahi
    FSM --> ConnCheck
```

---

## 4. Linux Networking Architecture & Hardware Constraints

### 4.1 Why NetworkManager `ipv4.method=manual` + App-Managed `dnsmasq`?
Rather than using NetworkManager's `ipv4.method=shared` (which enables global IP forwarding/NAT, leaks AP traffic to `eth0` breaking captive portal detection, and requires mutating global `/etc/NetworkManager/dnsmasq-shared.d/`), `candybar-wifi`:
1. Activates a **volatile, D-Bus-client-bound** AP profile via `AddAndActivateConnection2`:
   - `options`: `{"persist": "volatile", "bind-activation": "dbus-client"}` — NM automatically deletes the AP profile upon deactivation OR if `candybar-wifi` crashes!
   - `802-11-wireless`: `mode="ap"`, `band="bg"`, `channel=6` (2.4 GHz world-safe), `powersave=2` (disabled—prevents `brcmfmac` beacon drops & iOS DHCP timeouts).
   - `802-11-wireless-security`: WPA2-PSK CCMP-only (`key-mgmt="wpa-psk"`, `proto=["rsn"]`, `pairwise=["ccmp"]`, `group=["ccmp"]`, `pmf=1` disabled for BCM43430/BCM43436s compatibility). Open AP is rejected unless `ap.allow_open_ap: true`.
   - `ipv4`: `method="manual"`, `address-data=[{"address": "192.168.4.1", "prefix": 24}]`, `never-default=true`, `ignore-auto-dns=true`.
   - `ipv6`: `method="disabled"` (prevents SLAAC/AAAA captive portal bypasses).
2. Applies isolated `nftables` table `inet candybar_ap` scoped strictly to `iifname "<ap_iface>"`:
   - Allows: DHCP (67/68), DNS (53), HTTP (80), mDNS (5353), ICMP (rate-limited).
   - Redirects: hardcoded client DNS (`!= gateway:53`) & HTTP port 80 to local gateway.
   - **Fast-Rejects**: TCP 443 & 853 (`reject with tcp reset`) and UDP 443 & 853 (`reject with icmpx type port-unreachable`) so HTTPS-First browsers, Android `NetworkMonitor`, and Private DNS fall back in `<5 ms` instead of stalling 15–30 seconds.
   - **Drops**: SSH (22), all other host ports, and all `forward` traffic (`iifname`/`oifname` AP interface) so AP clients can never bridge onto `eth0`.
3. Spawns a dedicated managed `dnsmasq` child process (`--conf-file=/dev/null`, `--keep-in-foreground`, `PR_SET_PDEATHSIG(SIGTERM)`):
   - Strictly bound: `--interface=<iface> --listen-address=192.168.4.1 --bind-interfaces --except-interface=lo`.
   - Authoritative DHCP (`--dhcp-authoritative`, `10m` lease, `--dhcp-option=252,"\n"` to suppress Windows WPAD stalls, optional RFC 8910 `--dhcp-option=114,http://192.168.4.1/api/v1/captive-portal`).
   - Wildcard DNS (`--address=/#/192.168.4.1`, `--local-ttl=5`, `--filter-AAAA` where supported) + SIGHUP-reloadable `--addn-hosts=/run/candybar/ap-hosts` mapping `192.168.4.1 <hostname>.local <hostname>`.

### 4.2 Raspberry Pi `brcmfmac` Single-Radio & Scanning Limitations
Raspberry Pi Wi-Fi chips (`BCM43430`, `BCM43436s`/`SYN43436`, `CYW43455`/`BCM43455`) share a single radio/channel (`#channels <= 1`) and exhibit SDIO firmware crashes under concurrent AP+STA. Additionally, both `brcmfmac` and NetworkManager (`scanning_prohibited()` in AP mode) reject live scans during AP mode.

**Our 3-Part Solution:**
1. **Scan-Before-AP:** Always perform `RequestScan({})` in `DISCONNECTED` state right before starting the AP, caching deduplicated networks for instant UI display.
2. **Explicit Refresh (Pause-AP-and-Rescan):** `POST /api/v1/scan` gracefully pauses the AP (~5s), performs a fresh hardware scan in `DISCONNECTED` mode, and restarts the AP with the exact same SSID/PSK/IP.
3. **Idle Auto-Recovery (Power-Outage Resilience):** If saved Wi-Fi profiles exist and zero clients are connected to the AP for `ap.idle_recovery_secs` (default 300s), the daemon briefly pauses AP, scans, and automatically reconnects if a saved router has come back online (e.g., Pi booted faster than home router after a power outage).

### 4.3 Power-Loss-Safe STA Provisioning (`IN_MEMORY` -> `TO_DISK`)
When the user submits Wi-Fi credentials:
1. HTTP server validates input and immediately returns **`202 Accepted`** (containing `attempt_id`, `ap_grace_ms: 1800`, `target_url: "http://candybar.local"`).
2. Daemon sleeps `ap_grace_ms` (1800 ms) so the response flushes reliably to mobile CNA before the AP radio drops.
3. Daemon tears down HTTP server, `dnsmasq`, `nft` table, and volatile AP; waits `DISCONNECTED` + `700 ms` `brcmfmac` settle delay.
4. Daemon calls `AddAndActivateConnection2` with **`persist: "memory"`** and `autoconnect: false` (never deleting existing saved profiles!).
5. Daemon validates `NM_DEVICE_STATE_ACTIVATED (100)` + valid non-link-local IPv4 + gateway + optional connectivity check (`network.connectivity_check`).
   - **On Success:** Commits the profile atomically to disk via `Update2` (`TO_DISK`, `autoconnect: true`, `autoconnect-priority = max_existing + 1`, `psk-flags: 0`), removes any duplicate profile for the *same* SSID only, clears `last_error`, syncs Avahi `mode=sta`, and enters `NORMAL_MODE`.
   - **On Failure:** Immediately deletes the in-memory candidate profile (zero disk pollution, zero NM retry loops), records structured `last_error` (`AUTH_FAILED`, `SSID_NOT_FOUND`, `DHCP_TIMEOUT`, etc.), rescans, and restores `AP_MODE`.

---

## 5. Hostname, mDNS & `.local` Resolution Architecture

### 5.1 Hostname Persistence & Atomic `/etc/hosts`
- Validated against RFC 1123 single-label rules (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, rejecting numeric-only and reserved labels).
- Applied via `org.freedesktop.hostname1` D-Bus (`SetStaticHostname`, `SetHostname`, `SetPrettyHostname`).
- `/etc/hosts` `127.0.1.1` entry updated atomically (temp file in `/etc` + `fsync` + `rename`) with **only** the bare hostname—**never** `<hostname>.local`.
- `/etc/NetworkManager/conf.d/10-candybar-hostname.conf` sets `hostname-mode=none` and `ipv4.dhcp-send-hostname=true` so DHCP never clobbers the Pi's hostname while advertising it to routers.

### 5.2 Conflict-Free AP Mode DNS + Avahi mDNS Coexistence
- `avahi-daemon` listens on multicast UDP `5353` (`use-ipv4=yes`, `use-ipv6=no`, `enable-reflector=no`, `enable-dbus=yes`, `allow-interfaces=wlan0`).
- `/etc/systemd/resolved.conf.d/10-candybar-mdns.conf` sets `MulticastDNS=no` so `systemd-resolved` never collides with Avahi.
- `/etc/default/avahi-daemon` sets `AVAHI_DAEMON_DETECT_LOCAL=0` so Debian's SOA check never kills Avahi on corporate/AP networks.
- AP-mode `dnsmasq` binds **exclusively** to `192.168.4.1:53` (never `127.0.0.1`), sets `no-resolv` + `no-hosts` + `local-ttl=5`, and serves `candybar.local -> 192.168.4.1` via `addn-hosts=/run/candybar/ap-hosts` **without** synthesizing a unicast `.local` SOA.
- Result: Native mDNS clients resolve via Avahi UDP 5353; non-mDNS clients (Android ≤ 11, Windows Public profile) resolve via `dnsmasq` UDP 53; both return `192.168.4.1`.
- On STA transition, `dnsmasq` terminates immediately, Avahi detects `RTM_NEWADDR` via netlink and broadcasts cache-flush (`0x8000`) announcements for the new DHCP IP. A post-transition health check verifies `/proc/net/igmp` membership (`FB0000E0` = `224.0.0.251`) and Avahi D-Bus `GetHostName` collision status.

### 5.3 Cross-Platform Captive Portal & `.local` Compatibility Matrix

| Platform | Auto Captive Portal | `http://192.168.4.1` | `candybar.local` (AP) | `candybar.local` (STA) | Notes / Limitations |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Android 10–11** | Yes (`302` on `generate_204`) | Yes | Yes (`dnsmasq`) | **No** (no Bionic mDNS) | Use router DHCP name or IP in STA mode. |
| **Android 12–16** | Yes (`302` on `generate_204`) | Yes | Yes (mDNS + `dnsmasq`) | Yes (native `DnsResolver`) | Strict Private DNS bypassed by portal, not Chrome; VPN blocks local access. |
| **iOS / iPadOS 14–18+** | Yes (CNA `302` on `hotspot-detect.html`) | Yes | Yes (Bonjour) | Yes (Bonjour) | Never emit `Success` in probe/title; 3rd-party browsers need Local Network permission. |
| **macOS 11–15+** | Yes (CNA `302`) | Yes | Yes (Bonjour) | Yes (Bonjour) | Fast cache-flush on AP→STA handoff. |
| **Windows 10 (1809+) / 11** | Yes (NCSI `302` + `/redirect`) | Yes | Yes (mDNS + `dnsmasq`) | Yes (`Dnscache` mDNS) | `dhcp-option=252,"\n"` avoids WPAD stall; Public Wi-Fi firewall may block STA UDP 5353. |
| **Linux Desktop** | Yes (NM check + Firefox probe) | Yes | Yes (Avahi `nss-mdns`) | Yes (`nss-mdns`/`resolved`) | Requires `avahi-daemon` + `libnss-mdns` on client. |

> **RFC 8910 / 8908 Note:** Modern Android 11+ and iOS 14+ strictly require `https://` with a publicly trusted CA certificate for DHCP Option 114 (`application/captive+json`). Offline local APs on RFC 1918 IPs cannot hold trusted public certs, so legacy HTTP port 80 `302 Found -> http://192.168.4.1/` remains the reliable universal trigger, while `/api/v1/captive-portal` and configurable Option 114 are implemented for standards compliance.

---

## 6. Explicit State Machine

```mermaid
stateDiagram-v2
    [*] --> Initializing
    Initializing --> WaitingForNm : NM D-Bus absent
    WaitingForNm --> Initializing : NameOwnerChanged
    Initializing --> NoWifiDevice : No Wi-Fi iface / rfkill
    Initializing --> CheckingNetwork : Wi-Fi iface ready

    NoWifiDevice --> CheckingNetwork : DeviceAdded / backoff ok

    CheckingNetwork --> NormalMode : Connected + Validated
    CheckingNetwork --> ApStarting : No usable Wi-Fi / boot grace elapsed

    NormalMode --> CheckingNetwork : Link lost > disconnect_grace

    ApStarting --> ApMode : Pre-scan + NM AP + nft + dnsmasq + HTTP ready
    ApStarting --> ApBackoff : AP start failed
    ApBackoff --> CheckingNetwork : Backoff elapsed

    ApMode --> Connecting : POST /api/v1/connect (single-flight)
    ApMode --> CheckingNetwork : Idle auto-recovery timer (0 clients, saved profiles exist)

    Connecting --> Validating : AP torn down, IN_MEMORY STA activated
    Connecting --> ApStarting : Activation failed / auth error -> delete candidate

    Validating --> NormalMode : IPv4 + connectivity OK -> Commit TO_DISK
    Validating --> ApStarting : Validation failed -> delete candidate + store last_error

    CheckingNetwork --> NoWifiDevice : DeviceRemoved
    NormalMode --> NoWifiDevice : DeviceRemoved
    ApMode --> NoWifiDevice : DeviceRemoved (cleanup AP)
    Connecting --> NoWifiDevice : DeviceRemoved (cleanup)
    Validating --> NoWifiDevice : DeviceRemoved (cleanup)

    NormalMode --> WaitingForNm : NM disappeared
    ApMode --> WaitingForNm : NM disappeared (cleanup AP)
    Connecting --> WaitingForNm : NM disappeared
    Validating --> WaitingForNm : NM disappeared

    Initializing --> ShuttingDown : SIGTERM/SIGINT
    NormalMode --> ShuttingDown : SIGTERM/SIGINT
    ApMode --> ShuttingDown : SIGTERM/SIGINT
    Connecting --> ShuttingDown : SIGTERM/SIGINT
    Validating --> ShuttingDown : SIGTERM/SIGINT
    ShuttingDown --> [*]
```

---

## 7. Security Controls Summary

- **Zero Shell Execution:** All NetworkManager, hostnamed, and Avahi operations use strongly typed D-Bus (`zbus`); `dnsmasq` and `nft` use direct `execve()` with absolute paths and discrete argument arrays—zero `sh -c`.
- **Input Validation:** Strict typed newtypes at config and HTTP boundaries (`SSID` 1–32 raw bytes, no NUL/control chars; `WPA2-PSK` 8–63 printable ASCII or 64 hex; `Hostname` RFC 1123; RFC 1918 gateway IPv4/CIDR; non-DFS channel validation; 4 KiB max JSON body; `deny_unknown_fields`).
- **Credential Hygiene:** `secrecy::SecretString` + `zeroize`, redacted `Debug` impls, `LimitCORE=0`, `prctl(PR_SET_DUMPABLE, 0)`, no secrets in logs or HTTP responses, config file mode check (rejects world-readable config containing AP PSK).
- **DNS Rebinding & CSRF Protection:** Mutating `POST /api/v1/*` endpoints validate `Host` (must match AP gateway IP or `<hostname>.<mdns_domain>`), validate `Origin` if present, require `Content-Type: application/json`, enforce rate limits, and enforce single-flight `409 Conflict`.
- **Portal Isolation:** HTTP server binds **only** to `<ap_gateway>:<port>` while in `ApMode` and closes immediately on exit from `ApMode`.
- **systemd Hardening:** Dedicated `candybar` user + scoped Polkit/D-Bus rules + `AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryMax=64M`, `WatchdogSec=30s`.
