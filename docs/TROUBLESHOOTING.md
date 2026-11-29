# Troubleshooting Guide — CandyBar Wi-Fi Provisioning Service

Start by running the built-in diagnostic suite:
```bash
sudo candybar-wifi-diag
```

---

## 1. Captive Portal Doesn't Auto-Popup on Phone

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Phone joins `CandyBar-Setup` but shows no "Sign in to Wi-Fi" popup | Active **VPN** (especially Always-On / Kill Switch) on phone | Temporarily pause/disconnect VPN during Wi-Fi setup. |
| Browser hangs 15–30s or says "No internet" | Mobile data hijack (phone routes `192.168.4.1` over 4G/5G) | Tap **"Use this network as is"** (Android) / **"Use Without Internet"** (iOS), or briefly toggle Mobile Data off. |
| Browser opens `https://192.168.4.1` and fails | HTTPS-First mode tried port 443 | Explicitly type **`http://192.168.4.1`** (not `https://`). Verify `nft list table inet candybar_ap` has `tcp dport { 443, 853 } reject with tcp reset`. |
| Android Strict Private DNS fails to load `candybar.local` in Chrome | Strict DoT overrides browser DNS | Use direct IP **`http://192.168.4.1`** in AP mode. |

---

## 2. `candybar.local` Resolution Issues

### In AP Mode
1. Verify `dnsmasq` is listening **only** on `192.168.4.1:53` and `avahi-daemon` on `:5353`:
   ```bash
   sudo ss -tulnp | grep -E '(:53 |:5353 )'
   ```
2. Verify `/run/avahi-daemon/disabled-for-unicast-local` does **not** exist:
   ```bash
   ls -la /run/avahi-daemon/
   grep AVAHI_DAEMON_DETECT_LOCAL /etc/default/avahi-daemon
   ```
3. Verify `/etc/hosts` contains `127.0.1.1 candybar` and **never** `candybar.local`:
   ```bash
   grep -E '127\.0\.1\.1|\.local' /etc/hosts
   ```

### In Normal Wi-Fi Mode (STA)
- **Android 10 / 11:** Older Android versions lack native Bionic `.local` mDNS in Chrome. Use the Pi's DHCP IP or router-assigned local DNS name (`candybar.lan` — enabled via `ipv4.dhcp-send-hostname=true`).
- **Guest / Isolated Wi-Fi:** Client isolation blocks peer-to-peer multicast (`224.0.0.251`) and LAN traffic. Connect to a standard LAN SSID.
- **Hostname conflict (`candybar-2.local`):** Another CandyBar on the same LAN already owns `candybar.local`. Change `device.hostname` in `/etc/candybar/wifi.yaml` and restart `candybar-wifi`.
- **`brcmfmac` dropped multicast after mode switch:** Check IGMP membership (`FB0000E0` = `224.0.0.251`):
  ```bash
  grep -A3 wlan0 /proc/net/igmp
  sudo systemctl restart avahi-daemon
  ```
- **Collision with `systemd-resolved`:** Ensure `/etc/systemd/resolved.conf.d/10-candybar-mdns.conf` sets `MulticastDNS=no`.

---

## 3. AP Fails to Start (`NoWifiDevice` or `ApBackoff`)

1. **Wi-Fi Soft-Blocked (`rfkill`):** Fresh Raspberry Pi OS images block Wi-Fi until a regulatory country is configured:
   ```bash
   rfkill list
   sudo raspi-config nonint do_wifi_country US
   sudo rfkill unblock wifi
   ```
2. **Global `dnsmasq.service` port conflict:** `candybar-wifi` spawns its own AP-only `dnsmasq`. Ensure global `dnsmasq.service` is disabled:
   ```bash
   sudo systemctl disable --now dnsmasq
   ```
3. **Config permission failure:** If `candybar-wifi` refuses to start with `overly permissive mode`:
   ```bash
   sudo chown root:candybar /etc/candybar/wifi.yaml
   sudo chmod 0640 /etc/candybar/wifi.yaml
   ```
4. **UFW / firewalld blocking AP ports:** Remember that multiple `nftables` `input` chains are ANDed. If you enable `ufw`, allow AP provisioning ports on `wlan0`:
   ```bash
   sudo ufw allow in on wlan0 to any port 53,67,68,80,5353 proto udp
   sudo ufw allow in on wlan0 to any port 53,80 proto tcp
   ```

---

## 4. Wi-Fi Connection Succeeds on Router, but Reverts to AP Mode

If your target network is an **air-gapped LAN without internet access**, the default connectivity probe (`1.1.1.1:53`) will fail validation and roll back to AP mode. Set:
```yaml
network:
  connectivity_check: false
```
in `/etc/candybar/wifi.yaml` and restart `candybar-wifi`.
