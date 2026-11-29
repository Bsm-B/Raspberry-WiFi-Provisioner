use std::fs;
use std::path::Path;

use crate::config::Config;
use crate::hostname::{check_igmp_mdns_membership, HostnameController, LinuxHostnameController};
use crate::network::nm_dbus::NmDbusBackend;
use crate::network::NetworkBackend;

/// Run a non-destructive diagnostic check of the host environment and print a clear report.
pub async fn run_diagnostics(config_path: &Path) -> i32 {
    let mut failures = 0u32;
    println!("=== CandyBar Wi-Fi Provisioning Diagnostics ===");
    println!("Version: {}", env!("CARGO_PKG_VERSION"));
    println!("Config:  {}", config_path.display());
    println!();

    // 1. Config check
    let cfg = match Config::load_from_path(config_path, true) {
        Ok(c) => {
            println!(
                "[OK]   Configuration validated (hostname={}, ap.ssid={}, gateway={})",
                c.device.fqdn(),
                c.ap.ssid,
                c.ap.gateway
            );
            c
        }
        Err(e) => {
            println!("[FAIL] Configuration error: {e}");
            failures += 1;
            Config::default()
        }
    };

    // 2. Required binaries
    for (name, path) in [
        ("dnsmasq", &cfg.runtime.dnsmasq_bin),
        ("nft", &cfg.runtime.nft_bin),
    ] {
        if path.exists() {
            println!("[OK]   Binary {name} found at {}", path.display());
        } else {
            println!("[WARN] Binary {name} not found at {}", path.display());
            if name == "dnsmasq" {
                failures += 1;
            }
        }
    }

    // 3. /etc/hosts hygiene
    if let Ok(hosts) = fs::read_to_string("/etc/hosts") {
        let has_local_leak = hosts.lines().any(|l| {
            let trimmed = l.trim();
            !trimmed.starts_with('#') && trimmed.contains(".local")
        });
        if has_local_leak {
            println!("[WARN] /etc/hosts contains a .local entry — remove .local from /etc/hosts so mDNS works properly");
        } else {
            println!("[OK]   /etc/hosts has no .local entries");
        }
    }

    // 4. Debian Avahi kill-switch check
    if Path::new("/run/avahi-daemon/disabled-for-unicast-local").exists() {
        println!("[FAIL] Avahi is disabled by /run/avahi-daemon/disabled-for-unicast-local (set AVAHI_DAEMON_DETECT_LOCAL=0)");
        failures += 1;
    } else {
        println!("[OK]   Avahi unicast-local kill-switch not triggered");
    }

    // 5. NetworkManager D-Bus & Wi-Fi device
    let mut detected_iface = cfg.network.interface.clone();
    match NmDbusBackend::connect_system().await {
        Ok(nm) => {
            if nm.is_nm_running().await {
                println!("[OK]   NetworkManager reachable on System D-Bus");
                match nm.find_wifi_device(&cfg.network.interface).await {
                    Ok(dev) => {
                        println!(
                            "[OK]   Wi-Fi device: {} (driver={}, supports_ap={}, state={})",
                            dev.interface, dev.driver, dev.supports_ap, dev.state
                        );
                        detected_iface = dev.interface.clone();
                        if !dev.supports_ap {
                            println!(
                                "[FAIL] Wi-Fi device {} reports no AP capability",
                                dev.interface
                            );
                            failures += 1;
                        }
                        if let Ok(st) = nm.get_wifi_status(&dev.object_path).await {
                            println!(
                                "[INFO] Wi-Fi status: connected={}, ap_mode={}, ssid={:?}, ipv4={:?}",
                                st.connected, st.is_ap_mode, st.ssid, st.ipv4
                            );
                        }
                    }
                    Err(e) => {
                        println!("[FAIL] Wi-Fi device discovery: {e}");
                        failures += 1;
                    }
                }
                if let Ok(profiles) = nm.list_saved_wifi_profiles().await {
                    let sta_count = profiles.iter().filter(|p| !p.is_ap).count();
                    println!("[INFO] Saved NetworkManager Wi-Fi profiles: {sta_count}");
                }
            } else {
                println!("[FAIL] NetworkManager is not running on System D-Bus");
                failures += 1;
            }
        }
        Err(e) => {
            println!("[FAIL] System D-Bus connection failed: {e}");
            failures += 1;
        }
    }

    // 6. Hostname / Avahi mDNS check
    let host_ctrl = LinuxHostnameController::default();
    let hs = host_ctrl
        .query_status(
            &cfg.device.hostname,
            cfg.device.mdns_enabled,
            &cfg.device.mdns_domain,
            &detected_iface,
        )
        .await;
    println!(
        "[INFO] Hostname: configured={}, active_mdns={}, fqdn={}, conflict={}",
        hs.configured_hostname, hs.active_mdns_hostname, hs.active_fqdn, hs.conflict_detected
    );
    if !detected_iface.is_empty() {
        let joined = check_igmp_mdns_membership(&detected_iface);
        println!(
            "[{}] mDNS multicast 224.0.0.251 on {detected_iface}: {}",
            if joined { "OK  " } else { "WARN" },
            if joined { "joined" } else { "not joined" }
        );
    }

    println!();
    if failures == 0 {
        println!("Result: ALL CRITICAL CHECKS PASSED");
        0
    } else {
        println!("Result: {failures} CRITICAL CHECK(S) FAILED");
        1
    }
}
