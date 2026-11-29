use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::timeout;
use tracing::{debug, info, warn};
use zbus::{Connection, Proxy};

use crate::config::{atomic_write_file, validate_hostname};
use crate::error::CandyBarError;

const HOSTNAME1_DEST: &str = "org.freedesktop.hostname1";
const HOSTNAME1_PATH: &str = "/org/freedesktop/hostname1";
const HOSTNAME1_IFACE: &str = "org.freedesktop.hostname1";

const AVAHI_DEST: &str = "org.freedesktop.Avahi";
const AVAHI_PATH: &str = "/";
const AVAHI_SERVER_IFACE: &str = "org.freedesktop.Avahi.Server";

const HOSTS_MANAGED_MARKER: &str = "# managed-by: candybar";
const AVAHI_SERVICE_PATH: &str = "/etc/avahi/services/candybar.service";

/// Status of hostname and Avahi mDNS advertisement, including collision detection.
#[derive(Debug, Clone)]
pub struct HostnameStatus {
    pub configured_hostname: String,
    pub active_mdns_hostname: String,
    pub active_fqdn: String,
    pub conflict_detected: bool,
    pub multicast_joined: bool,
}

#[async_trait]
pub trait HostnameController: Send + Sync {
    /// Apply and persist the configured hostname (`hostname1` D-Bus + atomic `/etc/hosts` + Avahi `SetHostName`).
    async fn apply_hostname(
        &self,
        hostname: &str,
        pretty_name: &str,
        mdns_enabled: bool,
        mdns_domain: &str,
    ) -> Result<HostnameStatus, CandyBarError>;

    /// Sync Avahi `_http._tcp` service TXT record (`mode=ap` vs `mode=sta`) and verify multicast health.
    async fn sync_mode(
        &self,
        hostname: &str,
        mdns_enabled: bool,
        mdns_domain: &str,
        interface: &str,
        mode: &str,
        portal_port: u16,
    ) -> Result<HostnameStatus, CandyBarError>;

    /// Query current Avahi active hostname to detect `.local` naming conflicts (e.g., `candybar-2`).
    async fn query_status(
        &self,
        configured_hostname: &str,
        mdns_enabled: bool,
        mdns_domain: &str,
        interface: &str,
    ) -> HostnameStatus;
}

/// Production Linux hostname & Avahi mDNS controller.
pub struct LinuxHostnameController {
    hosts_path: PathBuf,
    avahi_service_path: PathBuf,
}

impl Default for LinuxHostnameController {
    fn default() -> Self {
        Self {
            hosts_path: PathBuf::from("/etc/hosts"),
            avahi_service_path: PathBuf::from(AVAHI_SERVICE_PATH),
        }
    }
}

impl LinuxHostnameController {
    pub fn with_paths(hosts_path: PathBuf, avahi_service_path: PathBuf) -> Self {
        Self {
            hosts_path,
            avahi_service_path,
        }
    }

    async fn apply_systemd_hostname(
        &self,
        hostname: &str,
        pretty_name: &str,
    ) -> Result<(), CandyBarError> {
        let conn = Connection::system()
            .await
            .map_err(|e| CandyBarError::Hostname(format!("D-Bus connect failed: {e}")))?;
        let proxy = Proxy::new(&conn, HOSTNAME1_DEST, HOSTNAME1_PATH, HOSTNAME1_IFACE)
            .await
            .map_err(|e| CandyBarError::Hostname(format!("hostname1 proxy failed: {e}")))?;

        let t = Duration::from_secs(5);
        timeout(
            t,
            proxy.call::<_, _, ()>("SetStaticHostname", &(hostname, false)),
        )
        .await
        .map_err(|_| CandyBarError::Hostname("SetStaticHostname timeout".into()))?
        .map_err(|e| CandyBarError::Hostname(format!("SetStaticHostname failed: {e}")))?;

        timeout(t, proxy.call::<_, _, ()>("SetHostname", &(hostname, false)))
            .await
            .map_err(|_| CandyBarError::Hostname("SetHostname timeout".into()))?
            .map_err(|e| CandyBarError::Hostname(format!("SetHostname failed: {e}")))?;

        let pretty = format!("{pretty_name} ({hostname})");
        let _ = timeout(
            t,
            proxy.call::<_, _, ()>("SetPrettyHostname", &(pretty.as_str(), false)),
        )
        .await;

        Ok(())
    }

    async fn set_avahi_hostname(&self, hostname: &str) -> Result<(), CandyBarError> {
        let conn = Connection::system()
            .await
            .map_err(|e| CandyBarError::Hostname(format!("D-Bus connect failed: {e}")))?;
        let proxy = Proxy::new(&conn, AVAHI_DEST, AVAHI_PATH, AVAHI_SERVER_IFACE)
            .await
            .map_err(|e| CandyBarError::Hostname(format!("Avahi proxy failed: {e}")))?;

        let current: String = timeout(Duration::from_secs(3), proxy.call("GetHostName", &()))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();

        if current == hostname {
            debug!(%hostname, "Avahi hostname already matches configured hostname");
            return Ok(());
        }

        timeout(
            Duration::from_secs(5),
            proxy.call::<_, _, ()>("SetHostName", &(hostname,)),
        )
        .await
        .map_err(|_| CandyBarError::Hostname("Avahi SetHostName timeout".into()))?
        .map_err(|e| CandyBarError::Hostname(format!("Avahi SetHostName failed: {e}")))?;

        info!(%hostname, "Updated live Avahi mDNS hostname via D-Bus");
        Ok(())
    }

    async fn query_avahi_hostname(&self) -> Option<(String, String)> {
        let conn = Connection::system().await.ok()?;
        let proxy = Proxy::new(&conn, AVAHI_DEST, AVAHI_PATH, AVAHI_SERVER_IFACE)
            .await
            .ok()?;
        let host: String = timeout(Duration::from_secs(3), proxy.call("GetHostName", &()))
            .await
            .ok()?
            .ok()?;
        let fqdn: String = timeout(Duration::from_secs(3), proxy.call("GetHostNameFqdn", &()))
            .await
            .ok()?
            .ok()?;
        Some((host, fqdn))
    }
}

#[async_trait]
impl HostnameController for LinuxHostnameController {
    async fn apply_hostname(
        &self,
        hostname: &str,
        pretty_name: &str,
        mdns_enabled: bool,
        mdns_domain: &str,
    ) -> Result<HostnameStatus, CandyBarError> {
        let valid = validate_hostname(hostname)?;

        // 1. Update /etc/hosts atomically (127.0.1.1 <hostname> ONLY — never .local!)
        if let Err(e) = update_hosts_file(&self.hosts_path, &valid) {
            warn!(path = %self.hosts_path.display(), error = %e, "Could not update /etc/hosts (continuing)");
        }

        // 2. Apply via systemd-hostnamed D-Bus
        if let Err(e) = self.apply_systemd_hostname(&valid, pretty_name).await {
            warn!(error = %e, "systemd-hostnamed D-Bus update failed (continuing)");
        } else {
            info!(hostname = %valid, "Applied persistent system hostname via systemd-hostnamed");
        }

        // 3. Push live hostname to Avahi via D-Bus
        if mdns_enabled {
            if let Err(e) = self.set_avahi_hostname(&valid).await {
                warn!(error = %e, "Avahi SetHostName failed (ensure avahi-daemon & D-Bus policy are installed)");
            }
        }

        Ok(self
            .query_status(&valid, mdns_enabled, mdns_domain, "")
            .await)
    }

    async fn sync_mode(
        &self,
        hostname: &str,
        mdns_enabled: bool,
        mdns_domain: &str,
        interface: &str,
        mode: &str,
        portal_port: u16,
    ) -> Result<HostnameStatus, CandyBarError> {
        if mdns_enabled {
            let xml = render_avahi_service_xml(portal_port, mode);
            if let Some(parent) = self.avahi_service_path.parent() {
                if parent.exists() {
                    if let Err(e) =
                        atomic_write_file(&self.avahi_service_path, xml.as_bytes(), 0o644)
                    {
                        warn!(path = %self.avahi_service_path.display(), error = %e, "Could not update Avahi service file");
                    }
                }
            }
        }

        let status = self
            .query_status(hostname, mdns_enabled, mdns_domain, interface)
            .await;

        if status.conflict_detected {
            warn!(
                configured = %status.configured_hostname,
                active = %status.active_mdns_hostname,
                fqdn = %status.active_fqdn,
                "mDNS hostname conflict detected on LAN"
            );
        }

        if mdns_enabled && !interface.is_empty() && !status.multicast_joined {
            warn!(
                %interface,
                "mDNS multicast group 224.0.0.251 not detected in /proc/net/igmp on interface"
            );
        }

        Ok(status)
    }

    async fn query_status(
        &self,
        configured_hostname: &str,
        mdns_enabled: bool,
        mdns_domain: &str,
        interface: &str,
    ) -> HostnameStatus {
        let default_fqdn = format!("{configured_hostname}.{mdns_domain}");
        let multicast_joined = if interface.is_empty() {
            true
        } else {
            check_igmp_mdns_membership(interface)
        };

        if mdns_enabled {
            if let Some((active, fqdn)) = self.query_avahi_hostname().await {
                let conflict = active != configured_hostname;
                return HostnameStatus {
                    configured_hostname: configured_hostname.to_string(),
                    active_mdns_hostname: active,
                    active_fqdn: fqdn,
                    conflict_detected: conflict,
                    multicast_joined,
                };
            }
        }

        HostnameStatus {
            configured_hostname: configured_hostname.to_string(),
            active_mdns_hostname: configured_hostname.to_string(),
            active_fqdn: default_fqdn,
            conflict_detected: false,
            multicast_joined,
        }
    }
}

/// Update `/etc/hosts` `127.0.1.1` line atomically while preserving all other entries.
/// CRITICAL: Never writes `<hostname>.local` into `/etc/hosts`.
pub fn update_hosts_file(hosts_path: &Path, hostname: &str) -> Result<bool, CandyBarError> {
    let valid = validate_hostname(hostname)?;
    let existing =
        fs::read_to_string(hosts_path).unwrap_or_else(|_| "127.0.0.1\tlocalhost\n".into());
    let desired_line = format!("127.0.1.1\t{valid}\t{HOSTS_MANAGED_MARKER}");

    let mut replaced = false;
    let mut out_lines: Vec<String> = Vec::new();
    for line in existing.lines() {
        let trimmed = line.trim_start();
        let is_127_0_1_1 = trimmed
            .split_whitespace()
            .next()
            .map(|tok| tok == "127.0.1.1")
            .unwrap_or(false);
        if !replaced && (is_127_0_1_1 || line.contains(HOSTS_MANAGED_MARKER)) {
            out_lines.push(desired_line.clone());
            replaced = true;
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !replaced {
        out_lines.push(desired_line);
    }

    let mut new_content = out_lines.join("\n");
    new_content.push('\n');

    // Idempotency guard: avoid unnecessary SD-card writes when unchanged.
    if new_content == existing {
        return Ok(false);
    }

    atomic_write_file(hosts_path, new_content.as_bytes(), 0o644)?;
    Ok(true)
}

/// Render `/etc/avahi/services/candybar.service` advertising `_http._tcp` + CandyBar subtype.
pub fn render_avahi_service_xml(port: u16, mode: &str) -> String {
    let safe_mode = if mode == "ap" { "ap" } else { "sta" };
    format!(
        r#"<?xml version="1.0" standalone='no'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name replace-wildcards="yes">CandyBar (%h)</name>
  <service protocol="ipv4">
    <type>_http._tcp</type>
    <subtype>_candybar._sub._http._tcp</subtype>
    <port>{port}</port>
    <txt-record>path=/</txt-record>
    <txt-record>app=candybar</txt-record>
    <txt-record>api=v1</txt-record>
    <txt-record>mode={safe_mode}</txt-record>
  </service>
</service-group>
"#
    )
}

/// Check `/proc/net/igmp` for mDNS multicast group `224.0.0.251` (`FB0000E0` little-endian hex)
/// on the given network interface (useful for detecting `brcmfmac` IGMP drop after mode switches).
pub fn check_igmp_mdns_membership(interface: &str) -> bool {
    let Ok(raw) = fs::read_to_string("/proc/net/igmp") else {
        return true;
    };
    parse_igmp_has_mdns(&raw, interface)
}

pub fn parse_igmp_has_mdns(igmp_text: &str, interface: &str) -> bool {
    let mut in_iface = false;
    for line in igmp_text.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            // Header line: "<idx>\t<iface> : <count> <ver>"
            let cols: Vec<&str> = line.split_whitespace().collect();
            in_iface = cols.get(1).map(|&name| name == interface).unwrap_or(false);
        } else if in_iface {
            let first = line.split_whitespace().next().unwrap_or("");
            if first.eq_ignore_ascii_case("FB0000E0") {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn updates_etc_hosts_atomically_without_local_suffix() {
        let dir = tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        fs::write(
            &hosts,
            "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n127.0.1.1\traspberrypi\n192.168.1.9\tnas\n",
        )
        .unwrap();

        assert!(update_hosts_file(&hosts, "candybar").unwrap());
        let after = fs::read_to_string(&hosts).unwrap();
        assert!(after.contains("127.0.0.1\tlocalhost"));
        assert!(after.contains("127.0.1.1\tcandybar\t# managed-by: candybar"));
        assert!(after.contains("192.168.1.9\tnas"));
        assert!(!after.contains("candybar.local"));

        // Second call is an idempotent no-op
        assert!(!update_hosts_file(&hosts, "candybar").unwrap());
    }

    #[test]
    fn parses_proc_net_igmp_for_mdns_group() {
        let sample = "\
Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter
1\tlo        :     1      V3
\t\t\t\t010000E0     1 0:00000000\t\t0
3\twlan0     :     2      V3
\t\t\t\tFB0000E0     1 0:00000000\t\t1
\t\t\t\t010000E0     1 0:00000000\t\t0
";
        assert!(parse_igmp_has_mdns(sample, "wlan0"));
        assert!(!parse_igmp_has_mdns(sample, "lo"));
    }

    #[test]
    fn renders_avahi_service_xml_with_mode() {
        let xml = render_avahi_service_xml(80, "ap");
        assert!(xml.contains("<type>_http._tcp</type>"));
        assert!(xml.contains("<subtype>_candybar._sub._http._tcp</subtype>"));
        assert!(xml.contains("<txt-record>mode=ap</txt-record>"));
    }
}
