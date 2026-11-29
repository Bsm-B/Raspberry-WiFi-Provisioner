use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ipnet::Ipv4Net;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::CandyBarError;

const RESERVED_HOSTNAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "localdomain",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "gateway",
    "router",
    "wpad",
    "isatap",
];

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub device: DeviceConfig,
    pub ap: ApConfig,
    pub network: NetworkConfig,
    pub portal: PortalConfig,
    pub runtime: RuntimeConfig,
    pub logging: LoggingConfig,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("device", &self.device)
            .field("ap", &self.ap)
            .field("network", &self.network)
            .field("portal", &self.portal)
            .field("runtime", &self.runtime)
            .field("logging", &self.logging)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DeviceConfig {
    pub hostname: String,
    pub display_name: String,
    pub mdns_enabled: bool,
    pub mdns_domain: String,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            hostname: "candybar".to_string(),
            display_name: "CandyBar".to_string(),
            mdns_enabled: true,
            mdns_domain: "local".to_string(),
        }
    }
}

impl DeviceConfig {
    pub fn fqdn(&self) -> String {
        format!("{}.{}", self.hostname, self.mdns_domain)
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct ApConfig {
    pub enabled: bool,
    pub ssid: String,
    pub password: SecretString,
    pub allow_open_ap: bool,
    pub gateway: Ipv4Addr,
    pub subnet: Ipv4Addr,
    pub dhcp_range_start: Ipv4Addr,
    pub dhcp_range_end: Ipv4Addr,
    pub dhcp_lease_time: String,
    pub channel: u8,
    pub teardown_grace_ms: u64,
    pub idle_recovery_secs: u64,
}

impl fmt::Debug for ApConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApConfig")
            .field("enabled", &self.enabled)
            .field("ssid", &self.ssid)
            .field("password", &"[REDACTED]")
            .field("allow_open_ap", &self.allow_open_ap)
            .field("gateway", &self.gateway)
            .field("subnet", &self.subnet)
            .field("dhcp_range_start", &self.dhcp_range_start)
            .field("dhcp_range_end", &self.dhcp_range_end)
            .field("dhcp_lease_time", &self.dhcp_lease_time)
            .field("channel", &self.channel)
            .field("teardown_grace_ms", &self.teardown_grace_ms)
            .field("idle_recovery_secs", &self.idle_recovery_secs)
            .finish()
    }
}

impl Default for ApConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ssid: "CandyBar-Setup".to_string(),
            password: SecretString::from("CandyBarSetup2026".to_string()),
            allow_open_ap: false,
            gateway: Ipv4Addr::new(192, 168, 4, 1),
            subnet: Ipv4Addr::new(255, 255, 255, 0),
            dhcp_range_start: Ipv4Addr::new(192, 168, 4, 10),
            dhcp_range_end: Ipv4Addr::new(192, 168, 4, 100),
            dhcp_lease_time: "10m".to_string(),
            channel: 6,
            teardown_grace_ms: 1800,
            idle_recovery_secs: 300,
        }
    }
}

impl ApConfig {
    pub fn prefix_len(&self) -> Result<u8, CandyBarError> {
        netmask_to_prefix(self.subnet)
    }

    pub fn is_open(&self) -> bool {
        self.password.expose_secret().is_empty() && self.allow_open_ap
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub manager: String,
    pub interface: String,
    pub boot_connect_timeout: u64,
    pub connection_timeout: u64,
    pub disconnect_grace_secs: u64,
    pub allow_ethernet_bypass: bool,
    pub connectivity_check: bool,
    pub connectivity_probe_host: String,
    pub connectivity_probe_timeout_secs: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            manager: "NetworkManager".to_string(),
            interface: String::new(),
            boot_connect_timeout: 20,
            connection_timeout: 35,
            disconnect_grace_secs: 45,
            allow_ethernet_bypass: false,
            connectivity_check: true,
            connectivity_probe_host: "1.1.1.1:53".to_string(),
            connectivity_probe_timeout_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct PortalConfig {
    pub enabled: bool,
    pub port: u16,
    pub rfc8910_option_114: bool,
    pub scan_cooldown_secs: u64,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            port: 80,
            rfc8910_option_114: true,
            scan_cooldown_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub run_dir: PathBuf,
    pub state_dir: PathBuf,
    pub dnsmasq_bin: PathBuf,
    pub nft_bin: PathBuf,
    pub manage_firewall: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            run_dir: PathBuf::from("/run/candybar"),
            state_dir: PathBuf::from("/var/lib/candybar"),
            dnsmasq_bin: PathBuf::from("/usr/sbin/dnsmasq"),
            nft_bin: PathBuf::from("/usr/sbin/nft"),
            manage_firewall: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "INFO".to_string(),
        }
    }
}

impl Config {
    /// Load configuration from a YAML file using a single open fd (`fstat` + read)
    /// to avoid TOCTOU races. Fails closed if the file is missing (unless `allow_missing`)
    /// or has group-write / world-access bits when storing an AP passphrase.
    pub fn load_from_path(path: &Path, allow_missing: bool) -> Result<Self, CandyBarError> {
        if !path.exists() {
            if allow_missing {
                warn!(
                    path = %path.display(),
                    "Configuration file not found; using built-in defaults"
                );
                let mut cfg = Self::default();
                cfg.validate()?;
                return Ok(cfg);
            }
            return Err(CandyBarError::Config(format!(
                "configuration file does not exist: {} (run install.sh or pass --config)",
                path.display()
            )));
        }

        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        let mode = meta.permissions().mode();
        let mut raw = String::new();
        file.read_to_string(&mut raw)?;

        let mut cfg: Config = serde_yaml::from_str(&raw).map_err(|e| {
            CandyBarError::Config(format!("invalid YAML in {}: {e}", path.display()))
        })?;

        // Fail closed if config contains an AP PSK and is group-writable or world-accessible.
        if !cfg.ap.password.expose_secret().is_empty() && (mode & 0o027) != 0 {
            return Err(CandyBarError::Config(format!(
                "configuration file {} has overly permissive mode {:04o}; set 0640 or 0600 to protect AP credentials",
                path.display(),
                mode & 0o777
            )));
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Normalize and strictly validate all configuration fields.
    pub fn validate(&mut self) -> Result<(), CandyBarError> {
        self.device.hostname = validate_hostname(&self.device.hostname)?;
        if self.device.display_name.trim().is_empty()
            || self.device.display_name.len() > 64
            || self.device.display_name.chars().any(|c| c.is_control())
        {
            return Err(CandyBarError::Config(
                "device.display_name must be 1..=64 printable characters".to_string(),
            ));
        }

        self.device.mdns_domain = self
            .device
            .mdns_domain
            .trim()
            .trim_matches('.')
            .to_ascii_lowercase();
        if self.device.mdns_domain.is_empty()
            || self.device.mdns_domain.len() > 63
            || self.device.mdns_domain.starts_with('-')
            || self.device.mdns_domain.ends_with('-')
            || !self
                .device
                .mdns_domain
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CandyBarError::Config(
                "device.mdns_domain must be a valid DNS label (e.g. 'local')".to_string(),
            ));
        }

        validate_ap_ssid(&self.ap.ssid)?;

        let ap_pass = self.ap.password.expose_secret();
        if ap_pass.is_empty() {
            if !self.ap.allow_open_ap {
                return Err(CandyBarError::Config(
                    "ap.password is empty while ap.allow_open_ap is false; set an 8..63 char WPA2 passphrase or explicitly set ap.allow_open_ap: true".to_string(),
                ));
            }
        } else {
            validate_wpa2_passphrase(ap_pass)
                .map_err(|e| CandyBarError::Config(format!("invalid ap.password: {e}")))?;
        }

        validate_rfc1918_unicast(self.ap.gateway)?;
        let prefix = self.ap.prefix_len()?;
        if !(24..=29).contains(&prefix) {
            return Err(CandyBarError::Config(format!(
                "ap.subnet prefix /{prefix} must be between /24 and /29"
            )));
        }
        let net = Ipv4Net::new(self.ap.gateway, prefix)
            .map_err(|e| CandyBarError::Config(format!("invalid AP CIDR: {e}")))?;
        if self.ap.gateway == net.network() || self.ap.gateway == net.broadcast() {
            return Err(CandyBarError::Config(
                "ap.gateway cannot be the subnet network or broadcast address".to_string(),
            ));
        }

        let start = u32::from(self.ap.dhcp_range_start);
        let end = u32::from(self.ap.dhcp_range_end);
        let gw = u32::from(self.ap.gateway);
        if start > end
            || !net.contains(&self.ap.dhcp_range_start)
            || !net.contains(&self.ap.dhcp_range_end)
            || self.ap.dhcp_range_start == net.network()
            || self.ap.dhcp_range_end == net.broadcast()
            || (start..=end).contains(&gw)
        {
            return Err(CandyBarError::Config(format!(
                "ap.dhcp_range_start..end ({}..{}) must lie inside {} and exclude gateway {}",
                self.ap.dhcp_range_start, self.ap.dhcp_range_end, net, self.ap.gateway
            )));
        }

        if !validate_lease_token(&self.ap.dhcp_lease_time) {
            return Err(CandyBarError::Config(format!(
                "invalid ap.dhcp_lease_time '{}' (minimum 2m; e.g. '10m', '1h', '600s')",
                self.ap.dhcp_lease_time
            )));
        }

        if !(1..=11).contains(&self.ap.channel) {
            return Err(CandyBarError::Config(format!(
                "ap.channel {} must be between 1 and 11 (world-safe 2.4 GHz)",
                self.ap.channel
            )));
        }

        if self.ap.teardown_grace_ms > 15_000 {
            return Err(CandyBarError::Config(
                "ap.teardown_grace_ms must be <= 15000 ms".to_string(),
            ));
        }

        if self.network.manager != "NetworkManager" {
            return Err(CandyBarError::Config(format!(
                "unsupported network.manager '{}'; only 'NetworkManager' is supported",
                self.network.manager
            )));
        }

        if !self.network.interface.is_empty() {
            validate_interface_name(&self.network.interface)?;
        }

        if self.network.boot_connect_timeout > 300 {
            return Err(CandyBarError::Config(
                "network.boot_connect_timeout must be <= 300 seconds".to_string(),
            ));
        }

        if self.network.connection_timeout < 5 || self.network.connection_timeout > 180 {
            return Err(CandyBarError::Config(
                "network.connection_timeout must be between 5 and 180 seconds".to_string(),
            ));
        }

        if self.network.disconnect_grace_secs > 600 {
            return Err(CandyBarError::Config(
                "network.disconnect_grace_secs must be <= 600 seconds".to_string(),
            ));
        }

        if self.network.connectivity_probe_timeout_secs == 0
            || self.network.connectivity_probe_timeout_secs > 30
        {
            return Err(CandyBarError::Config(
                "network.connectivity_probe_timeout_secs must be between 1 and 30 seconds"
                    .to_string(),
            ));
        }

        if self.portal.port == 0 {
            return Err(CandyBarError::Config(
                "portal.port must be non-zero".to_string(),
            ));
        }

        if !self.runtime.dnsmasq_bin.is_absolute() || !self.runtime.nft_bin.is_absolute() {
            return Err(CandyBarError::Config(
                "runtime.dnsmasq_bin and runtime.nft_bin must be absolute paths".to_string(),
            ));
        }

        match self.logging.level.to_ascii_uppercase().as_str() {
            "TRACE" | "DEBUG" | "INFO" | "WARN" | "ERROR" => {
                self.logging.level = self.logging.level.to_ascii_uppercase();
            }
            other => {
                return Err(CandyBarError::Config(format!(
                    "invalid logging.level '{other}' (expected TRACE|DEBUG|INFO|WARN|ERROR)"
                )));
            }
        }

        Ok(())
    }
}

/// Validate and normalize an RFC 1123 single-label hostname (strips optional trailing `.local`).
pub fn validate_hostname(raw: &str) -> Result<String, CandyBarError> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = s.strip_suffix(".local.") {
        s = stripped.to_string();
    } else if let Some(stripped) = s.strip_suffix(".local") {
        s = stripped.to_string();
    }

    if s.is_empty() || s.len() > 63 {
        return Err(CandyBarError::Config(
            "hostname must be between 1 and 63 ASCII characters".to_string(),
        ));
    }

    if s.starts_with('-') || s.ends_with('-') {
        return Err(CandyBarError::Config(
            "hostname cannot start or end with a hyphen".to_string(),
        ));
    }

    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CandyBarError::Config(
            "hostname may only contain ASCII letters, digits, and hyphens".to_string(),
        ));
    }

    if s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CandyBarError::Config(
            "hostname cannot be purely numeric".to_string(),
        ));
    }

    if s.starts_with("xn--") {
        return Err(CandyBarError::Config(
            "punycode xn-- hostnames are not permitted".to_string(),
        ));
    }

    if RESERVED_HOSTNAMES.contains(&s.as_str()) {
        return Err(CandyBarError::Config(format!("hostname '{s}' is reserved")));
    }

    Ok(s)
}

/// Validate CandyBar's own broadcast AP SSID (printable ASCII, 1..=32 bytes).
pub fn validate_ap_ssid(ssid: &str) -> Result<(), CandyBarError> {
    let bytes = ssid.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(CandyBarError::Config(
            "ap.ssid must be between 1 and 32 bytes".to_string(),
        ));
    }
    if !bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return Err(CandyBarError::Config(
            "ap.ssid must contain only printable ASCII characters".to_string(),
        ));
    }
    Ok(())
}

/// Validate a target Wi-Fi SSID submitted via the captive portal (1..=32 UTF-8 bytes,
/// rejecting NUL and C0/C1 control characters while preserving intentional spaces).
pub fn validate_target_ssid(ssid: &str) -> Result<(), CandyBarError> {
    let bytes = ssid.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(CandyBarError::validation(
            "INVALID_SSID",
            "Network name (SSID) must be between 1 and 32 bytes.",
            Some("ssid"),
        ));
    }
    if ssid.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CandyBarError::validation(
            "INVALID_SSID",
            "Network name (SSID) contains invalid control characters.",
            Some("ssid"),
        ));
    }
    Ok(())
}

/// Validate a WPA/WPA2-PSK passphrase (8..=63 printable ASCII bytes OR 64 hex chars).
pub fn validate_wpa2_passphrase(pass: &str) -> Result<(), CandyBarError> {
    let bytes = pass.as_bytes();
    if bytes.len() == 64 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    if !(8..=63).contains(&bytes.len()) {
        return Err(CandyBarError::validation(
            "INVALID_PASSWORD_LENGTH",
            "Wi-Fi password must be between 8 and 63 characters (or 64 hex characters).",
            Some("password"),
        ));
    }
    if !bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return Err(CandyBarError::validation(
            "INVALID_PASSWORD_CHARS",
            "WPA/WPA2 passwords must use printable ASCII characters.",
            Some("password"),
        ));
    }
    Ok(())
}

/// Validate a WPA3-SAE passphrase (8..=63 UTF-8 bytes, no control chars).
pub fn validate_wpa3_passphrase(pass: &str) -> Result<(), CandyBarError> {
    let bytes = pass.as_bytes();
    if !(8..=63).contains(&bytes.len()) {
        return Err(CandyBarError::validation(
            "INVALID_PASSWORD_LENGTH",
            "WPA3 password must be between 8 and 63 bytes.",
            Some("password"),
        ));
    }
    if pass.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CandyBarError::validation(
            "INVALID_PASSWORD_CHARS",
            "WPA3 password contains invalid control characters.",
            Some("password"),
        ));
    }
    Ok(())
}

/// Validate Linux network interface name (`IFNAMSIZ - 1` = 15, safe characters, no leading `-`).
pub fn validate_interface_name(iface: &str) -> Result<(), CandyBarError> {
    if iface.is_empty()
        || iface.len() > 15
        || iface.starts_with('-')
        || !iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CandyBarError::Config(format!(
            "invalid network interface name '{iface}'"
        )));
    }
    Ok(())
}

fn validate_rfc1918_unicast(ip: Ipv4Addr) -> Result<(), CandyBarError> {
    let oct = ip.octets();
    let is_rfc1918 = oct[0] == 10
        || (oct[0] == 172 && (16..=31).contains(&oct[1]))
        || (oct[0] == 192 && oct[1] == 168);
    if !is_rfc1918
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return Err(CandyBarError::Config(format!(
            "ap.gateway {ip} must be a private RFC 1918 IPv4 address"
        )));
    }
    Ok(())
}

fn netmask_to_prefix(mask: Ipv4Addr) -> Result<u8, CandyBarError> {
    let bits = u32::from(mask);
    let prefix = bits.leading_ones() as u8;
    let reconstructed = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    if bits != reconstructed {
        return Err(CandyBarError::Config(format!(
            "invalid contiguous IPv4 netmask: {mask}"
        )));
    }
    Ok(prefix)
}

/// Validate `dnsmasq` DHCP lease time (minimum 120 seconds / 2m as required by `dnsmasq`).
pub fn validate_lease_token(token: &str) -> bool {
    if token.is_empty() || token.len() > 10 {
        return false;
    }
    let bytes = token.as_bytes();
    let (digits, mult): (&[u8], u64) = match bytes.last() {
        Some(b's') => (&bytes[..bytes.len() - 1], 1),
        Some(b'm') => (&bytes[..bytes.len() - 1], 60),
        Some(b'h') => (&bytes[..bytes.len() - 1], 3600),
        Some(b'd') => (&bytes[..bytes.len() - 1], 86400),
        _ => (bytes, 1),
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(val) = std::str::from_utf8(digits).unwrap_or("").parse::<u64>() else {
        return false;
    };
    let secs = val.saturating_mul(mult);
    (120..=86400 * 30).contains(&secs)
}

/// Power-loss-safe atomic file write:
/// creates temp file in the same directory with `0o600`, writes + explicitly applies `fchmod(mode)`
/// (bypassing restrictive systemd `UMask=0077` so e.g. `0o644` files remain readable by `avahi-daemon`),
/// calls `fsync`, atomically `rename`s over `target` (cleaning up temp on error), and `fsync`s parent dir.
pub fn atomic_write_file(target: &Path, content: &[u8], mode: u32) -> Result<(), CandyBarError> {
    let parent = target.parent().ok_or_else(|| {
        CandyBarError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        ))
    })?;
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_name = format!(".{file_name}.candybar.{}.tmp", uuid::Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(content)?;
        // Explicitly fchmod on open fd so process umask (e.g. systemd UMask=0077) does not strip 0o644
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CandyBarError::Io(e));
    }

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CandyBarError::Io(e));
    }

    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn default_config_is_valid_and_redacts_password() {
        let mut cfg = Config::default();
        cfg.validate().expect("default config must validate");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("CandyBarSetup2026"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn open_ap_rejected_unless_explicitly_allowed() {
        let mut cfg = Config::default();
        cfg.ap.password = SecretString::from(String::new());
        cfg.ap.allow_open_ap = false;
        assert!(cfg.validate().is_err());

        cfg.ap.allow_open_ap = true;
        assert!(cfg.validate().is_ok());
        assert!(cfg.ap.is_open());
    }

    #[test]
    fn hostname_validation_enforces_rfc1123() {
        assert_eq!(validate_hostname("CandyBar").unwrap(), "candybar");
        assert_eq!(validate_hostname("candybar.local").unwrap(), "candybar");
        assert_eq!(validate_hostname("my-pi-01").unwrap(), "my-pi-01");
        assert!(validate_hostname("").is_err());
        assert!(validate_hostname("-bad").is_err());
        assert!(validate_hostname("bad-").is_err());
        assert!(validate_hostname("bad_name").is_err());
        assert!(validate_hostname("12345").is_err());
        assert!(validate_hostname("localhost").is_err());
        assert!(validate_hostname("a.b").is_err());
        assert!(validate_hostname(&"a".repeat(64)).is_err());
    }

    #[test]
    fn ssid_validates_byte_length_not_char_count() {
        assert!(validate_target_ssid("HomeWiFi").is_ok());
        assert!(validate_target_ssid("TrailingSpace ").is_ok());
        assert!(validate_target_ssid("").is_err());
        assert!(validate_target_ssid(&"a".repeat(33)).is_err());
        assert!(validate_target_ssid(&"🔥".repeat(9)).is_err());
        assert!(validate_target_ssid(&"🔥".repeat(8)).is_ok());
        assert!(validate_target_ssid("Bad\nSSID").is_err());
        assert!(validate_target_ssid("Bad\0SSID").is_err());
    }

    #[test]
    fn passphrase_validation_rules() {
        assert!(validate_wpa2_passphrase("1234567").is_err());
        assert!(validate_wpa2_passphrase("12345678").is_ok());
        assert!(validate_wpa2_passphrase(&"a".repeat(63)).is_ok());
        assert!(validate_wpa2_passphrase(&"g".repeat(64)).is_err());
        assert!(validate_wpa2_passphrase(&"a".repeat(64)).is_ok());
        assert!(validate_wpa2_passphrase(&"a".repeat(65)).is_err());
        assert!(validate_wpa2_passphrase("non-ascii-ééé").is_err());
        assert!(validate_wpa3_passphrase("utf8-pass-éé").is_ok());
    }

    #[test]
    fn lease_token_rejects_zero_and_too_short_durations() {
        assert!(!validate_lease_token("0s"));
        assert!(!validate_lease_token("0m"));
        assert!(!validate_lease_token("00"));
        assert!(!validate_lease_token("60s"));
        assert!(!validate_lease_token("1m"));
        assert!(validate_lease_token("2m"));
        assert!(validate_lease_token("10m"));
        assert!(validate_lease_token("1h"));
        assert!(validate_lease_token("600"));
    }

    #[test]
    fn subnet_and_dhcp_pool_validation() {
        let mut cfg = Config::default();
        cfg.ap.gateway = Ipv4Addr::new(8, 8, 8, 8);
        assert!(cfg.validate().is_err());

        let mut cfg2 = Config::default();
        cfg2.ap.dhcp_range_start = Ipv4Addr::new(192, 168, 4, 1);
        assert!(cfg2.validate().is_err());

        let mut cfg3 = Config::default();
        cfg3.ap.channel = 14;
        assert!(cfg3.validate().is_err());
    }

    #[test]
    fn rejects_world_or_group_writable_config_with_psk() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("wifi.yaml");
        fs::write(&path, "ap:\n  password: \"SecretPass123\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::load_from_path(&path, false).is_err());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(Config::load_from_path(&path, false).is_err());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Config::load_from_path(&path, false).is_ok());
    }

    #[test]
    fn atomic_write_preserves_exact_mode_even_under_restrictive_umask() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("candybar.service");
        // SAFETY: Setting process umask in test and restoring immediately afterwards.
        let prev = unsafe { libc::umask(0o077) };
        let res = atomic_write_file(&target, b"<service/>", 0o644);
        unsafe { libc::umask(prev) };
        res.unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }
}
