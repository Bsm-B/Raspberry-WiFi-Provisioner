pub mod connectivity;
pub mod nm_dbus;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::error::CandyBarError;

/// Wi-Fi security types classified from 802.11 AP beacons (NM `Flags`/`WpaFlags`/`RsnFlags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WifiSecurity {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa2Wpa3,
    Wpa3,
    Enterprise,
    Unknown,
}

impl WifiSecurity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Open",
            Self::Wep => "WEP",
            Self::Wpa => "WPA",
            Self::Wpa2 => "WPA2",
            Self::Wpa2Wpa3 => "WPA2/WPA3",
            Self::Wpa3 => "WPA3",
            Self::Enterprise => "Enterprise",
            Self::Unknown => "Secured",
        }
    }

    pub fn is_supported_quick_setup(self) -> bool {
        matches!(
            self,
            Self::Open | Self::Wpa | Self::Wpa2 | Self::Wpa2Wpa3 | Self::Wpa3
        )
    }

    /// Classify security from NetworkManager AccessPoint D-Bus bitmasks.
    pub fn from_nm_flags(flags: u32, wpa_flags: u32, rsn_flags: u32) -> Self {
        const PRIVACY: u32 = 0x1;
        const KEY_MGMT_PSK: u32 = 0x100;
        const KEY_MGMT_802_1X: u32 = 0x200;
        const KEY_MGMT_SAE: u32 = 0x400;
        const KEY_MGMT_OWE: u32 = 0x800;
        const KEY_MGMT_OWE_TM: u32 = 0x1000;
        const KEY_MGMT_SUITE_B: u32 = 0x2000;

        if (wpa_flags | rsn_flags) & (KEY_MGMT_802_1X | KEY_MGMT_SUITE_B) != 0 {
            return Self::Enterprise;
        }
        if rsn_flags & KEY_MGMT_SAE != 0 {
            if rsn_flags & KEY_MGMT_PSK != 0 {
                return Self::Wpa2Wpa3;
            }
            return Self::Wpa3;
        }
        if rsn_flags & KEY_MGMT_PSK != 0 {
            return Self::Wpa2;
        }
        if wpa_flags & KEY_MGMT_PSK != 0 {
            return Self::Wpa;
        }
        if rsn_flags & (KEY_MGMT_OWE | KEY_MGMT_OWE_TM) != 0 {
            return Self::Open;
        }
        if (flags & PRIVACY) != 0 && wpa_flags == 0 && rsn_flags == 0 {
            return Self::Wep;
        }
        if (flags & PRIVACY) == 0 && wpa_flags == 0 && rsn_flags == 0 {
            return Self::Open;
        }
        Self::Unknown
    }
}

/// Raw access point beacon record before SSID deduplication.
#[derive(Debug, Clone)]
pub struct RawAccessPoint {
    pub ssid_bytes: Vec<u8>,
    pub strength: u8,
    pub frequency_mhz: u32,
    pub security: WifiSecurity,
}

/// Deduplicated Wi-Fi network returned by `/api/v1/networks`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiNetwork {
    pub ssid: String,
    pub signal_percent: u8,
    pub signal_bars: u8,
    pub security: WifiSecurity,
    pub security_label: String,
    pub supported: bool,
    pub bands: Vec<String>,
    pub primary_band: Option<String>,
    pub saved: bool,
}

/// Convert NetworkManager `Strength` (0..=100) into 1..=4 UI signal bars.
pub fn strength_to_bars(pct: u8) -> u8 {
    match pct {
        75..=100 => 4,
        50..=74 => 3,
        25..=49 => 2,
        _ => 1,
    }
}

/// Convert frequency in MHz to a human band string.
pub fn frequency_to_band(freq_mhz: u32) -> Option<&'static str> {
    match freq_mhz {
        2400..=2500 => Some("2.4GHz"),
        5000..=5900 => Some("5GHz"),
        5925..=7125 => Some("6GHz"),
        _ => None,
    }
}

/// Merge security capabilities observed across multiple BSSIDs of the same SSID.
/// - Preserves quick-setup compatibility (never lets Unknown/Enterprise overwrite WPA2/WPA3).
/// - Combines WPA2 + WPA3 beacons into WPA2/WPA3 transition so older Broadcom chips connect via WPA2-PSK.
pub fn merge_security(a: WifiSecurity, b: WifiSecurity) -> WifiSecurity {
    if a == b {
        return a;
    }
    match (a, b) {
        (WifiSecurity::Wpa2, WifiSecurity::Wpa3) | (WifiSecurity::Wpa3, WifiSecurity::Wpa2) => {
            WifiSecurity::Wpa2Wpa3
        }
        (WifiSecurity::Wpa2Wpa3, _) | (_, WifiSecurity::Wpa2Wpa3) => WifiSecurity::Wpa2Wpa3,
        (x, WifiSecurity::Unknown) | (WifiSecurity::Unknown, x) => x,
        (x, WifiSecurity::Enterprise) | (WifiSecurity::Enterprise, x)
            if x.is_supported_quick_setup() =>
        {
            x
        }
        (WifiSecurity::Wpa2, _) | (_, WifiSecurity::Wpa2) => WifiSecurity::Wpa2,
        (WifiSecurity::Wpa3, _) | (_, WifiSecurity::Wpa3) => WifiSecurity::Wpa3,
        (WifiSecurity::Wpa, _) | (_, WifiSecurity::Wpa) => WifiSecurity::Wpa,
        (WifiSecurity::Open, _) | (_, WifiSecurity::Open) => WifiSecurity::Open,
        _ => a,
    }
}

/// Deduplicate raw AP beacons by SSID bytes, preserving strongest signal, merging bands,
/// marking known saved SSIDs, and sorting descending by signal strength.
pub fn deduplicate_networks(
    raw_aps: &[RawAccessPoint],
    saved_ssids: &[String],
) -> Vec<WifiNetwork> {
    let mut by_ssid: HashMap<String, WifiNetwork> = HashMap::new();

    for ap in raw_aps {
        if ap.ssid_bytes.is_empty() || ap.ssid_bytes.iter().all(|&b| b == 0) {
            continue;
        }
        let ssid = String::from_utf8_lossy(&ap.ssid_bytes).into_owned();
        if ssid.trim().is_empty() {
            continue;
        }
        let band = frequency_to_band(ap.frequency_mhz).map(str::to_string);
        let is_saved = saved_ssids.iter().any(|s| s == &ssid);

        by_ssid
            .entry(ssid.clone())
            .and_modify(|existing| {
                if ap.strength > existing.signal_percent {
                    existing.signal_percent = ap.strength;
                    existing.signal_bars = strength_to_bars(ap.strength);
                    if let Some(ref b) = band {
                        existing.primary_band = Some(b.clone());
                    }
                }
                let merged_sec = merge_security(existing.security, ap.security);
                if merged_sec != existing.security {
                    existing.security = merged_sec;
                    existing.security_label = merged_sec.label().to_string();
                    existing.supported = merged_sec.is_supported_quick_setup();
                }
                if let Some(ref b) = band {
                    if !existing.bands.contains(b) {
                        existing.bands.push(b.clone());
                    }
                }
            })
            .or_insert_with(|| WifiNetwork {
                ssid,
                signal_percent: ap.strength,
                signal_bars: strength_to_bars(ap.strength),
                security: ap.security,
                security_label: ap.security.label().to_string(),
                supported: ap.security.is_supported_quick_setup(),
                bands: band.clone().into_iter().collect(),
                primary_band: band,
                saved: is_saved,
            });
    }

    let mut list: Vec<WifiNetwork> = by_ssid.into_values().collect();
    for item in &mut list {
        item.bands.sort_by(|a, b| b.cmp(a)); // 6GHz, 5GHz, 2.4GHz
    }
    list.sort_by(|a, b| {
        b.signal_percent
            .cmp(&a.signal_percent)
            .then_with(|| b.saved.cmp(&a.saved))
            .then_with(|| a.ssid.cmp(&b.ssid))
    });
    list
}

/// Information about the discovered Wi-Fi device.
#[derive(Debug, Clone)]
pub struct WifiDeviceInfo {
    pub object_path: String,
    pub interface: String,
    pub driver: String,
    pub supports_ap: bool,
    pub state: u32,
}

/// Active connection status on the Wi-Fi device (or Ethernet bypass).
#[derive(Debug, Clone)]
pub struct ActiveWifiStatus {
    pub connected: bool,
    pub is_ap_mode: bool,
    pub ssid: Option<String>,
    pub ipv4: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub active_connection_path: Option<String>,
}

/// Saved NetworkManager Wi-Fi connection profile summary.
#[derive(Debug, Clone)]
pub struct SavedWifiProfile {
    pub object_path: String,
    pub id: String,
    pub ssid: String,
    pub priority: i32,
    pub is_ap: bool,
}

/// Parameters for starting the volatile CandyBar provisioning AP.
#[derive(Clone)]
pub struct ApStartParams {
    pub interface: String,
    pub ssid: String,
    pub password: Option<SecretString>,
    pub gateway: Ipv4Addr,
    pub prefix_len: u8,
    pub channel: u8,
}

impl std::fmt::Debug for ApStartParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApStartParams")
            .field("interface", &self.interface)
            .field("ssid", &self.ssid)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("gateway", &self.gateway)
            .field("prefix_len", &self.prefix_len)
            .field("channel", &self.channel)
            .finish()
    }
}

/// Handle returned when an AP or candidate STA profile is created.
#[derive(Debug, Clone)]
pub struct ActivatedProfile {
    pub connection_path: String,
    pub active_connection_path: String,
}

/// Parameters for connecting to a target Wi-Fi network.
#[derive(Clone)]
pub struct StaConnectParams {
    pub ssid: String,
    pub password: Option<SecretString>,
    pub security: WifiSecurity,
    pub hidden: bool,
    pub auto_connect: bool,
    pub use_saved: bool,
    pub priority: i32,
}

impl std::fmt::Debug for StaConnectParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaConnectParams")
            .field("ssid", &self.ssid)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("security", &self.security)
            .field("hidden", &self.hidden)
            .field("auto_connect", &self.auto_connect)
            .field("use_saved", &self.use_saved)
            .field("priority", &self.priority)
            .finish()
    }
}

/// Asynchronous network lifecycle events pushed from D-Bus signals into the FSM.
#[derive(Debug, Clone)]
pub enum NetworkEvent {
    NmDisappeared,
    NmAppeared,
    DeviceRemoved {
        interface: String,
    },
    DeviceAdded {
        interface: String,
    },
    DeviceStateChanged {
        new_state: u32,
        old_state: u32,
        reason: u32,
    },
}

/// Abstraction over NetworkManager D-Bus so the FSM and HTTP portal can be tested
/// deterministically on any Linux machine without physical Wi-Fi hardware.
#[async_trait]
pub trait NetworkBackend: Send + Sync {
    /// Subscribe to asynchronous NetworkManager/device lifecycle events.
    fn subscribe_events(&self) -> broadcast::Receiver<NetworkEvent>;

    /// Verify NetworkManager is reachable on the system bus.
    async fn is_nm_running(&self) -> bool;

    /// Discover the target Wi-Fi device (or first managed Wi-Fi device if `preferred_iface` is empty).
    async fn find_wifi_device(
        &self,
        preferred_iface: &str,
    ) -> Result<WifiDeviceInfo, CandyBarError>;

    /// Ensure Wi-Fi radio is enabled (checks rfkill / `WirelessEnabled`).
    async fn ensure_wireless_enabled(&self) -> Result<(), CandyBarError>;

    /// Query current active Wi-Fi status (and whether an AP profile is active).
    async fn get_wifi_status(&self, device_path: &str) -> Result<ActiveWifiStatus, CandyBarError>;

    /// Return true if a wired Ethernet interface has an active IPv4 connection.
    async fn has_active_ethernet(&self) -> Result<bool, CandyBarError>;

    /// List all saved NetworkManager Wi-Fi profiles (both STA and any leftover AP profiles).
    async fn list_saved_wifi_profiles(&self) -> Result<Vec<SavedWifiProfile>, CandyBarError>;

    /// Delete any orphaned `candybar-ap` or `candybar-pending-*` profiles left over from a crash.
    async fn cleanup_orphaned_profiles(&self) -> Result<usize, CandyBarError>;

    /// Perform a Wi-Fi scan (must be called in disconnected/STA mode on `brcmfmac`).
    async fn scan_networks(&self, device_path: &str) -> Result<Vec<RawAccessPoint>, CandyBarError>;

    /// Create and activate a volatile, D-Bus-bound AP profile with `ipv4.method=manual`.
    async fn start_ap(
        &self,
        device_path: &str,
        params: &ApStartParams,
    ) -> Result<ActivatedProfile, CandyBarError>;

    /// Deactivate an active connection (volatile AP profiles auto-delete on deactivation).
    async fn deactivate_connection(&self, active_conn_path: &str) -> Result<(), CandyBarError>;

    /// Wait until the Wi-Fi device reaches `DISCONNECTED (30)` (with timeout).
    async fn wait_device_disconnected(
        &self,
        device_path: &str,
        timeout: Duration,
    ) -> Result<(), CandyBarError>;

    /// Activate an existing saved Wi-Fi connection profile by its settings object path.
    async fn activate_saved_profile(
        &self,
        device_path: &str,
        connection_path: &str,
    ) -> Result<String, CandyBarError>;

    /// Add and activate a candidate STA profile **in memory** (`persist: memory`, `autoconnect: false`)
    /// so power loss or auth failure never pollutes `/etc/NetworkManager/system-connections/`.
    async fn add_and_activate_candidate_sta(
        &self,
        device_path: &str,
        params: &StaConnectParams,
    ) -> Result<ActivatedProfile, CandyBarError>;

    /// Wait for the device to reach `ACTIVATED (100)` with IPv4, or fail fast on auth/DHCP reasons.
    async fn wait_for_sta_activation(
        &self,
        device_path: &str,
        timeout: Duration,
    ) -> Result<ActiveWifiStatus, CandyBarError>;

    /// Commit a validated in-memory STA profile atomically to disk (`TO_DISK`, `autoconnect`, `priority`),
    /// optionally removing superseded duplicate profiles for the same SSID (never unrelated profiles).
    async fn commit_profile_to_disk(
        &self,
        connection_path: &str,
        params: &StaConnectParams,
    ) -> Result<(), CandyBarError>;

    /// Delete a specific NetworkManager connection profile (e.g., failed candidate).
    async fn delete_profile(&self, connection_path: &str) -> Result<(), CandyBarError>;

    /// Run connectivity validation (IPv4 + optional TCP reachability probe).
    async fn validate_connectivity(
        &self,
        status: &ActiveWifiStatus,
        probe_enabled: bool,
        probe_host: &str,
        probe_timeout: Duration,
    ) -> Result<(), CandyBarError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_nm_security_flags() {
        assert_eq!(WifiSecurity::from_nm_flags(0, 0, 0), WifiSecurity::Open);
        assert_eq!(WifiSecurity::from_nm_flags(0x1, 0, 0), WifiSecurity::Wep);
        assert_eq!(
            WifiSecurity::from_nm_flags(0x1, 0x100, 0),
            WifiSecurity::Wpa
        );
        assert_eq!(
            WifiSecurity::from_nm_flags(0x1, 0, 0x100),
            WifiSecurity::Wpa2
        );
        assert_eq!(
            WifiSecurity::from_nm_flags(0x1, 0, 0x100 | 0x400),
            WifiSecurity::Wpa2Wpa3
        );
        assert_eq!(
            WifiSecurity::from_nm_flags(0x1, 0, 0x400),
            WifiSecurity::Wpa3
        );
        assert_eq!(
            WifiSecurity::from_nm_flags(0x1, 0, 0x200),
            WifiSecurity::Enterprise
        );
    }

    #[test]
    fn deduplicates_and_merges_dual_band_networks() {
        let aps = vec![
            RawAccessPoint {
                ssid_bytes: b"HomeNet".to_vec(),
                strength: 62,
                frequency_mhz: 2437,
                security: WifiSecurity::Wpa2,
            },
            RawAccessPoint {
                ssid_bytes: b"HomeNet".to_vec(),
                strength: 85,
                frequency_mhz: 5180,
                security: WifiSecurity::Wpa2Wpa3,
            },
            RawAccessPoint {
                ssid_bytes: vec![],
                strength: 99,
                frequency_mhz: 2412,
                security: WifiSecurity::Wpa2,
            },
            RawAccessPoint {
                ssid_bytes: b"Cafe".to_vec(),
                strength: 40,
                frequency_mhz: 2462,
                security: WifiSecurity::Open,
            },
        ];

        let nets = deduplicate_networks(&aps, &["HomeNet".to_string()]);
        assert_eq!(nets.len(), 2);
        assert_eq!(nets[0].ssid, "HomeNet");
        assert_eq!(nets[0].signal_percent, 85);
        assert_eq!(nets[0].signal_bars, 4);
        assert_eq!(nets[0].security, WifiSecurity::Wpa2Wpa3);
        assert!(nets[0].saved);
        assert_eq!(nets[0].bands, vec!["5GHz", "2.4GHz"]);
        assert_eq!(nets[1].ssid, "Cafe");
        assert_eq!(nets[1].signal_bars, 2);
    }

    #[test]
    fn merges_security_without_downgrading_supported_networks() {
        assert_eq!(
            merge_security(WifiSecurity::Wpa2, WifiSecurity::Unknown),
            WifiSecurity::Wpa2
        );
        assert_eq!(
            merge_security(WifiSecurity::Wpa2, WifiSecurity::Enterprise),
            WifiSecurity::Wpa2
        );
        assert_eq!(
            merge_security(WifiSecurity::Wpa2, WifiSecurity::Wpa3),
            WifiSecurity::Wpa2Wpa3
        );
        assert_eq!(
            merge_security(WifiSecurity::Wpa3, WifiSecurity::Wpa2),
            WifiSecurity::Wpa2Wpa3
        );
    }
}
