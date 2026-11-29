use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use futures_lite::StreamExt;
use secrecy::ExposeSecret;
use tokio::sync::broadcast;
use tokio::time::{sleep, timeout, Instant};
use tracing::{debug, info, warn};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, Proxy};

use crate::error::{map_nm_reason, sanitize_for_log, CandyBarError, ProvisioningErrorCode};
use crate::network::connectivity::check_connectivity;
use crate::network::{
    ActivatedProfile, ActiveWifiStatus, ApStartParams, NetworkBackend, NetworkEvent,
    RawAccessPoint, SavedWifiProfile, StaConnectParams, WifiDeviceInfo, WifiSecurity,
};

const NM_DEST: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_IFACE: &str = "org.freedesktop.NetworkManager";
const NM_SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const NM_SETTINGS_IFACE: &str = "org.freedesktop.NetworkManager.Settings";
const NM_CONN_IFACE: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const NM_ACTIVE_IFACE: &str = "org.freedesktop.NetworkManager.Connection.Active";
const NM_DEVICE_IFACE: &str = "org.freedesktop.NetworkManager.Device";
const NM_WIFI_IFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP_IFACE: &str = "org.freedesktop.NetworkManager.AccessPoint";
const NM_IP4_IFACE: &str = "org.freedesktop.NetworkManager.IP4Config";

pub const CANDYBAR_AP_PROFILE_ID: &str = "candybar-ap";
pub const CANDYBAR_PENDING_PREFIX: &str = "candybar-pending-";

const NM_DEVICE_TYPE_ETHERNET: u32 = 1;
const NM_DEVICE_TYPE_WIFI: u32 = 2;
const NM_WIFI_CAP_AP: u32 = 0x40;
const NM_DEVICE_STATE_DISCONNECTED: u32 = 30;
const NM_DEVICE_STATE_NEED_AUTH: u32 = 60;
const NM_DEVICE_STATE_ACTIVATED: u32 = 100;
const NM_DEVICE_STATE_FAILED: u32 = 120;

const DBUS_TIMEOUT: Duration = Duration::from_secs(10);

type NmSettingsMap<'a> = HashMap<&'a str, HashMap<&'a str, Value<'a>>>;
type OwnedSettingsMap = HashMap<String, HashMap<String, OwnedValue>>;

/// Production NetworkManager D-Bus backend using pure-Rust `zbus`.
pub struct NmDbusBackend {
    conn: Connection,
    events_tx: broadcast::Sender<NetworkEvent>,
}

impl NmDbusBackend {
    pub async fn connect_system() -> Result<Self, CandyBarError> {
        let conn = Connection::system().await.map_err(|e| {
            CandyBarError::NetworkManager(format!("system D-Bus connect failed: {e}"))
        })?;
        let (events_tx, _) = broadcast::channel(64);
        let backend = Self { conn, events_tx };
        backend.spawn_dbus_signal_watchers();
        Ok(backend)
    }

    fn spawn_dbus_signal_watchers(&self) {
        let conn = self.conn.clone();
        let tx = self.events_tx.clone();

        // Watch org.freedesktop.DBus.NameOwnerChanged for NetworkManager restarts
        tokio::spawn(async move {
            let Ok(dbus_proxy) = Proxy::new(
                &conn,
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
            )
            .await
            else {
                return;
            };

            let Ok(mut stream) = dbus_proxy.receive_signal("NameOwnerChanged").await else {
                return;
            };

            while let Some(msg) = stream.next().await {
                if let Ok((name, _old_owner, new_owner)) =
                    msg.body().deserialize::<(String, String, String)>()
                {
                    if name == NM_DEST {
                        if new_owner.is_empty() {
                            warn!("NetworkManager D-Bus service disappeared");
                            let _ = tx.send(NetworkEvent::NmDisappeared);
                        } else {
                            info!(owner = %new_owner, "NetworkManager D-Bus service appeared");
                            let _ = tx.send(NetworkEvent::NmAppeared);
                        }
                    }
                }
            }
        });

        // Persistent re-subscribing DeviceAdded / DeviceRemoved watcher (survives NM restarts!)
        let conn2 = self.conn.clone();
        let tx2 = self.events_tx.clone();
        tokio::spawn(async move {
            loop {
                let Ok(nm_proxy) = Proxy::new(&conn2, NM_DEST, NM_PATH, NM_IFACE).await else {
                    sleep(Duration::from_secs(2)).await;
                    continue;
                };
                let (Ok(mut added), Ok(mut removed)) = (
                    nm_proxy.receive_signal("DeviceAdded").await,
                    nm_proxy.receive_signal("DeviceRemoved").await,
                ) else {
                    sleep(Duration::from_secs(2)).await;
                    continue;
                };

                loop {
                    tokio::select! {
                        Some(msg) = added.next() => {
                            if let Ok(path) = msg.body().deserialize::<OwnedObjectPath>() {
                                let _ = tx2.send(NetworkEvent::DeviceAdded {
                                    interface: path.as_str().to_string(),
                                });
                            }
                        }
                        Some(msg) = removed.next() => {
                            if let Ok(path) = msg.body().deserialize::<OwnedObjectPath>() {
                                let _ = tx2.send(NetworkEvent::DeviceRemoved {
                                    interface: path.as_str().to_string(),
                                });
                            }
                        }
                        else => break,
                    }
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
    }

    async fn nm_proxy(&self) -> Result<Proxy<'_>, CandyBarError> {
        Proxy::new(&self.conn, NM_DEST, NM_PATH, NM_IFACE)
            .await
            .map_err(|e| CandyBarError::NetworkManager(format!("NM proxy error: {e}")))
    }

    async fn proxy_at(&self, path: &str, iface: &str) -> Result<Proxy<'_>, CandyBarError> {
        Proxy::new(&self.conn, NM_DEST, path.to_string(), iface.to_string())
            .await
            .map_err(|e| {
                CandyBarError::NetworkManager(format!("D-Bus proxy {iface} @ {path}: {e}"))
            })
    }

    async fn get_prop_or<T>(&self, proxy: &Proxy<'_>, name: &str, default: T) -> T
    where
        T: TryFrom<OwnedValue>,
        T::Error: Into<zbus::Error>,
    {
        timeout(DBUS_TIMEOUT, proxy.get_property::<T>(name))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(default)
    }

    async fn read_ipv4_config(
        &self,
        ip4_path: &str,
    ) -> Result<(Option<Ipv4Addr>, Option<Ipv4Addr>), CandyBarError> {
        if ip4_path.is_empty() || ip4_path == "/" {
            return Ok((None, None));
        }
        let proxy = self.proxy_at(ip4_path, NM_IP4_IFACE).await?;
        let addr_data: Vec<HashMap<String, OwnedValue>> =
            timeout(DBUS_TIMEOUT, proxy.get_property("AddressData"))
                .await
                .map_err(|_| CandyBarError::NetworkManager("AddressData timeout".into()))?
                .unwrap_or_default();

        let ipv4 = addr_data.into_iter().find_map(|entry| {
            entry
                .get("address")
                .and_then(|v| <&str>::try_from(v).ok())
                .and_then(|s| Ipv4Addr::from_str(s).ok())
        });

        let gw_str: String = self.get_prop_or(&proxy, "Gateway", String::new()).await;
        let gateway = Ipv4Addr::from_str(&gw_str).ok();

        Ok((ipv4, gateway))
    }

    async fn get_connection_settings(
        &self,
        conn_path: &str,
    ) -> Result<OwnedSettingsMap, CandyBarError> {
        let proxy = self.proxy_at(conn_path, NM_CONN_IFACE).await?;
        timeout(DBUS_TIMEOUT, proxy.call("GetSettings", &()))
            .await
            .map_err(|_| CandyBarError::NetworkManager("GetSettings timeout".into()))?
            .map_err(|e| CandyBarError::NetworkManager(format!("GetSettings failed: {e}")))
    }
}

#[async_trait]
impl NetworkBackend for NmDbusBackend {
    fn subscribe_events(&self) -> broadcast::Receiver<NetworkEvent> {
        self.events_tx.subscribe()
    }

    async fn is_nm_running(&self) -> bool {
        let Ok(dbus) = Proxy::new(
            &self.conn,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await
        else {
            return false;
        };
        timeout(
            Duration::from_secs(3),
            dbus.call::<_, _, bool>("NameHasOwner", &(NM_DEST,)),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(false)
    }

    async fn find_wifi_device(
        &self,
        preferred_iface: &str,
    ) -> Result<WifiDeviceInfo, CandyBarError> {
        let nm = self.nm_proxy().await?;
        let devices: Vec<OwnedObjectPath> = timeout(DBUS_TIMEOUT, nm.call("GetAllDevices", &()))
            .await
            .map_err(|_| CandyBarError::NetworkManager("GetAllDevices timeout".into()))?
            .map_err(|e| CandyBarError::NetworkManager(format!("GetAllDevices failed: {e}")))?;

        let mut fallback: Option<WifiDeviceInfo> = None;

        for dev_path in devices {
            let path_str = dev_path.as_str();
            let Ok(dev) = self.proxy_at(path_str, NM_DEVICE_IFACE).await else {
                continue;
            };
            let dev_type: u32 = self.get_prop_or(&dev, "DeviceType", 0).await;
            if dev_type != NM_DEVICE_TYPE_WIFI {
                continue;
            }
            let managed: bool = self.get_prop_or(&dev, "Managed", false).await;
            if !managed {
                continue;
            }
            let interface: String = self.get_prop_or(&dev, "Interface", String::new()).await;
            let driver: String = self.get_prop_or(&dev, "Driver", String::new()).await;
            let state: u32 = self.get_prop_or(&dev, "State", 0).await;

            let supports_ap = if let Ok(wifi) = self.proxy_at(path_str, NM_WIFI_IFACE).await {
                let caps: u32 = self.get_prop_or(&wifi, "WirelessCapabilities", 0).await;
                (caps & NM_WIFI_CAP_AP) != 0
            } else {
                false
            };

            let info = WifiDeviceInfo {
                object_path: path_str.to_string(),
                interface: interface.clone(),
                driver,
                supports_ap,
                state,
            };

            if !preferred_iface.is_empty() && interface == preferred_iface {
                return Ok(info);
            }
            if fallback.is_none() {
                fallback = Some(info);
            }
        }

        if !preferred_iface.is_empty() {
            return Err(CandyBarError::NoWifiDevice(format!(
                "configured Wi-Fi interface '{preferred_iface}' not found or unmanaged"
            )));
        }

        fallback.ok_or_else(|| {
            CandyBarError::NoWifiDevice("no managed Wi-Fi device found in NetworkManager".into())
        })
    }

    async fn ensure_wireless_enabled(&self) -> Result<(), CandyBarError> {
        let nm = self.nm_proxy().await?;
        let hw_enabled: bool = self.get_prop_or(&nm, "WirelessHardwareEnabled", true).await;
        if !hw_enabled {
            return Err(CandyBarError::NoWifiDevice(
                "Wi-Fi radio is hardware-blocked (rfkill hard block)".into(),
            ));
        }
        let sw_enabled: bool = self.get_prop_or(&nm, "WirelessEnabled", true).await;
        if !sw_enabled {
            warn!("Wi-Fi radio is soft-disabled in NetworkManager; attempting to enable");
            timeout(DBUS_TIMEOUT, nm.set_property("WirelessEnabled", true))
                .await
                .map_err(|_| CandyBarError::NoWifiDevice("WirelessEnabled set timeout".into()))?
                .map_err(|e| {
                    CandyBarError::NoWifiDevice(format!(
                        "failed to enable Wi-Fi radio (check rfkill / regulatory country code): {e}"
                    ))
                })?;
        }
        Ok(())
    }

    async fn get_wifi_status(&self, device_path: &str) -> Result<ActiveWifiStatus, CandyBarError> {
        let dev = self.proxy_at(device_path, NM_DEVICE_IFACE).await?;
        let state: u32 = self.get_prop_or(&dev, "State", 0).await;
        let root_path = OwnedObjectPath::try_from("/").unwrap();
        let active_path: OwnedObjectPath = self
            .get_prop_or(&dev, "ActiveConnection", root_path.clone())
            .await;
        let ip4_path: OwnedObjectPath = self.get_prop_or(&dev, "Ip4Config", root_path).await;

        let (ipv4, gateway) = self.read_ipv4_config(ip4_path.as_str()).await?;

        let mut is_ap_mode = false;
        let mut ssid = None;
        let active_conn_opt = if active_path.as_str() != "/" && !active_path.as_str().is_empty() {
            if let Ok(active) = self.proxy_at(active_path.as_str(), NM_ACTIVE_IFACE).await {
                if let Ok(Ok(conn_path)) = timeout(
                    DBUS_TIMEOUT,
                    active.get_property::<OwnedObjectPath>("Connection"),
                )
                .await
                {
                    if let Ok(settings) = self.get_connection_settings(conn_path.as_str()).await {
                        if let Some(wireless) = settings.get("802-11-wireless") {
                            if let Some(mode_val) = wireless.get("mode") {
                                if let Ok(mode) = <&str>::try_from(mode_val) {
                                    is_ap_mode = mode == "ap";
                                }
                            }
                            if let Some(ssid_val) = wireless.get("ssid") {
                                if let Ok(bytes) = <Vec<u8>>::try_from(ssid_val.clone()) {
                                    ssid = Some(String::from_utf8_lossy(&bytes).into_owned());
                                }
                            }
                        }
                    }
                }
            }
            Some(active_path.as_str().to_string())
        } else {
            None
        };

        Ok(ActiveWifiStatus {
            connected: state == NM_DEVICE_STATE_ACTIVATED && !is_ap_mode,
            is_ap_mode,
            ssid,
            ipv4,
            gateway,
            active_connection_path: active_conn_opt,
        })
    }

    async fn has_active_ethernet(&self) -> Result<bool, CandyBarError> {
        let nm = self.nm_proxy().await?;
        let devices: Vec<OwnedObjectPath> = timeout(DBUS_TIMEOUT, nm.call("GetAllDevices", &()))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        for dev_path in devices {
            let Ok(dev) = self.proxy_at(dev_path.as_str(), NM_DEVICE_IFACE).await else {
                continue;
            };
            let dev_type: u32 = self.get_prop_or(&dev, "DeviceType", 0).await;
            let state: u32 = self.get_prop_or(&dev, "State", 0).await;
            if dev_type == NM_DEVICE_TYPE_ETHERNET && state == NM_DEVICE_STATE_ACTIVATED {
                let ip4_path: OwnedObjectPath = self
                    .get_prop_or(&dev, "Ip4Config", OwnedObjectPath::try_from("/").unwrap())
                    .await;
                if let Ok((Some(ip), _)) = self.read_ipv4_config(ip4_path.as_str()).await {
                    if !crate::network::connectivity::is_unusable_ipv4(ip) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    async fn list_saved_wifi_profiles(&self) -> Result<Vec<SavedWifiProfile>, CandyBarError> {
        let settings_proxy = self.proxy_at(NM_SETTINGS_PATH, NM_SETTINGS_IFACE).await?;
        let paths: Vec<OwnedObjectPath> =
            timeout(DBUS_TIMEOUT, settings_proxy.call("ListConnections", &()))
                .await
                .map_err(|_| CandyBarError::NetworkManager("ListConnections timeout".into()))?
                .map_err(|e| {
                    CandyBarError::NetworkManager(format!("ListConnections failed: {e}"))
                })?;

        let mut out = Vec::new();
        for p in paths {
            let Ok(map) = self.get_connection_settings(p.as_str()).await else {
                continue;
            };
            let Some(conn_sec) = map.get("connection") else {
                continue;
            };
            let conn_type = conn_sec
                .get("type")
                .and_then(|v| <&str>::try_from(v).ok())
                .unwrap_or("");
            if conn_type != "802-11-wireless" {
                continue;
            }
            let id = conn_sec
                .get("id")
                .and_then(|v| <&str>::try_from(v).ok())
                .unwrap_or("")
                .to_string();
            let priority = conn_sec
                .get("autoconnect-priority")
                .and_then(|v| i32::try_from(v).ok())
                .unwrap_or(0);

            let (ssid, is_ap) = if let Some(w) = map.get("802-11-wireless") {
                let ssid_str = w
                    .get("ssid")
                    .and_then(|v| Vec::<u8>::try_from(v.clone()).ok())
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                let mode_ap = w
                    .get("mode")
                    .and_then(|v| <&str>::try_from(v).ok())
                    .map(|m| m == "ap")
                    .unwrap_or(false);
                (ssid_str, mode_ap)
            } else {
                (String::new(), false)
            };

            out.push(SavedWifiProfile {
                object_path: p.as_str().to_string(),
                id,
                ssid,
                priority,
                is_ap,
            });
        }
        Ok(out)
    }

    async fn cleanup_orphaned_profiles(&self) -> Result<usize, CandyBarError> {
        let profiles = self.list_saved_wifi_profiles().await?;
        let mut deleted = 0;
        for prof in profiles {
            if prof.id == CANDYBAR_AP_PROFILE_ID || prof.id.starts_with(CANDYBAR_PENDING_PREFIX) {
                info!(id = %prof.id, path = %prof.object_path, "Deleting orphaned CandyBar NM profile");
                if let Err(e) = self.delete_profile(&prof.object_path).await {
                    warn!(id = %prof.id, error = %e, "Failed to delete orphaned profile");
                } else {
                    deleted += 1;
                }
            }
        }
        Ok(deleted)
    }

    async fn scan_networks(&self, device_path: &str) -> Result<Vec<RawAccessPoint>, CandyBarError> {
        let wifi = self.proxy_at(device_path, NM_WIFI_IFACE).await?;
        let last_before: i64 = self.get_prop_or(&wifi, "LastScan", -1).await;

        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        match timeout(DBUS_TIMEOUT, wifi.call::<_, _, ()>("RequestScan", &(opts,))).await {
            Ok(Ok(())) => {
                let deadline = Instant::now() + Duration::from_secs(8);
                while Instant::now() < deadline {
                    sleep(Duration::from_millis(350)).await;
                    let current: i64 = self.get_prop_or(&wifi, "LastScan", last_before).await;
                    if current != last_before && current > 0 {
                        break;
                    }
                }
            }
            Ok(Err(e)) => {
                warn!(error = %e, "RequestScan rejected by NetworkManager; using cached AP list");
            }
            Err(_) => {
                warn!("RequestScan D-Bus call timed out; using cached AP list");
            }
        }

        let ap_paths: Vec<OwnedObjectPath> =
            timeout(DBUS_TIMEOUT, wifi.call("GetAllAccessPoints", &()))
                .await
                .map_err(|_| CandyBarError::NetworkManager("GetAllAccessPoints timeout".into()))?
                .map_err(|e| {
                    CandyBarError::NetworkManager(format!("GetAllAccessPoints failed: {e}"))
                })?;

        let mut results = Vec::with_capacity(ap_paths.len());
        for ap_path in ap_paths {
            let Ok(ap) = self.proxy_at(ap_path.as_str(), NM_AP_IFACE).await else {
                continue;
            };
            let mode: u32 = self.get_prop_or(&ap, "Mode", 2).await;
            if mode != 2 {
                continue;
            }
            let ssid_bytes: Vec<u8> = self.get_prop_or(&ap, "Ssid", Vec::new()).await;
            let strength: u8 = self.get_prop_or(&ap, "Strength", 0).await;
            let frequency_mhz: u32 = self.get_prop_or(&ap, "Frequency", 0).await;
            let flags: u32 = self.get_prop_or(&ap, "Flags", 0).await;
            let wpa_flags: u32 = self.get_prop_or(&ap, "WpaFlags", 0).await;
            let rsn_flags: u32 = self.get_prop_or(&ap, "RsnFlags", 0).await;
            let security = WifiSecurity::from_nm_flags(flags, wpa_flags, rsn_flags);

            results.push(RawAccessPoint {
                ssid_bytes,
                strength,
                frequency_mhz,
                security,
            });
        }

        debug!(count = results.len(), "Wi-Fi scan collected access points");
        Ok(results)
    }

    async fn start_ap(
        &self,
        device_path: &str,
        params: &ApStartParams,
    ) -> Result<ActivatedProfile, CandyBarError> {
        let nm = self.nm_proxy().await?;
        let uuid = uuid::Uuid::new_v4().to_string();
        let gw_str = params.gateway.to_string();

        let mut conn_sec: HashMap<&str, Value<'_>> = HashMap::new();
        conn_sec.insert("id", Value::from(CANDYBAR_AP_PROFILE_ID));
        conn_sec.insert("type", Value::from("802-11-wireless"));
        conn_sec.insert("uuid", Value::from(uuid.as_str()));
        conn_sec.insert("interface-name", Value::from(params.interface.as_str()));
        conn_sec.insert("autoconnect", Value::from(false));

        let mut wifi_sec: HashMap<&str, Value<'_>> = HashMap::new();
        wifi_sec.insert("ssid", Value::from(params.ssid.as_bytes().to_vec()));
        wifi_sec.insert("mode", Value::from("ap"));
        wifi_sec.insert("band", Value::from("bg"));
        wifi_sec.insert("channel", Value::from(u32::from(params.channel)));
        wifi_sec.insert("powersave", Value::from(2u32));

        let mut addr_entry: HashMap<&str, Value<'_>> = HashMap::new();
        addr_entry.insert("address", Value::from(gw_str.as_str()));
        addr_entry.insert("prefix", Value::from(u32::from(params.prefix_len)));
        let addr_data = vec![addr_entry];

        let mut ipv4_sec: HashMap<&str, Value<'_>> = HashMap::new();
        ipv4_sec.insert("method", Value::from("manual"));
        ipv4_sec.insert("address-data", Value::from(addr_data));
        ipv4_sec.insert("never-default", Value::from(true));
        ipv4_sec.insert("ignore-auto-dns", Value::from(true));

        let mut ipv6_sec: HashMap<&str, Value<'_>> = HashMap::new();
        ipv6_sec.insert("method", Value::from("disabled"));

        let mut profile: NmSettingsMap<'_> = HashMap::new();
        profile.insert("connection", conn_sec);
        profile.insert("802-11-wireless", wifi_sec);
        profile.insert("ipv4", ipv4_sec);
        profile.insert("ipv6", ipv6_sec);

        if let Some(ref psk) = params.password {
            let mut wsec: HashMap<&str, Value<'_>> = HashMap::new();
            wsec.insert("key-mgmt", Value::from("wpa-psk"));
            wsec.insert("psk", Value::from(psk.expose_secret()));
            wsec.insert("proto", Value::from(vec!["rsn"]));
            wsec.insert("pairwise", Value::from(vec!["ccmp"]));
            wsec.insert("group", Value::from(vec!["ccmp"]));
            wsec.insert("pmf", Value::from(1i32));
            profile.insert("802-11-wireless-security", wsec);
        }

        let mut options: HashMap<&str, Value<'_>> = HashMap::new();
        options.insert("persist", Value::from("volatile"));
        options.insert("bind-activation", Value::from("dbus-client"));

        let dev_obj = OwnedObjectPath::try_from(device_path)
            .map_err(|e| CandyBarError::NetworkManager(format!("invalid device path: {e}")))?;
        let specific_obj = OwnedObjectPath::try_from("/").unwrap();

        let (conn_path, active_path, _result): (
            OwnedObjectPath,
            OwnedObjectPath,
            HashMap<String, OwnedValue>,
        ) = timeout(
            Duration::from_secs(15),
            nm.call(
                "AddAndActivateConnection2",
                &(profile, dev_obj, specific_obj, options),
            ),
        )
        .await
        .map_err(|_| CandyBarError::NetworkManager("AP AddAndActivateConnection2 timeout".into()))?
        .map_err(|e| CandyBarError::NetworkManager(format!("AP activation failed: {e}")))?;

        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let dev = self.proxy_at(device_path, NM_DEVICE_IFACE).await?;
            let state: u32 = self.get_prop_or(&dev, "State", 0).await;
            if state == NM_DEVICE_STATE_ACTIVATED {
                let st = self.get_wifi_status(device_path).await?;
                if st.ipv4 == Some(params.gateway) {
                    info!(
                        ssid = %sanitize_for_log(&params.ssid),
                        gateway = %params.gateway,
                        channel = params.channel,
                        "NetworkManager volatile AP is active"
                    );
                    return Ok(ActivatedProfile {
                        connection_path: conn_path.as_str().to_string(),
                        active_connection_path: active_path.as_str().to_string(),
                    });
                }
            } else if state == NM_DEVICE_STATE_FAILED {
                let _ = self.deactivate_connection(active_path.as_str()).await;
                return Err(CandyBarError::NetworkManager(
                    "Wi-Fi device entered FAILED state while starting AP".into(),
                ));
            }
            sleep(Duration::from_millis(200)).await;
        }

        // Clean up dangling AP activation on timeout
        let _ = self.deactivate_connection(active_path.as_str()).await;
        Err(CandyBarError::NetworkManager(
            "timed out waiting for AP gateway IPv4 activation".into(),
        ))
    }

    async fn deactivate_connection(&self, active_conn_path: &str) -> Result<(), CandyBarError> {
        if active_conn_path.is_empty() || active_conn_path == "/" {
            return Ok(());
        }
        let nm = self.nm_proxy().await?;
        let obj = OwnedObjectPath::try_from(active_conn_path)
            .map_err(|e| CandyBarError::NetworkManager(format!("invalid active path: {e}")))?;
        let _ = timeout(
            DBUS_TIMEOUT,
            nm.call::<_, _, ()>("DeactivateConnection", &(obj,)),
        )
        .await;
        Ok(())
    }

    async fn wait_device_disconnected(
        &self,
        device_path: &str,
        wait_timeout: Duration,
    ) -> Result<(), CandyBarError> {
        let deadline = Instant::now() + wait_timeout;
        while Instant::now() < deadline {
            let dev = self.proxy_at(device_path, NM_DEVICE_IFACE).await?;
            let state: u32 = self.get_prop_or(&dev, "State", 0).await;
            if state <= NM_DEVICE_STATE_DISCONNECTED {
                return Ok(());
            }
            sleep(Duration::from_millis(150)).await;
        }
        Err(CandyBarError::NetworkManager(
            "timed out waiting for Wi-Fi device to disconnect".into(),
        ))
    }

    async fn activate_saved_profile(
        &self,
        device_path: &str,
        connection_path: &str,
    ) -> Result<String, CandyBarError> {
        let nm = self.nm_proxy().await?;
        let conn_obj = OwnedObjectPath::try_from(connection_path)
            .map_err(|e| CandyBarError::NetworkManager(format!("invalid connection path: {e}")))?;
        let dev_obj = OwnedObjectPath::try_from(device_path)
            .map_err(|e| CandyBarError::NetworkManager(format!("invalid device path: {e}")))?;
        let specific_obj = OwnedObjectPath::try_from("/").unwrap();

        let active: OwnedObjectPath = timeout(
            DBUS_TIMEOUT,
            nm.call("ActivateConnection", &(conn_obj, dev_obj, specific_obj)),
        )
        .await
        .map_err(|_| CandyBarError::NetworkManager("ActivateConnection timeout".into()))?
        .map_err(|e| CandyBarError::NetworkManager(format!("ActivateConnection failed: {e}")))?;

        Ok(active.as_str().to_string())
    }

    async fn add_and_activate_candidate_sta(
        &self,
        device_path: &str,
        params: &StaConnectParams,
    ) -> Result<ActivatedProfile, CandyBarError> {
        let nm = self.nm_proxy().await?;
        let uuid = uuid::Uuid::new_v4().to_string();
        let pending_id = format!("{CANDYBAR_PENDING_PREFIX}{}", &uuid[..8]);

        let mut conn_sec: HashMap<&str, Value<'_>> = HashMap::new();
        conn_sec.insert("id", Value::from(pending_id.as_str()));
        conn_sec.insert("type", Value::from("802-11-wireless"));
        conn_sec.insert("uuid", Value::from(uuid.as_str()));
        conn_sec.insert("autoconnect", Value::from(false));
        conn_sec.insert("autoconnect-priority", Value::from(params.priority));

        let mut wifi_sec: HashMap<&str, Value<'_>> = HashMap::new();
        wifi_sec.insert("ssid", Value::from(params.ssid.as_bytes().to_vec()));
        wifi_sec.insert("mode", Value::from("infrastructure"));
        if params.hidden {
            wifi_sec.insert("hidden", Value::from(true));
        }

        let mut ipv4_sec: HashMap<&str, Value<'_>> = HashMap::new();
        ipv4_sec.insert("method", Value::from("auto"));
        ipv4_sec.insert("dhcp-send-hostname", Value::from(true));

        let mut ipv6_sec: HashMap<&str, Value<'_>> = HashMap::new();
        ipv6_sec.insert("method", Value::from("auto"));

        let mut profile: NmSettingsMap<'_> = HashMap::new();
        profile.insert("connection", conn_sec);
        profile.insert("802-11-wireless", wifi_sec);
        profile.insert("ipv4", ipv4_sec);
        profile.insert("ipv6", ipv6_sec);

        if params.security != WifiSecurity::Open {
            let psk = params.password.as_ref().ok_or_else(|| {
                CandyBarError::validation(
                    "MISSING_PASSWORD",
                    "Password is required for secured Wi-Fi networks.",
                    Some("password"),
                )
            })?;
            let mut wsec: HashMap<&str, Value<'_>> = HashMap::new();
            match params.security {
                WifiSecurity::Wpa3 => {
                    wsec.insert("key-mgmt", Value::from("sae"));
                    wsec.insert("pmf", Value::from(3i32));
                }
                _ => {
                    wsec.insert("key-mgmt", Value::from("wpa-psk"));
                }
            }
            wsec.insert("psk", Value::from(psk.expose_secret()));
            wsec.insert("psk-flags", Value::from(0u32));
            profile.insert("802-11-wireless-security", wsec);
        }

        let mut options: HashMap<&str, Value<'_>> = HashMap::new();
        options.insert("persist", Value::from("memory"));

        let dev_obj = OwnedObjectPath::try_from(device_path)
            .map_err(|e| CandyBarError::NetworkManager(format!("invalid device path: {e}")))?;
        let specific_obj = OwnedObjectPath::try_from("/").unwrap();

        let (conn_path, active_path, _): (
            OwnedObjectPath,
            OwnedObjectPath,
            HashMap<String, OwnedValue>,
        ) = timeout(
            Duration::from_secs(15),
            nm.call(
                "AddAndActivateConnection2",
                &(profile, dev_obj, specific_obj, options),
            ),
        )
        .await
        .map_err(|_| CandyBarError::ProvisioningFailed {
            code: ProvisioningErrorCode::ConnectTimeout,
            message: "Timed out submitting Wi-Fi connection to NetworkManager.".into(),
        })?
        .map_err(|e| {
            warn!(dbus_error = %e, "NetworkManager rejected AddAndActivateConnection2");
            CandyBarError::ProvisioningFailed {
                code: ProvisioningErrorCode::InternalError,
                message: ProvisioningErrorCode::InternalError
                    .default_message()
                    .to_string(),
            }
        })?;

        Ok(ActivatedProfile {
            connection_path: conn_path.as_str().to_string(),
            active_connection_path: active_path.as_str().to_string(),
        })
    }

    async fn wait_for_sta_activation(
        &self,
        device_path: &str,
        wait_timeout: Duration,
    ) -> Result<ActiveWifiStatus, CandyBarError> {
        let dev = self.proxy_at(device_path, NM_DEVICE_IFACE).await?;
        let mut state_stream = dev
            .receive_signal("StateChanged")
            .await
            .map_err(|e| CandyBarError::NetworkManager(format!("StateChanged subscribe: {e}")))?;

        let deadline = Instant::now() + wait_timeout;

        loop {
            // Check current StateReason on every iteration so fast failures that occurred
            // before StateChanged subscription completed are caught immediately!
            let (cur_state, cur_reason): (u32, u32) =
                self.get_prop_or(&dev, "StateReason", (0u32, 0u32)).await;
            if cur_state == NM_DEVICE_STATE_NEED_AUTH {
                return Err(CandyBarError::ProvisioningFailed {
                    code: ProvisioningErrorCode::AuthFailed,
                    message: ProvisioningErrorCode::AuthFailed
                        .default_message()
                        .to_string(),
                });
            }
            if cur_state == NM_DEVICE_STATE_FAILED {
                let (code, message) = map_nm_reason(cur_reason);
                return Err(CandyBarError::ProvisioningFailed { code, message });
            }

            let st = self.get_wifi_status(device_path).await?;
            if st.connected && st.ipv4.is_some() {
                return Ok(st);
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CandyBarError::ProvisioningFailed {
                    code: ProvisioningErrorCode::ConnectTimeout,
                    message: ProvisioningErrorCode::ConnectTimeout
                        .default_message()
                        .to_string(),
                });
            }

            let step = remaining.min(Duration::from_millis(500));
            if let Ok(Some(msg)) = timeout(step, state_stream.next()).await {
                if let Ok((new_state, _old_state, reason)) =
                    msg.body().deserialize::<(u32, u32, u32)>()
                {
                    debug!(
                        new_state,
                        reason, "NM Wi-Fi device StateChanged during provisioning"
                    );
                    if new_state == NM_DEVICE_STATE_NEED_AUTH {
                        return Err(CandyBarError::ProvisioningFailed {
                            code: ProvisioningErrorCode::AuthFailed,
                            message: ProvisioningErrorCode::AuthFailed
                                .default_message()
                                .to_string(),
                        });
                    }
                    if new_state == NM_DEVICE_STATE_FAILED {
                        let (code, message) = map_nm_reason(reason);
                        return Err(CandyBarError::ProvisioningFailed { code, message });
                    }
                }
            }
        }
    }

    async fn commit_profile_to_disk(
        &self,
        connection_path: &str,
        params: &StaConnectParams,
    ) -> Result<(), CandyBarError> {
        let proxy = self.proxy_at(connection_path, NM_CONN_IFACE).await?;
        let mut settings = self.get_connection_settings(connection_path).await?;

        if let Some(conn_sec) = settings.get_mut("connection") {
            conn_sec.insert(
                "id".to_string(),
                OwnedValue::try_from(Value::from(params.ssid.as_str())).unwrap(),
            );
            conn_sec.insert(
                "autoconnect".to_string(),
                OwnedValue::try_from(Value::from(params.auto_connect)).unwrap(),
            );
            conn_sec.insert(
                "autoconnect-priority".to_string(),
                OwnedValue::try_from(Value::from(params.priority)).unwrap(),
            );
        }

        if params.security != WifiSecurity::Open {
            if let Some(ref psk) = params.password {
                let wsec = settings
                    .entry("802-11-wireless-security".to_string())
                    .or_default();
                wsec.insert(
                    "psk".to_string(),
                    OwnedValue::try_from(Value::from(psk.expose_secret())).unwrap(),
                );
                wsec.insert(
                    "psk-flags".to_string(),
                    OwnedValue::try_from(Value::from(0u32)).unwrap(),
                );
            }
        }

        const UPDATE2_TO_DISK: u32 = 0x1;
        let args: HashMap<&str, Value<'_>> = HashMap::new();
        let _res: HashMap<String, OwnedValue> = timeout(
            DBUS_TIMEOUT,
            proxy.call("Update2", &(settings, UPDATE2_TO_DISK, args)),
        )
        .await
        .map_err(|_| CandyBarError::NetworkManager("Update2 TO_DISK timeout".into()))?
        .map_err(|e| CandyBarError::NetworkManager(format!("Update2 TO_DISK failed: {e}")))?;

        if let Ok(existing) = self.list_saved_wifi_profiles().await {
            for prof in existing {
                if !prof.is_ap && prof.ssid == params.ssid && prof.object_path != connection_path {
                    info!(
                        old_id = %prof.id,
                        ssid = %sanitize_for_log(&params.ssid),
                        "Removing superseded duplicate profile for same SSID"
                    );
                    let _ = self.delete_profile(&prof.object_path).await;
                }
            }
        }

        Ok(())
    }

    async fn delete_profile(&self, connection_path: &str) -> Result<(), CandyBarError> {
        if connection_path.is_empty() || connection_path == "/" {
            return Ok(());
        }
        let proxy = self.proxy_at(connection_path, NM_CONN_IFACE).await?;
        timeout(DBUS_TIMEOUT, proxy.call::<_, _, ()>("Delete", &()))
            .await
            .map_err(|_| CandyBarError::NetworkManager("Connection.Delete timeout".into()))?
            .map_err(|e| CandyBarError::NetworkManager(format!("Connection.Delete failed: {e}")))?;
        Ok(())
    }

    async fn validate_connectivity(
        &self,
        status: &ActiveWifiStatus,
        probe_enabled: bool,
        probe_host: &str,
        probe_timeout: Duration,
    ) -> Result<(), CandyBarError> {
        check_connectivity(status, probe_enabled, probe_host, probe_timeout).await
    }
}
