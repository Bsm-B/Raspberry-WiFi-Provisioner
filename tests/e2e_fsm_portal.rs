use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use tokio::sync::{broadcast, watch, Mutex};
use tokio::time::{sleep, Instant};
use tower::ServiceExt;

use candybar_wifi::config::Config;
use candybar_wifi::dnsmasq::{DhcpDnsController, DnsmasqParams};
use candybar_wifi::error::{CandyBarError, ProvisioningErrorCode};
use candybar_wifi::firewall::FirewallController;
use candybar_wifi::hostname::{HostnameController, HostnameStatus};
use candybar_wifi::network::{
    ActivatedProfile, ActiveWifiStatus, ApStartParams, NetworkBackend, NetworkEvent,
    RawAccessPoint, SavedWifiProfile, StaConnectParams, WifiDeviceInfo, WifiSecurity,
};
use candybar_wifi::portal::build_router;
use candybar_wifi::state::{ProvisioningOrchestrator, ServiceState};

struct MockState {
    nm_running: bool,
    device_present: bool,
    wifi_status: ActiveWifiStatus,
    saved_profiles: Vec<SavedWifiProfile>,
    scan_results: Vec<RawAccessPoint>,
    next_sta_outcome: Result<Ipv4Addr, ProvisioningErrorCode>,
    connectivity_ok: bool,
    ap_starts: usize,
    ap_stops: usize,
    scan_calls: usize,
    sta_attempts: usize,
    committed_profiles: Vec<String>,
    deleted_profiles: Vec<String>,
    orphans_cleaned: usize,
}

struct MockNetworkBackend {
    inner: Mutex<MockState>,
    events_tx: broadcast::Sender<NetworkEvent>,
}

impl MockNetworkBackend {
    fn new(state: MockState) -> Self {
        let (events_tx, _) = broadcast::channel(32);
        Self {
            inner: Mutex::new(state),
            events_tx,
        }
    }

    fn emit(&self, ev: NetworkEvent) {
        let _ = self.events_tx.send(ev);
    }
}

#[async_trait]
impl NetworkBackend for MockNetworkBackend {
    fn subscribe_events(&self) -> broadcast::Receiver<NetworkEvent> {
        self.events_tx.subscribe()
    }

    async fn is_nm_running(&self) -> bool {
        self.inner.lock().await.nm_running
    }

    async fn find_wifi_device(&self, _preferred: &str) -> Result<WifiDeviceInfo, CandyBarError> {
        let st = self.inner.lock().await;
        if !st.device_present {
            return Err(CandyBarError::NoWifiDevice("mock device absent".into()));
        }
        Ok(WifiDeviceInfo {
            object_path: "/org/freedesktop/NetworkManager/Devices/1".into(),
            interface: "wlan0".into(),
            driver: "brcmfmac".into(),
            supports_ap: true,
            state: 30,
        })
    }

    async fn ensure_wireless_enabled(&self) -> Result<(), CandyBarError> {
        Ok(())
    }

    async fn get_wifi_status(&self, _device_path: &str) -> Result<ActiveWifiStatus, CandyBarError> {
        Ok(self.inner.lock().await.wifi_status.clone())
    }

    async fn has_active_ethernet(&self) -> Result<bool, CandyBarError> {
        Ok(false)
    }

    async fn list_saved_wifi_profiles(&self) -> Result<Vec<SavedWifiProfile>, CandyBarError> {
        Ok(self.inner.lock().await.saved_profiles.clone())
    }

    async fn cleanup_orphaned_profiles(&self) -> Result<usize, CandyBarError> {
        let mut st = self.inner.lock().await;
        let before = st.saved_profiles.len();
        st.saved_profiles
            .retain(|p| p.id != "candybar-ap" && !p.id.starts_with("candybar-pending-"));
        let removed = before - st.saved_profiles.len();
        st.orphans_cleaned += removed;
        Ok(removed)
    }

    async fn scan_networks(
        &self,
        _device_path: &str,
    ) -> Result<Vec<RawAccessPoint>, CandyBarError> {
        let mut st = self.inner.lock().await;
        st.scan_calls += 1;
        Ok(st.scan_results.clone())
    }

    async fn start_ap(
        &self,
        _device_path: &str,
        params: &ApStartParams,
    ) -> Result<ActivatedProfile, CandyBarError> {
        let mut st = self.inner.lock().await;
        st.ap_starts += 1;
        st.wifi_status = ActiveWifiStatus {
            connected: false,
            is_ap_mode: true,
            ssid: Some(params.ssid.clone()),
            ipv4: Some(params.gateway),
            gateway: None,
            active_connection_path: Some("/nm/active/ap".into()),
        };
        Ok(ActivatedProfile {
            connection_path: "/nm/settings/ap".into(),
            active_connection_path: "/nm/active/ap".into(),
        })
    }

    async fn deactivate_connection(&self, _active_conn_path: &str) -> Result<(), CandyBarError> {
        let mut st = self.inner.lock().await;
        st.ap_stops += 1;
        st.wifi_status.is_ap_mode = false;
        st.wifi_status.connected = false;
        st.wifi_status.ipv4 = None;
        Ok(())
    }

    async fn wait_device_disconnected(
        &self,
        _device_path: &str,
        _timeout: Duration,
    ) -> Result<(), CandyBarError> {
        Ok(())
    }

    async fn activate_saved_profile(
        &self,
        _device_path: &str,
        _connection_path: &str,
    ) -> Result<String, CandyBarError> {
        Ok("/nm/active/saved".into())
    }

    async fn add_and_activate_candidate_sta(
        &self,
        _device_path: &str,
        params: &StaConnectParams,
    ) -> Result<ActivatedProfile, CandyBarError> {
        self.inner.lock().await.sta_attempts += 1;
        let path = format!("/nm/settings/candidate-{}", params.ssid);
        Ok(ActivatedProfile {
            connection_path: path,
            active_connection_path: "/nm/active/sta".into(),
        })
    }

    async fn wait_for_sta_activation(
        &self,
        _device_path: &str,
        _timeout: Duration,
    ) -> Result<ActiveWifiStatus, CandyBarError> {
        let mut st = self.inner.lock().await;
        match st.next_sta_outcome {
            Ok(ip) => {
                st.wifi_status = ActiveWifiStatus {
                    connected: true,
                    is_ap_mode: false,
                    ssid: Some("HomeWiFi".into()),
                    ipv4: Some(ip),
                    gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
                    active_connection_path: Some("/nm/active/sta".into()),
                };
                Ok(st.wifi_status.clone())
            }
            Err(code) => Err(CandyBarError::ProvisioningFailed {
                code,
                message: code.default_message().to_string(),
            }),
        }
    }

    async fn commit_profile_to_disk(
        &self,
        connection_path: &str,
        params: &StaConnectParams,
    ) -> Result<(), CandyBarError> {
        let mut st = self.inner.lock().await;
        st.committed_profiles.push(connection_path.to_string());
        st.saved_profiles.push(SavedWifiProfile {
            object_path: connection_path.to_string(),
            id: params.ssid.clone(),
            ssid: params.ssid.clone(),
            priority: params.priority,
            is_ap: false,
        });
        Ok(())
    }

    async fn delete_profile(&self, connection_path: &str) -> Result<(), CandyBarError> {
        let mut st = self.inner.lock().await;
        st.deleted_profiles.push(connection_path.to_string());
        st.saved_profiles
            .retain(|p| p.object_path != connection_path);
        Ok(())
    }

    async fn validate_connectivity(
        &self,
        _status: &ActiveWifiStatus,
        _probe_enabled: bool,
        _probe_host: &str,
        _probe_timeout: Duration,
    ) -> Result<(), CandyBarError> {
        if self.inner.lock().await.connectivity_ok {
            Ok(())
        } else {
            Err(CandyBarError::ProvisioningFailed {
                code: ProvisioningErrorCode::ConnectivityFailed,
                message: ProvisioningErrorCode::ConnectivityFailed
                    .default_message()
                    .to_string(),
            })
        }
    }
}

#[derive(Default)]
struct MockDnsmasq {
    running: Mutex<bool>,
}

#[async_trait]
impl DhcpDnsController for MockDnsmasq {
    async fn cleanup_stale(&self) -> Result<(), CandyBarError> {
        Ok(())
    }
    async fn start(&self, _params: &DnsmasqParams) -> Result<(), CandyBarError> {
        *self.running.lock().await = true;
        Ok(())
    }
    async fn reload_hosts(&self, _params: &DnsmasqParams) -> Result<(), CandyBarError> {
        Ok(())
    }
    async fn stop(&self) -> Result<(), CandyBarError> {
        *self.running.lock().await = false;
        Ok(())
    }
    async fn is_running(&self) -> bool {
        *self.running.lock().await
    }
    async fn active_lease_count(&self) -> usize {
        0
    }
}

#[derive(Default)]
struct MockFirewall {
    active: Mutex<bool>,
}

#[async_trait]
impl FirewallController for MockFirewall {
    async fn apply_ap_rules(&self, _: &str, _: Ipv4Addr, _: u16) -> Result<(), CandyBarError> {
        *self.active.lock().await = true;
        Ok(())
    }
    async fn remove_ap_rules(&self) -> Result<(), CandyBarError> {
        *self.active.lock().await = false;
        Ok(())
    }
}

#[derive(Default)]
struct MockHostname {
    modes: Mutex<Vec<String>>,
}

#[async_trait]
impl HostnameController for MockHostname {
    async fn apply_hostname(
        &self,
        hostname: &str,
        _pretty: &str,
        _mdns: bool,
        domain: &str,
    ) -> Result<HostnameStatus, CandyBarError> {
        Ok(HostnameStatus {
            configured_hostname: hostname.to_string(),
            active_mdns_hostname: hostname.to_string(),
            active_fqdn: format!("{hostname}.{domain}"),
            conflict_detected: false,
            multicast_joined: true,
        })
    }

    async fn sync_mode(
        &self,
        hostname: &str,
        _mdns: bool,
        domain: &str,
        _iface: &str,
        mode: &str,
        _port: u16,
    ) -> Result<HostnameStatus, CandyBarError> {
        self.modes.lock().await.push(mode.to_string());
        Ok(HostnameStatus {
            configured_hostname: hostname.to_string(),
            active_mdns_hostname: hostname.to_string(),
            active_fqdn: format!("{hostname}.{domain}"),
            conflict_detected: false,
            multicast_joined: true,
        })
    }

    async fn query_status(
        &self,
        hostname: &str,
        _mdns: bool,
        domain: &str,
        _iface: &str,
    ) -> HostnameStatus {
        HostnameStatus {
            configured_hostname: hostname.to_string(),
            active_mdns_hostname: hostname.to_string(),
            active_fqdn: format!("{hostname}.{domain}"),
            conflict_detected: false,
            multicast_joined: true,
        }
    }
}

fn fast_test_config(state_dir: &std::path::Path) -> Config {
    let mut cfg = Config::default();
    cfg.ap.teardown_grace_ms = 20;
    cfg.ap.idle_recovery_secs = 0;
    cfg.network.boot_connect_timeout = 0;
    cfg.network.connection_timeout = 5;
    cfg.network.disconnect_grace_secs = 1;
    cfg.portal.scan_cooldown_secs = 2;
    cfg.runtime.state_dir = state_dir.to_path_buf();
    cfg
}

async fn wait_for_state(
    rx: &watch::Receiver<candybar_wifi::state::ServiceSnapshot>,
    target: ServiceState,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if rx.borrow().fsm_state == target {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "Timed out waiting for state {:?}; current state is {:?}",
        target,
        rx.borrow().fsm_state
    );
}

#[tokio::test]
async fn e2e_happy_path_provision_commits_profile_and_preserves_existing_saved_networks() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Arc::new(fast_test_config(tmp.path()));

    let nm = Arc::new(MockNetworkBackend::new(MockState {
        nm_running: true,
        device_present: true,
        wifi_status: ActiveWifiStatus {
            connected: false,
            is_ap_mode: false,
            ssid: None,
            ipv4: None,
            gateway: None,
            active_connection_path: None,
        },
        saved_profiles: vec![
            SavedWifiProfile {
                object_path: "/nm/settings/office".into(),
                id: "OfficeWiFi".into(),
                ssid: "OfficeWiFi".into(),
                priority: 5,
                is_ap: false,
            },
            SavedWifiProfile {
                object_path: "/nm/settings/orphan-ap".into(),
                id: "candybar-ap".into(),
                ssid: "CandyBar-Setup".into(),
                priority: 0,
                is_ap: true,
            },
            SavedWifiProfile {
                object_path: "/nm/settings/orphan-pending".into(),
                id: "candybar-pending-1234".into(),
                ssid: "Stale".into(),
                priority: 0,
                is_ap: false,
            },
        ],
        scan_results: vec![RawAccessPoint {
            ssid_bytes: b"HomeWiFi".to_vec(),
            strength: 82,
            frequency_mhz: 5180,
            security: WifiSecurity::Wpa2,
        }],
        next_sta_outcome: Ok(Ipv4Addr::new(192, 168, 1, 42)),
        connectivity_ok: true,
        ap_starts: 0,
        ap_stops: 0,
        scan_calls: 0,
        sta_attempts: 0,
        committed_profiles: vec![],
        deleted_profiles: vec![],
        orphans_cleaned: 0,
    }));

    let dns = Arc::new(MockDnsmasq::default());
    let fw = Arc::new(MockFirewall::default());
    let host = Arc::new(MockHostname::default());

    let orch = ProvisioningOrchestrator::new(
        cfg,
        nm.clone(),
        dns.clone(),
        fw.clone(),
        host.clone(),
        false,
    );
    let shared = orch.portal_shared_state();
    let router = build_router(shared.clone());

    let (sd_tx, sd_rx) = watch::channel(false);
    let task = tokio::spawn(orch.run(sd_rx));

    wait_for_state(&shared.status_rx, ServiceState::ApMode).await;
    assert_eq!(nm.inner.lock().await.orphans_cleaned, 2);
    assert!(*dns.running.lock().await);
    assert!(*fw.active.lock().await);

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/networks")
                .header(header::HOST, "candybar.local")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["networks"][0]["ssid"], "HomeWiFi");
    assert_eq!(json["networks"][0]["signal_bars"], 4);

    let connect_req = Request::builder()
        .method("POST")
        .uri("/api/v1/connect")
        .header(header::HOST, "192.168.4.1")
        .header("x-candybar-request", "1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"ssid":"HomeWiFi","password":"SuperSecret123","security":"wpa2","hidden":false,"auto_connect":true}"#,
        ))
        .unwrap();
    let resp = router.clone().oneshot(connect_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    wait_for_state(&shared.status_rx, ServiceState::NormalMode).await;
    assert!(!*dns.running.lock().await);
    assert!(!*fw.active.lock().await);
    {
        let st = nm.inner.lock().await;
        assert_eq!(st.committed_profiles.len(), 1);
        assert!(st.saved_profiles.iter().any(|p| p.ssid == "OfficeWiFi"));
        assert!(st.saved_profiles.iter().any(|p| p.ssid == "HomeWiFi"));
    }
    assert_eq!(host.modes.lock().await.as_slice(), &["ap", "sta"]);

    let _ = sd_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn e2e_wrong_password_and_concurrent_connect_race_protection() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Arc::new(fast_test_config(tmp.path()));

    let nm = Arc::new(MockNetworkBackend::new(MockState {
        nm_running: true,
        device_present: true,
        wifi_status: ActiveWifiStatus {
            connected: false,
            is_ap_mode: false,
            ssid: None,
            ipv4: None,
            gateway: None,
            active_connection_path: None,
        },
        saved_profiles: vec![SavedWifiProfile {
            object_path: "/nm/settings/office".into(),
            id: "OfficeWiFi".into(),
            ssid: "OfficeWiFi".into(),
            priority: 5,
            is_ap: false,
        }],
        scan_results: vec![RawAccessPoint {
            ssid_bytes: b"HomeWiFi".to_vec(),
            strength: 75,
            frequency_mhz: 2437,
            security: WifiSecurity::Wpa2,
        }],
        next_sta_outcome: Err(ProvisioningErrorCode::AuthFailed),
        connectivity_ok: true,
        ap_starts: 0,
        ap_stops: 0,
        scan_calls: 0,
        sta_attempts: 0,
        committed_profiles: vec![],
        deleted_profiles: vec![],
        orphans_cleaned: 0,
    }));

    let dns = Arc::new(MockDnsmasq::default());
    let fw = Arc::new(MockFirewall::default());
    let host = Arc::new(MockHostname::default());

    let orch = ProvisioningOrchestrator::new(
        cfg,
        nm.clone(),
        dns.clone(),
        fw.clone(),
        host.clone(),
        false,
    );
    let shared = orch.portal_shared_state();
    let router = build_router(shared.clone());

    let (sd_tx, sd_rx) = watch::channel(false);
    let task = tokio::spawn(orch.run(sd_rx));

    wait_for_state(&shared.status_rx, ServiceState::ApMode).await;

    // Fire TWO concurrent POST /api/v1/connect requests simultaneously -> exactly one 202 and one 409!
    let r1 = Request::builder()
        .method("POST")
        .uri("/api/v1/connect")
        .header(header::HOST, "candybar.local")
        .header("x-candybar-request", "1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"ssid":"HomeWiFi","password":"WrongPassword99","security":"wpa2"}"#,
        ))
        .unwrap();
    let r2 = Request::builder()
        .method("POST")
        .uri("/api/v1/connect")
        .header(header::HOST, "candybar.local")
        .header("x-candybar-request", "1")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"ssid":"OtherWiFi","password":"StalePassword99","security":"wpa2"}"#,
        ))
        .unwrap();

    let (resp1, resp2) = tokio::join!(router.clone().oneshot(r1), router.clone().oneshot(r2));
    let statuses = [resp1.unwrap().status(), resp2.unwrap().status()];
    assert!(statuses.contains(&StatusCode::ACCEPTED));
    assert!(statuses.contains(&StatusCode::CONFLICT));

    // Wait until AP recovers with last_error populated
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let snap = shared.status_rx.borrow().clone();
        if snap.fsm_state == ServiceState::ApMode && snap.last_error.is_some() {
            break;
        }
        sleep(Duration::from_millis(30)).await;
    }

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/status")
                .header(header::HOST, "192.168.4.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body_str = String::from_utf8_lossy(&body);
    assert!(!body_str.contains("WrongPassword99"));
    assert!(!body_str.contains("StalePassword99"));

    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["state"], "ap_ready");
    assert_eq!(json["last_error"]["code"], "AUTH_FAILED");

    {
        let st = nm.inner.lock().await;
        // Verify rejected second request NEVER executed after recovery!
        assert_eq!(st.sta_attempts, 1);
        assert_eq!(st.committed_profiles.len(), 0);
        assert_eq!(st.deleted_profiles.len(), 1);
        assert!(st.saved_profiles.iter().any(|p| p.ssid == "OfficeWiFi"));
        assert_eq!(st.ap_starts, 2);
    }

    let _ = sd_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn e2e_ignores_unrelated_device_removal_and_scans_once_on_explicit_refresh() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = Arc::new(fast_test_config(tmp.path()));

    let nm = Arc::new(MockNetworkBackend::new(MockState {
        nm_running: true,
        device_present: true,
        wifi_status: ActiveWifiStatus {
            connected: false,
            is_ap_mode: false,
            ssid: None,
            ipv4: None,
            gateway: None,
            active_connection_path: None,
        },
        saved_profiles: vec![],
        scan_results: vec![],
        next_sta_outcome: Ok(Ipv4Addr::new(192, 168, 1, 50)),
        connectivity_ok: true,
        ap_starts: 0,
        ap_stops: 0,
        scan_calls: 0,
        sta_attempts: 0,
        committed_profiles: vec![],
        deleted_profiles: vec![],
        orphans_cleaned: 0,
    }));

    let dns = Arc::new(MockDnsmasq::default());
    let fw = Arc::new(MockFirewall::default());
    let host = Arc::new(MockHostname::default());

    let orch = ProvisioningOrchestrator::new(
        cfg,
        nm.clone(),
        dns.clone(),
        fw.clone(),
        host.clone(),
        false,
    );
    let shared = orch.portal_shared_state();
    let router = build_router(shared.clone());

    let (sd_tx, sd_rx) = watch::channel(false);
    let task = tokio::spawn(orch.run(sd_rx));

    wait_for_state(&shared.status_rx, ServiceState::ApMode).await;
    assert_eq!(nm.inner.lock().await.scan_calls, 1);

    // 1. Unrelated Docker veth / USB eth removal MUST NOT tear down our Wi-Fi AP!
    nm.emit(NetworkEvent::DeviceRemoved {
        interface: "/org/freedesktop/NetworkManager/Devices/99".into(),
    });
    sleep(Duration::from_millis(120)).await;
    assert_eq!(shared.status_rx.borrow().fsm_state, ServiceState::ApMode);
    assert!(*dns.running.lock().await);

    // 2. Explicit POST /api/v1/scan must run scan_networks exactly ONCE (not twice!)
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/scan")
                .header(header::HOST, "192.168.4.1")
                .header("x-candybar-request", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // Wait for AP to restart after single rescan
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if nm.inner.lock().await.ap_starts == 2
            && shared.status_rx.borrow().fsm_state == ServiceState::ApMode
        {
            break;
        }
        sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(nm.inner.lock().await.scan_calls, 2);

    // 3. Simulate NM crash & recovery
    nm.inner.lock().await.nm_running = false;
    nm.emit(NetworkEvent::NmDisappeared);
    wait_for_state(&shared.status_rx, ServiceState::WaitingForNm).await;
    assert!(!*dns.running.lock().await);
    assert!(!*fw.active.lock().await);

    nm.inner.lock().await.nm_running = true;
    nm.emit(NetworkEvent::NmAppeared);
    wait_for_state(&shared.status_rx, ServiceState::ApMode).await;

    // 4. Simulate actual managed Wi-Fi device removal -> NoWifiDevice -> recovery
    nm.inner.lock().await.device_present = false;
    nm.emit(NetworkEvent::DeviceRemoved {
        interface: "/org/freedesktop/NetworkManager/Devices/1".into(),
    });
    wait_for_state(&shared.status_rx, ServiceState::NoWifiDevice).await;

    nm.inner.lock().await.device_present = true;
    nm.emit(NetworkEvent::DeviceAdded {
        interface: "/org/freedesktop/NetworkManager/Devices/1".into(),
    });
    wait_for_state(&shared.status_rx, ServiceState::ApMode).await;

    let _ = sd_tx.send(true);
    let _ = task.await;
}
