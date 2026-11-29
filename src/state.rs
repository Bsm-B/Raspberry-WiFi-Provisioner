use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch, Mutex, RwLock};
use tokio::time::sleep;
use tracing::{error, info, warn};

use crate::config::{
    atomic_write_file, validate_target_ssid, validate_wpa2_passphrase, validate_wpa3_passphrase,
    Config,
};
use crate::dnsmasq::{DhcpDnsController, DnsmasqParams};
use crate::error::{sanitize_for_log, CandyBarError, ProvisioningErrorCode};
use crate::firewall::FirewallController;
use crate::hostname::{HostnameController, HostnameStatus};
use crate::network::{
    deduplicate_networks, ActivatedProfile, ApStartParams, NetworkBackend, NetworkEvent,
    StaConnectParams, WifiDeviceInfo, WifiNetwork, WifiSecurity,
};
use crate::portal::handlers::RateLimiterState;
use crate::portal::PortalServerHandle;

/// Explicit service state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServiceState {
    Initializing,
    WaitingForNm,
    NoWifiDevice,
    CheckingNetwork,
    NormalMode,
    ApStarting,
    ApMode,
    Connecting,
    Validating,
    ApBackoff,
    ShuttingDown,
}

impl ServiceState {
    /// API-friendly state token consumed by the captive portal UI.
    pub fn api_state(self) -> &'static str {
        match self {
            Self::ApMode => "ap_ready",
            Self::Connecting | Self::Validating => "connecting",
            Self::NormalMode => "connected",
            Self::ApStarting
            | Self::ApBackoff
            | Self::CheckingNetwork
            | Self::Initializing
            | Self::WaitingForNm
            | Self::NoWifiDevice
            | Self::ShuttingDown => "recovering",
        }
    }

    /// Enforce legal state machine transitions so invalid jumps are prevented.
    pub fn can_transition_to(self, next: Self) -> bool {
        if self == next || next == Self::ShuttingDown {
            return true;
        }
        match self {
            Self::Initializing => matches!(
                next,
                Self::WaitingForNm | Self::NoWifiDevice | Self::CheckingNetwork
            ),
            Self::WaitingForNm => matches!(next, Self::Initializing),
            Self::NoWifiDevice => matches!(next, Self::CheckingNetwork | Self::WaitingForNm),
            Self::CheckingNetwork => matches!(
                next,
                Self::NormalMode | Self::ApStarting | Self::NoWifiDevice | Self::WaitingForNm
            ),
            Self::NormalMode => matches!(
                next,
                Self::CheckingNetwork | Self::ApStarting | Self::NoWifiDevice | Self::WaitingForNm
            ),
            Self::ApStarting => matches!(
                next,
                Self::ApMode | Self::ApBackoff | Self::NoWifiDevice | Self::WaitingForNm
            ),
            Self::ApMode => matches!(
                next,
                Self::Connecting
                    | Self::CheckingNetwork
                    | Self::ApStarting
                    | Self::NoWifiDevice
                    | Self::WaitingForNm
            ),
            Self::Connecting => matches!(
                next,
                Self::Validating | Self::ApStarting | Self::NoWifiDevice | Self::WaitingForNm
            ),
            Self::Validating => matches!(
                next,
                Self::NormalMode | Self::ApStarting | Self::NoWifiDevice | Self::WaitingForNm
            ),
            Self::ApBackoff => matches!(
                next,
                Self::CheckingNetwork | Self::NoWifiDevice | Self::WaitingForNm
            ),
            Self::ShuttingDown => false,
        }
    }
}

/// Last provisioning failure retained across AP teardown/reopen so the mobile UI can
/// immediately display why the previous attempt failed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastErrorRecord {
    pub attempt_id: String,
    pub ssid: String,
    pub hidden: bool,
    pub security: WifiSecurity,
    pub code: ProvisioningErrorCode,
    pub message: String,
    #[serde(skip)]
    pub occurred_at: Option<Instant>,
}

/// Immutable status snapshot published to HTTP handlers via a lock-free `watch` channel.
#[derive(Debug, Clone)]
pub struct ServiceSnapshot {
    pub fsm_state: ServiceState,
    pub started_at: Instant,
    pub device_name: String,
    pub hostname_fqdn: String,
    pub active_fqdn: String,
    pub hostname_conflict: bool,
    pub target_url: String,
    pub ap_ssid: String,
    pub ap_ip: Ipv4Addr,
    pub portal_port: u16,
    pub connected_ssid: Option<String>,
    pub connected_ip: Option<Ipv4Addr>,
    pub active_attempt_id: Option<String>,
    pub scan_in_progress: bool,
    pub last_scan_at: Option<Instant>,
    pub scan_cooldown_secs: u64,
    pub last_error: Option<LastErrorRecord>,
}

impl ServiceSnapshot {
    pub fn from_config(cfg: &Config) -> Self {
        let fqdn = cfg.device.fqdn();
        Self {
            fsm_state: ServiceState::Initializing,
            started_at: Instant::now(),
            device_name: cfg.device.display_name.clone(),
            hostname_fqdn: fqdn.clone(),
            active_fqdn: fqdn.clone(),
            hostname_conflict: false,
            target_url: format!("http://{fqdn}"),
            ap_ssid: cfg.ap.ssid.clone(),
            ap_ip: cfg.ap.gateway,
            portal_port: cfg.portal.port,
            connected_ssid: None,
            connected_ip: None,
            active_attempt_id: None,
            scan_in_progress: false,
            last_scan_at: None,
            scan_cooldown_secs: cfg.portal.scan_cooldown_secs,
            last_error: None,
        }
    }
}

/// Validated connection request handed from HTTP handler to the single-owner FSM actor.
pub struct ConnectCommand {
    pub attempt_id: String,
    pub ssid: String,
    pub password: Option<SecretString>,
    pub security: WifiSecurity,
    pub hidden: bool,
    pub auto_connect: bool,
    pub use_saved: bool,
    pub reply: oneshot::Sender<Result<ConnectAcceptedInfo, CandyBarError>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectAcceptedInfo {
    pub attempt_id: String,
    pub ssid: String,
    pub state: &'static str,
    pub hostname: String,
    pub target_url: String,
    pub ap_ssid: String,
    pub ap_grace_ms: u64,
    pub estimated_connect_sec: u64,
    pub recovery_timeout_sec: u64,
    pub poll_interval_ms: u64,
}

/// Commands sent from the HTTP portal into the FSM actor.
pub enum FsmCommand {
    Connect(ConnectCommand),
    RequestScan {
        reply: oneshot::Sender<Result<ScanTriggerResult, CandyBarError>>,
    },
}

#[derive(Debug, Clone)]
pub enum ScanTriggerResult {
    Completed(Vec<WifiNetwork>),
    StartedAsync { estimated_duration_ms: u64 },
}

/// Shared state passed to Axum HTTP handlers (lock-free status reads, persistent rate limiter,
/// atomic single-flight lock, and command channel).
#[derive(Clone)]
pub struct PortalSharedState {
    pub config: Arc<Config>,
    pub status_rx: watch::Receiver<ServiceSnapshot>,
    pub networks: Arc<RwLock<Vec<WifiNetwork>>>,
    pub cmd_tx: mpsc::Sender<FsmCommand>,
    pub rate_limiter: Arc<Mutex<RateLimiterState>>,
    pub connect_in_flight: Arc<AtomicBool>,
}

/// Validate a user Wi-Fi connect submission at the API boundary.
pub fn validate_connect_inputs(
    ssid: &str,
    password: &str,
    security: WifiSecurity,
    use_saved: bool,
) -> Result<(), CandyBarError> {
    validate_target_ssid(ssid)?;

    if !security.is_supported_quick_setup() {
        return Err(CandyBarError::validation(
            "UNSUPPORTED_SECURITY",
            "Enterprise (802.1X) or WEP networks are not supported in quick setup.",
            Some("security"),
        ));
    }

    if security != WifiSecurity::Open && !use_saved {
        match security {
            WifiSecurity::Wpa3 => validate_wpa3_passphrase(password)?,
            _ => validate_wpa2_passphrase(password)?,
        }
    }

    Ok(())
}

/// Core single-owner FSM orchestrator.
pub struct ProvisioningOrchestrator<N, D, F, H>
where
    N: NetworkBackend + 'static,
    D: DhcpDnsController + 'static,
    F: FirewallController + 'static,
    H: HostnameController + 'static,
{
    config: Arc<Config>,
    network: Arc<N>,
    dnsmasq: Arc<D>,
    firewall: Arc<F>,
    hostname: Arc<H>,
    state: ServiceState,
    snapshot_tx: watch::Sender<ServiceSnapshot>,
    networks_cache: Arc<RwLock<Vec<WifiNetwork>>>,
    rate_limiter: Arc<Mutex<RateLimiterState>>,
    connect_in_flight: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<FsmCommand>,
    cmd_rx: mpsc::Receiver<FsmCommand>,
    device: Option<WifiDeviceInfo>,
    active_ap: Option<ActivatedProfile>,
    portal_handle: Option<PortalServerHandle>,
    bind_portal: bool,
    skip_next_prescan: bool,
    ap_backoff_secs: u64,
    last_http_or_scan_at: Instant,
}

impl<N, D, F, H> ProvisioningOrchestrator<N, D, F, H>
where
    N: NetworkBackend + 'static,
    D: DhcpDnsController + 'static,
    F: FirewallController + 'static,
    H: HostnameController + 'static,
{
    pub fn new(
        config: Arc<Config>,
        network: Arc<N>,
        dnsmasq: Arc<D>,
        firewall: Arc<F>,
        hostname: Arc<H>,
        bind_portal: bool,
    ) -> Self {
        let initial = ServiceSnapshot::from_config(&config);
        let (snapshot_tx, _) = watch::channel(initial);
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        Self {
            config,
            network,
            dnsmasq,
            firewall,
            hostname,
            state: ServiceState::Initializing,
            snapshot_tx,
            networks_cache: Arc::new(RwLock::new(Vec::new())),
            rate_limiter: Arc::new(Mutex::new(RateLimiterState::default())),
            connect_in_flight: Arc::new(AtomicBool::new(false)),
            cmd_tx,
            cmd_rx,
            device: None,
            active_ap: None,
            portal_handle: None,
            bind_portal,
            skip_next_prescan: false,
            ap_backoff_secs: 2,
            last_http_or_scan_at: Instant::now(),
        }
    }

    pub fn portal_shared_state(&self) -> PortalSharedState {
        PortalSharedState {
            config: self.config.clone(),
            status_rx: self.snapshot_tx.subscribe(),
            networks: self.networks_cache.clone(),
            cmd_tx: self.cmd_tx.clone(),
            rate_limiter: self.rate_limiter.clone(),
            connect_in_flight: self.connect_in_flight.clone(),
        }
    }

    pub fn current_state(&self) -> ServiceState {
        self.state
    }

    fn is_our_device_event(&self, event_id: &str) -> bool {
        match &self.device {
            Some(dev) => event_id == dev.object_path || event_id == dev.interface,
            None => false,
        }
    }

    fn drain_stale_commands(&mut self) {
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            match cmd {
                FsmCommand::Connect(req) => {
                    let _ = req.reply.send(Err(CandyBarError::NetworkManager(
                        "Service left AP mode before processing request".into(),
                    )));
                }
                FsmCommand::RequestScan { reply } => {
                    let _ = reply.send(Err(CandyBarError::NetworkManager(
                        "Service left AP mode before processing scan".into(),
                    )));
                }
            }
        }
    }

    fn transition(&mut self, next: ServiceState) {
        if !self.state.can_transition_to(next) {
            error!(from = ?self.state, to = ?next, "Blocked invalid FSM state transition");
            return;
        }
        if self.state != next {
            info!(from = ?self.state, to = ?next, "FSM state transition");
            if self.state == ServiceState::ApMode && next != ServiceState::ApMode {
                self.drain_stale_commands();
            }
            self.state = next;
            self.snapshot_tx.send_modify(|s| {
                s.fsm_state = next;
            });
            let _ = sd_notify::notify(
                false,
                &[sd_notify::NotifyState::Status(&format!("State: {next:?}"))],
            );
        }
    }

    fn update_hostname_snapshot(&self, hs: &HostnameStatus) {
        self.snapshot_tx.send_modify(|s| {
            s.active_fqdn = hs.active_fqdn.clone();
            s.hostname_conflict = hs.conflict_detected;
            s.target_url = format!("http://{}", hs.active_fqdn);
        });
    }

    fn persist_non_secret_state(&self) {
        let snap = self.snapshot_tx.borrow().clone();
        let payload = serde_json::json!({
            "state": snap.fsm_state,
            "hostname": snap.hostname_fqdn,
            "active_fqdn": snap.active_fqdn,
            "connected_ssid": snap.connected_ssid,
            "last_error": snap.last_error,
        });
        let path = self.config.runtime.state_dir.join("state.json");
        if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
            let _ = atomic_write_file(&path, &bytes, 0o600);
        }
    }

    /// Run the complete FSM event loop until `shutdown_rx` signals graceful shutdown.
    pub async fn run(mut self, mut shutdown_rx: watch::Receiver<bool>) {
        let mut net_events = self.network.subscribe_events();
        let _ = sd_notify::notify(false, &[sd_notify::NotifyState::Ready]);

        // Dedicated runtime-liveness watchdog task on the same `current_thread` Tokio reactor:
        // pets systemd every 12s even during 35s+ Wi-Fi provisioning/boot waits, while still
        // triggering systemd watchdog restart if the single-threaded reactor itself deadlocks!
        let mut wd_shutdown = shutdown_rx.clone();
        let wd_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(12));
            loop {
                tokio::select! {
                    _ = wd_shutdown.changed() => {
                        if *wd_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = sd_notify::notify(false, &[sd_notify::NotifyState::Watchdog]);
                    }
                }
            }
        });

        loop {
            if *shutdown_rx.borrow() {
                self.graceful_shutdown().await;
                break;
            }

            match self.state {
                ServiceState::Initializing => {
                    self.step_initializing().await;
                }
                ServiceState::WaitingForNm => {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {}
                        ev = net_events.recv() => {
                            if matches!(ev, Ok(NetworkEvent::NmAppeared)) {
                                self.transition(ServiceState::Initializing);
                            }
                        }
                        _ = sleep(Duration::from_secs(3)) => {
                            if self.network.is_nm_running().await {
                                self.transition(ServiceState::Initializing);
                            }
                        }
                    }
                }
                ServiceState::NoWifiDevice => {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {}
                        ev = net_events.recv() => {
                            match ev {
                                Ok(NetworkEvent::NmDisappeared) => {
                                    self.device = None;
                                    self.transition(ServiceState::WaitingForNm);
                                }
                                Ok(NetworkEvent::DeviceAdded { .. }) => {
                                    if let Ok(dev) = self.network.find_wifi_device(&self.config.network.interface).await {
                                        self.device = Some(dev);
                                        self.transition(ServiceState::CheckingNetwork);
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ = sleep(Duration::from_secs(5)) => {
                            if let Ok(dev) = self.network.find_wifi_device(&self.config.network.interface).await {
                                self.device = Some(dev);
                                self.transition(ServiceState::CheckingNetwork);
                            }
                        }
                    }
                }
                ServiceState::CheckingNetwork => {
                    self.step_checking_network(&mut shutdown_rx).await;
                }
                ServiceState::NormalMode => {
                    self.step_normal_mode(&mut shutdown_rx, &mut net_events)
                        .await;
                }
                ServiceState::ApStarting => {
                    self.step_ap_starting().await;
                }
                ServiceState::ApBackoff => {
                    let wait = Duration::from_secs(self.ap_backoff_secs);
                    self.ap_backoff_secs = (self.ap_backoff_secs * 2).min(30);
                    warn!(
                        wait_secs = wait.as_secs(),
                        "Waiting before retrying AP startup"
                    );
                    tokio::select! {
                        _ = shutdown_rx.changed() => {}
                        _ = sleep(wait) => {
                            self.transition(ServiceState::CheckingNetwork);
                        }
                    }
                }
                ServiceState::ApMode => {
                    self.step_ap_mode(&mut shutdown_rx, &mut net_events).await;
                }
                ServiceState::Connecting | ServiceState::Validating => {
                    self.transition(ServiceState::ApStarting);
                }
                ServiceState::ShuttingDown => {
                    self.graceful_shutdown().await;
                    break;
                }
            }
        }

        wd_task.abort();
    }

    async fn step_initializing(&mut self) {
        self.connect_in_flight.store(false, Ordering::SeqCst);
        let _ = self.dnsmasq.cleanup_stale().await;
        let _ = self.firewall.remove_ap_rules().await;

        match self
            .hostname
            .apply_hostname(
                &self.config.device.hostname,
                &self.config.device.display_name,
                self.config.device.mdns_enabled,
                &self.config.device.mdns_domain,
            )
            .await
        {
            Ok(hs) => self.update_hostname_snapshot(&hs),
            Err(e) => warn!(error = %e, "Initial hostname setup encountered a warning"),
        }

        if !self.network.is_nm_running().await {
            warn!("NetworkManager is not reachable on System D-Bus; waiting");
            self.transition(ServiceState::WaitingForNm);
            return;
        }

        let _ = self.network.cleanup_orphaned_profiles().await;
        if let Err(e) = self.network.ensure_wireless_enabled().await {
            warn!(error = %e, "Wi-Fi radio unavailable or rfkill-blocked");
            self.transition(ServiceState::NoWifiDevice);
            return;
        }

        match self
            .network
            .find_wifi_device(&self.config.network.interface)
            .await
        {
            Ok(dev) => {
                info!(
                    interface = %dev.interface,
                    driver = %dev.driver,
                    supports_ap = dev.supports_ap,
                    "Discovered Wi-Fi device"
                );
                self.device = Some(dev);
                self.transition(ServiceState::CheckingNetwork);
            }
            Err(e) => {
                warn!(error = %e, "No usable Wi-Fi device found");
                self.transition(ServiceState::NoWifiDevice);
            }
        }
    }

    async fn step_checking_network(&mut self, shutdown_rx: &mut watch::Receiver<bool>) {
        let Some(dev) = self.device.clone() else {
            self.transition(ServiceState::NoWifiDevice);
            return;
        };

        if self.config.network.allow_ethernet_bypass
            && self.network.has_active_ethernet().await.unwrap_or(false)
        {
            info!("Active Ethernet connection detected (allow_ethernet_bypass=true); entering NORMAL_MODE");
            self.enter_normal_mode(&dev.interface, None, None).await;
            return;
        }

        if let Ok(st) = self.network.get_wifi_status(&dev.object_path).await {
            if st.connected
                && !st.is_ap_mode
                && st.ipv4.is_some()
                && self
                    .network
                    .validate_connectivity(
                        &st,
                        self.config.network.connectivity_check,
                        &self.config.network.connectivity_probe_host,
                        Duration::from_secs(self.config.network.connectivity_probe_timeout_secs),
                    )
                    .await
                    .is_ok()
            {
                info!(
                    ssid = %sanitize_for_log(st.ssid.as_deref().unwrap_or("")),
                    ip = ?st.ipv4,
                    "Usable Wi-Fi connection verified"
                );
                self.enter_normal_mode(&dev.interface, st.ssid, st.ipv4)
                    .await;
                return;
            }
        }

        let saved_sta_count = self
            .network
            .list_saved_wifi_profiles()
            .await
            .map(|p| p.into_iter().filter(|x| !x.is_ap).count())
            .unwrap_or(0);

        if saved_sta_count > 0 && self.config.network.boot_connect_timeout > 0 {
            info!(
                saved_profiles = saved_sta_count,
                wait_secs = self.config.network.boot_connect_timeout,
                "Saved Wi-Fi profiles present; waiting for NetworkManager auto-connect"
            );
            let deadline =
                Instant::now() + Duration::from_secs(self.config.network.boot_connect_timeout);
            while Instant::now() < deadline {
                if *shutdown_rx.borrow() {
                    return;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    _ = sleep(Duration::from_millis(500)) => {}
                }
                if let Ok(st) = self.network.get_wifi_status(&dev.object_path).await {
                    if st.connected
                        && !st.is_ap_mode
                        && st.ipv4.is_some()
                        && self
                            .network
                            .validate_connectivity(
                                &st,
                                self.config.network.connectivity_check,
                                &self.config.network.connectivity_probe_host,
                                Duration::from_secs(
                                    self.config.network.connectivity_probe_timeout_secs,
                                ),
                            )
                            .await
                            .is_ok()
                    {
                        info!(
                            ssid = %sanitize_for_log(st.ssid.as_deref().unwrap_or("")),
                            ip = ?st.ipv4,
                            "NetworkManager auto-connected to saved Wi-Fi"
                        );
                        self.enter_normal_mode(&dev.interface, st.ssid, st.ipv4)
                            .await;
                        return;
                    }
                }
            }
        }

        if self.config.ap.enabled {
            self.transition(ServiceState::ApStarting);
        } else {
            warn!("No Wi-Fi connected and ap.enabled=false; remaining in CHECKING_NETWORK");
            sleep(Duration::from_secs(5)).await;
        }
    }

    async fn enter_normal_mode(
        &mut self,
        interface: &str,
        ssid: Option<String>,
        ip: Option<Ipv4Addr>,
    ) {
        self.teardown_ap_resources().await;
        self.connect_in_flight.store(false, Ordering::SeqCst);
        self.ap_backoff_secs = 2;
        self.snapshot_tx.send_modify(|s| {
            s.connected_ssid = ssid;
            s.connected_ip = ip;
            s.active_attempt_id = None;
            s.last_error = None;
        });

        if let Ok(hs) = self
            .hostname
            .sync_mode(
                &self.config.device.hostname,
                self.config.device.mdns_enabled,
                &self.config.device.mdns_domain,
                interface,
                "sta",
                self.config.portal.port,
            )
            .await
        {
            self.update_hostname_snapshot(&hs);
        }

        self.transition(ServiceState::NormalMode);
        self.persist_non_secret_state();
    }

    async fn step_normal_mode(
        &mut self,
        shutdown_rx: &mut watch::Receiver<bool>,
        net_events: &mut tokio::sync::broadcast::Receiver<NetworkEvent>,
    ) {
        let Some(dev) = self.device.clone() else {
            self.transition(ServiceState::NoWifiDevice);
            return;
        };

        let mut disconnected_since: Option<Instant> = None;
        let grace = Duration::from_secs(self.config.network.disconnect_grace_secs);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                ev = net_events.recv() => {
                    match ev {
                        Ok(NetworkEvent::NmDisappeared) => {
                            self.device = None;
                            self.transition(ServiceState::WaitingForNm);
                            return;
                        }
                        Ok(NetworkEvent::DeviceRemoved { interface }) if self.is_our_device_event(&interface) => {
                            warn!(device = %interface, "Our managed Wi-Fi device was removed");
                            self.device = None;
                            self.transition(ServiceState::NoWifiDevice);
                            return;
                        }
                        _ => {}
                    }
                }
                _ = sleep(Duration::from_secs(3)) => {
                    let eth_ok = self.config.network.allow_ethernet_bypass
                        && self.network.has_active_ethernet().await.unwrap_or(false);
                    let wifi_ok = match self.network.get_wifi_status(&dev.object_path).await {
                        Ok(st) if st.connected && !st.is_ap_mode && st.ipv4.is_some() => {
                            self.snapshot_tx.send_modify(|s| {
                                s.connected_ssid = st.ssid.clone();
                                s.connected_ip = st.ipv4;
                            });
                            true
                        }
                        Ok(_) => false,
                        Err(e) => {
                            warn!(error = %e, "Failed polling Wi-Fi status in NORMAL_MODE");
                            false
                        }
                    };

                    if wifi_ok || eth_ok {
                        if disconnected_since.take().is_some() {
                            info!("Wi-Fi link recovered within grace window");
                        }
                    } else {
                        let since = *disconnected_since.get_or_insert_with(|| {
                            warn!(grace_secs = grace.as_secs(), "Wi-Fi link lost; starting disconnect grace timer");
                            Instant::now()
                        });
                        if since.elapsed() >= grace {
                            warn!("Disconnect grace period expired; returning to CHECKING_NETWORK");
                            self.transition(ServiceState::CheckingNetwork);
                            return;
                        }
                    }
                }
            }
        }
    }

    async fn refresh_scan_cache(
        &mut self,
        device_path: &str,
    ) -> Result<Vec<WifiNetwork>, CandyBarError> {
        self.snapshot_tx.send_modify(|s| s.scan_in_progress = true);
        let raw = self.network.scan_networks(device_path).await;
        let saved_ssids: Vec<String> = self
            .network
            .list_saved_wifi_profiles()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|p| !p.is_ap && !p.ssid.is_empty())
            .map(|p| p.ssid)
            .collect();

        match raw {
            Ok(aps) => {
                let dedup = deduplicate_networks(&aps, &saved_ssids);
                *self.networks_cache.write().await = dedup.clone();
                self.snapshot_tx.send_modify(|s| {
                    s.scan_in_progress = false;
                    s.last_scan_at = Some(Instant::now());
                });
                Ok(dedup)
            }
            Err(e) => {
                self.snapshot_tx.send_modify(|s| s.scan_in_progress = false);
                Err(e)
            }
        }
    }

    async fn step_ap_starting(&mut self) {
        let Some(dev) = self.device.clone() else {
            self.transition(ServiceState::NoWifiDevice);
            return;
        };

        self.teardown_ap_resources().await;

        // 1. Pre-AP scan in DISCONNECTED mode (skip if explicit POST /api/v1/scan just refreshed!)
        if self.skip_next_prescan {
            self.skip_next_prescan = false;
        } else if let Err(e) = self.refresh_scan_cache(&dev.object_path).await {
            warn!(error = %e, "Pre-AP Wi-Fi scan failed; proceeding to AP mode with existing cache");
        }

        // 2. Activate volatile NM AP profile (ipv4.method=manual, 192.168.4.1/24)
        let prefix_len = match self.config.ap.prefix_len() {
            Ok(p) => p,
            Err(e) => {
                error!(error = %e, "Invalid AP prefix");
                self.transition(ServiceState::ApBackoff);
                return;
            }
        };
        let ap_params = ApStartParams {
            interface: dev.interface.clone(),
            ssid: self.config.ap.ssid.clone(),
            password: if self.config.ap.is_open() {
                None
            } else {
                Some(self.config.ap.password.clone())
            },
            gateway: self.config.ap.gateway,
            prefix_len,
            channel: self.config.ap.channel,
        };

        let activated = match self.network.start_ap(&dev.object_path, &ap_params).await {
            Ok(a) => a,
            Err(e) => {
                error!(error = %e, "Failed to activate NetworkManager AP profile");
                self.transition(ServiceState::ApBackoff);
                return;
            }
        };
        self.active_ap = Some(activated);

        // 3. Apply isolated nftables AP rules
        if let Err(e) = self
            .firewall
            .apply_ap_rules(
                &dev.interface,
                self.config.ap.gateway,
                self.config.portal.port,
            )
            .await
        {
            error!(error = %e, "Failed to apply AP firewall rules; rolling back AP");
            self.teardown_ap_resources().await;
            self.transition(ServiceState::ApBackoff);
            return;
        }

        // 4. Spawn managed AP-scoped dnsmasq
        match DnsmasqParams::from_config(&self.config, &dev.interface) {
            Ok(dns_params) => {
                if let Err(e) = self.dnsmasq.start(&dns_params).await {
                    error!(error = %e, "Failed to start AP dnsmasq; rolling back AP");
                    self.teardown_ap_resources().await;
                    self.transition(ServiceState::ApBackoff);
                    return;
                }
            }
            Err(e) => {
                error!(error = %e, "Invalid dnsmasq parameters");
                self.teardown_ap_resources().await;
                self.transition(ServiceState::ApBackoff);
                return;
            }
        }

        // 5. Sync Avahi service advertisement to mode=ap
        if let Ok(hs) = self
            .hostname
            .sync_mode(
                &self.config.device.hostname,
                self.config.device.mdns_enabled,
                &self.config.device.mdns_domain,
                &dev.interface,
                "ap",
                self.config.portal.port,
            )
            .await
        {
            self.update_hostname_snapshot(&hs);
        }

        // 6. Start captive portal HTTP server bound STRICTLY to AP gateway IP:port
        if self.config.portal.enabled && self.bind_portal {
            let bind_addr = SocketAddr::from((self.config.ap.gateway, self.config.portal.port));
            match crate::portal::start_portal_server(bind_addr, self.portal_shared_state()).await {
                Ok(handle) => {
                    self.portal_handle = Some(handle);
                }
                Err(e) => {
                    error!(%bind_addr, error = %e, "Failed to bind captive portal HTTP server; rolling back AP");
                    self.teardown_ap_resources().await;
                    self.transition(ServiceState::ApBackoff);
                    return;
                }
            }
        }

        self.connect_in_flight.store(false, Ordering::SeqCst);
        self.ap_backoff_secs = 2;
        self.last_http_or_scan_at = Instant::now();
        self.transition(ServiceState::ApMode);
        self.persist_non_secret_state();
        info!(
            ssid = %self.config.ap.ssid,
            gateway = %self.config.ap.gateway,
            fqdn = %self.config.device.fqdn(),
            "CandyBar provisioning AP and captive portal are ready"
        );
    }

    async fn step_ap_mode(
        &mut self,
        shutdown_rx: &mut watch::Receiver<bool>,
        net_events: &mut tokio::sync::broadcast::Receiver<NetworkEvent>,
    ) {
        let mut health_tick = tokio::time::interval(Duration::from_secs(5));
        let idle_secs = self.config.ap.idle_recovery_secs;
        let mut dnsmasq_restarts = 0u32;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                ev = net_events.recv() => {
                    match ev {
                        Ok(NetworkEvent::NmDisappeared) => {
                            self.teardown_ap_resources().await;
                            self.device = None;
                            self.transition(ServiceState::WaitingForNm);
                            return;
                        }
                        Ok(NetworkEvent::DeviceRemoved { interface }) if self.is_our_device_event(&interface) => {
                            warn!(device = %interface, "Our managed Wi-Fi device was removed during AP mode");
                            self.teardown_ap_resources().await;
                            self.device = None;
                            self.transition(ServiceState::NoWifiDevice);
                            return;
                        }
                        _ => {}
                    }
                }
                Some(cmd) = self.cmd_rx.recv() => {
                    self.last_http_or_scan_at = Instant::now();
                    match cmd {
                        FsmCommand::Connect(req) => {
                            if req.reply.is_closed() {
                                self.connect_in_flight.store(false, Ordering::SeqCst);
                                continue;
                            }
                            self.handle_connect_command(req).await;
                            return;
                        }
                        FsmCommand::RequestScan { reply } => {
                            if reply.is_closed() {
                                continue;
                            }
                            self.handle_scan_command(reply).await;
                            if self.state != ServiceState::ApMode {
                                return;
                            }
                        }
                    }
                }
                _ = health_tick.tick() => {
                    if !self.dnsmasq.is_running().await {
                        dnsmasq_restarts += 1;
                        warn!(attempt = dnsmasq_restarts, "AP dnsmasq exited unexpectedly");
                        if dnsmasq_restarts <= 3 {
                            if let Some(ref dev) = self.device {
                                if let Ok(p) = DnsmasqParams::from_config(&self.config, &dev.interface) {
                                    let _ = self.dnsmasq.start(&p).await;
                                }
                            }
                        } else {
                            error!("dnsmasq failed repeatedly; cycling AP_STARTING");
                            self.transition(ServiceState::ApStarting);
                            return;
                        }
                    }

                    if idle_secs > 0
                        && self.last_http_or_scan_at.elapsed() >= Duration::from_secs(idle_secs)
                        && self.dnsmasq.active_lease_count().await == 0
                    {
                        let has_saved = self
                            .network
                            .list_saved_wifi_profiles()
                            .await
                            .map(|p| p.iter().any(|x| !x.is_ap))
                            .unwrap_or(false);
                        if has_saved {
                            info!("AP idle recovery check: probing whether a saved Wi-Fi router is now online");
                            self.teardown_ap_resources().await;
                            self.transition(ServiceState::CheckingNetwork);
                            return;
                        }
                        self.last_http_or_scan_at = Instant::now();
                    }
                }
            }
        }
    }

    async fn handle_scan_command(
        &mut self,
        reply: oneshot::Sender<Result<ScanTriggerResult, CandyBarError>>,
    ) {
        let Some(dev) = self.device.clone() else {
            let _ = reply.send(Err(CandyBarError::NoWifiDevice(
                "Wi-Fi device unavailable".into(),
            )));
            return;
        };

        let _ = reply.send(Ok(ScanTriggerResult::StartedAsync {
            estimated_duration_ms: 4500,
        }));

        sleep(Duration::from_millis(250)).await;
        info!("Pausing AP briefly for explicit Wi-Fi rescan");
        self.teardown_ap_resources().await;
        let _ = self
            .network
            .wait_device_disconnected(&dev.object_path, Duration::from_secs(5))
            .await;
        sleep(Duration::from_millis(300)).await;

        if let Err(e) = self.refresh_scan_cache(&dev.object_path).await {
            warn!(error = %e, "Explicit rescan failed");
        }
        // Avoid double-scanning immediately inside step_ap_starting()!
        self.skip_next_prescan = true;
        self.transition(ServiceState::ApStarting);
    }

    async fn handle_connect_command(&mut self, req: ConnectCommand) {
        let Some(dev) = self.device.clone() else {
            self.connect_in_flight.store(false, Ordering::SeqCst);
            let _ = req.reply.send(Err(CandyBarError::NoWifiDevice(
                "Wi-Fi device unavailable".into(),
            )));
            return;
        };

        let saved_match_path = if req.use_saved {
            match self.network.list_saved_wifi_profiles().await {
                Ok(list) => list
                    .into_iter()
                    .find(|p| !p.is_ap && p.ssid == req.ssid)
                    .map(|p| p.object_path),
                Err(_) => None,
            }
        } else {
            None
        };

        if req.use_saved && saved_match_path.is_none() {
            self.connect_in_flight.store(false, Ordering::SeqCst);
            let _ = req.reply.send(Err(CandyBarError::validation(
                "SAVED_PROFILE_NOT_FOUND",
                "No saved credentials were found for that network. Please enter the password.",
                Some("password"),
            )));
            return;
        }

        let snap = self.snapshot_tx.borrow().clone();
        let accepted = ConnectAcceptedInfo {
            attempt_id: req.attempt_id.clone(),
            ssid: req.ssid.clone(),
            state: "connecting",
            hostname: snap.active_fqdn.clone(),
            target_url: snap.target_url.clone(),
            ap_ssid: self.config.ap.ssid.clone(),
            ap_grace_ms: self.config.ap.teardown_grace_ms,
            estimated_connect_sec: 15,
            recovery_timeout_sec: self.config.network.connection_timeout + 5,
            poll_interval_ms: 2500,
        };

        self.snapshot_tx.send_modify(|s| {
            s.active_attempt_id = Some(req.attempt_id.clone());
        });

        let _ = req.reply.send(Ok(accepted));
        self.transition(ServiceState::Connecting);

        if self.config.ap.teardown_grace_ms > 0 {
            sleep(Duration::from_millis(self.config.ap.teardown_grace_ms)).await;
        }

        self.teardown_ap_resources().await;
        let _ = self
            .network
            .wait_device_disconnected(&dev.object_path, Duration::from_secs(5))
            .await;
        sleep(Duration::from_millis(600)).await;

        let max_priority = self
            .network
            .list_saved_wifi_profiles()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|p| !p.is_ap)
            .map(|p| p.priority)
            .max()
            .unwrap_or(0);
        let new_priority = max_priority.saturating_add(1).max(10);

        let sta_params = StaConnectParams {
            ssid: req.ssid.clone(),
            password: req.password,
            security: req.security,
            hidden: req.hidden,
            auto_connect: req.auto_connect,
            use_saved: req.use_saved,
            priority: new_priority,
        };

        let mut candidate_conn_path: Option<String> = None;

        let activate_res = if let Some(ref existing_path) = saved_match_path {
            info!(
                ssid = %sanitize_for_log(&req.ssid),
                "Activating existing saved NetworkManager profile"
            );
            self.network
                .activate_saved_profile(&dev.object_path, existing_path)
                .await
                .map(|_| ())
        } else {
            info!(
                ssid = %sanitize_for_log(&req.ssid),
                security = ?req.security,
                hidden = req.hidden,
                "Activating in-memory candidate STA profile"
            );
            match self
                .network
                .add_and_activate_candidate_sta(&dev.object_path, &sta_params)
                .await
            {
                Ok(act) => {
                    candidate_conn_path = Some(act.connection_path);
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };

        if let Err(err) = activate_res {
            self.handle_provisioning_failure(
                req.attempt_id,
                req.ssid,
                req.hidden,
                req.security,
                candidate_conn_path.as_deref(),
                err,
            )
            .await;
            return;
        }

        self.transition(ServiceState::Validating);

        let wait_timeout = Duration::from_secs(self.config.network.connection_timeout);
        let wifi_status = match self
            .network
            .wait_for_sta_activation(&dev.object_path, wait_timeout)
            .await
        {
            Ok(st) => st,
            Err(err) => {
                self.handle_provisioning_failure(
                    req.attempt_id,
                    req.ssid,
                    req.hidden,
                    req.security,
                    candidate_conn_path.as_deref(),
                    err,
                )
                .await;
                return;
            }
        };

        if let Err(err) = self
            .network
            .validate_connectivity(
                &wifi_status,
                self.config.network.connectivity_check,
                &self.config.network.connectivity_probe_host,
                Duration::from_secs(self.config.network.connectivity_probe_timeout_secs),
            )
            .await
        {
            self.handle_provisioning_failure(
                req.attempt_id,
                req.ssid,
                req.hidden,
                req.security,
                candidate_conn_path.as_deref(),
                err,
            )
            .await;
            return;
        }

        // Persist validated profile to disk; fail closed if persistence fails so credentials don't vanish on reboot!
        if let Some(ref conn_path) = candidate_conn_path {
            if let Err(e) = self
                .network
                .commit_profile_to_disk(conn_path, &sta_params)
                .await
            {
                error!(error = %e, "Failed to persist validated Wi-Fi profile to disk");
                self.handle_provisioning_failure(
                    req.attempt_id,
                    req.ssid,
                    req.hidden,
                    req.security,
                    Some(conn_path.as_str()),
                    CandyBarError::ProvisioningFailed {
                        code: ProvisioningErrorCode::InternalError,
                        message: "Connected to Wi-Fi, but failed to save credentials persistently. Please retry.".into(),
                    },
                )
                .await;
                return;
            }
        }

        info!(
            ssid = %sanitize_for_log(&req.ssid),
            ip = ?wifi_status.ipv4,
            "Wi-Fi provisioning validated and committed; entering NORMAL_MODE"
        );
        self.enter_normal_mode(&dev.interface, Some(req.ssid), wifi_status.ipv4)
            .await;
    }

    async fn handle_provisioning_failure(
        &mut self,
        attempt_id: String,
        ssid: String,
        hidden: bool,
        security: WifiSecurity,
        candidate_conn_path: Option<&str>,
        err: CandyBarError,
    ) {
        let (code, message) = match err {
            CandyBarError::ProvisioningFailed { code, message } => (code, message),
            other => {
                warn!(internal_error = %other, "Internal error during provisioning");
                (
                    ProvisioningErrorCode::InternalError,
                    ProvisioningErrorCode::InternalError
                        .default_message()
                        .to_string(),
                )
            }
        };

        warn!(
            ssid = %sanitize_for_log(&ssid),
            ?code,
            %message,
            "Provisioning attempt failed; rolling back candidate profile and restoring AP mode"
        );

        if let Some(path) = candidate_conn_path {
            if let Err(e) = self.network.delete_profile(path).await {
                warn!(path, error = %e, "Failed to delete failed candidate profile");
            }
        }

        self.connect_in_flight.store(false, Ordering::SeqCst);
        self.snapshot_tx.send_modify(|s| {
            s.active_attempt_id = None;
            s.last_error = Some(LastErrorRecord {
                attempt_id,
                ssid,
                hidden,
                security,
                code,
                message,
                occurred_at: Some(Instant::now()),
            });
        });

        self.transition(ServiceState::ApStarting);
        self.persist_non_secret_state();
    }

    async fn teardown_ap_resources(&mut self) {
        if let Some(handle) = self.portal_handle.take() {
            handle.shutdown().await;
        }
        let _ = self.dnsmasq.stop().await;
        let _ = self.firewall.remove_ap_rules().await;
        if let Some(ap) = self.active_ap.take() {
            let _ = self
                .network
                .deactivate_connection(&ap.active_connection_path)
                .await;
        }
    }

    async fn graceful_shutdown(&mut self) {
        info!("Shutting down CandyBar Wi-Fi Provisioning Service cleanly");
        self.connect_in_flight.store(false, Ordering::SeqCst);
        self.transition(ServiceState::ShuttingDown);
        self.teardown_ap_resources().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_legal_fsm_transitions() {
        assert!(ServiceState::Initializing.can_transition_to(ServiceState::CheckingNetwork));
        assert!(ServiceState::CheckingNetwork.can_transition_to(ServiceState::NormalMode));
        assert!(ServiceState::CheckingNetwork.can_transition_to(ServiceState::ApStarting));
        assert!(ServiceState::ApStarting.can_transition_to(ServiceState::ApMode));
        assert!(ServiceState::ApMode.can_transition_to(ServiceState::Connecting));
        assert!(ServiceState::Connecting.can_transition_to(ServiceState::Validating));
        assert!(ServiceState::Validating.can_transition_to(ServiceState::NormalMode));
        assert!(ServiceState::Validating.can_transition_to(ServiceState::ApStarting));

        assert!(!ServiceState::Initializing.can_transition_to(ServiceState::ApMode));
        assert!(!ServiceState::NormalMode.can_transition_to(ServiceState::Validating));
        assert!(!ServiceState::ShuttingDown.can_transition_to(ServiceState::ApMode));
    }

    #[test]
    fn validates_connect_inputs_for_all_security_modes() {
        assert!(
            validate_connect_inputs("HomeWiFi", "correctpass", WifiSecurity::Wpa2, false).is_ok()
        );
        assert!(validate_connect_inputs("HomeWiFi", "short", WifiSecurity::Wpa2, false).is_err());
        assert!(validate_connect_inputs("OpenNet", "", WifiSecurity::Open, false).is_ok());
        assert!(validate_connect_inputs("SavedNet", "", WifiSecurity::Wpa2, true).is_ok());
        assert!(
            validate_connect_inputs("CorpNet", "password123", WifiSecurity::Enterprise, false)
                .is_err()
        );
    }
}
