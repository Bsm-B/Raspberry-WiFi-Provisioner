use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::error::{CandyBarError, ProvisioningErrorCode};
use crate::network::ActiveWifiStatus;

/// Validate that an active Wi-Fi connection has a usable IPv4 address and, when enabled,
/// passes a lightweight TCP reachability probe.
pub async fn check_connectivity(
    status: &ActiveWifiStatus,
    probe_enabled: bool,
    probe_host: &str,
    probe_timeout: Duration,
) -> Result<(), CandyBarError> {
    if !status.connected {
        return Err(CandyBarError::ProvisioningFailed {
            code: ProvisioningErrorCode::ConnectTimeout,
            message: "Wi-Fi device is not in an active connected state.".to_string(),
        });
    }

    let ip = status
        .ipv4
        .ok_or_else(|| CandyBarError::ProvisioningFailed {
            code: ProvisioningErrorCode::DhcpTimeout,
            message: "Wi-Fi connected, but no IPv4 address was assigned.".to_string(),
        })?;

    if is_unusable_ipv4(ip) {
        return Err(CandyBarError::ProvisioningFailed {
            code: ProvisioningErrorCode::DhcpTimeout,
            message: format!("Assigned IPv4 address {ip} is link-local or invalid."),
        });
    }

    if !probe_enabled || probe_host.trim().is_empty() {
        debug!(%ip, "Connectivity probe disabled; IPv4 address validation passed");
        return Ok(());
    }

    debug!(%ip, %probe_host, "Running TCP connectivity validation probe");
    match timeout(probe_timeout, TcpStream::connect(probe_host)).await {
        Ok(Ok(_stream)) => {
            debug!(%ip, %probe_host, "Connectivity probe succeeded");
            Ok(())
        }
        Ok(Err(err)) => {
            // If we have a gateway on LAN (e.g., offline home router without internet),
            // log clearly and fail connectivity validation because connectivity_check=true.
            warn!(%ip, %probe_host, error = %err, "TCP connectivity probe failed");
            Err(CandyBarError::ProvisioningFailed {
                code: ProvisioningErrorCode::ConnectivityFailed,
                message: format!(
                    "Obtained IP {ip}, but connectivity probe to {probe_host} failed ({err})."
                ),
            })
        }
        Err(_) => {
            warn!(%ip, %probe_host, "TCP connectivity probe timed out");
            Err(CandyBarError::ProvisioningFailed {
                code: ProvisioningErrorCode::ConnectivityFailed,
                message: format!(
                    "Obtained IP {ip}, but connectivity probe to {probe_host} timed out."
                ),
            })
        }
    }
}

pub fn is_unusable_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn rejects_link_local_ipv4() {
        let status = ActiveWifiStatus {
            connected: true,
            is_ap_mode: false,
            ssid: Some("Test".into()),
            ipv4: Some(Ipv4Addr::new(169, 254, 10, 5)),
            gateway: None,
            active_connection_path: None,
        };
        let err = check_connectivity(&status, false, "", Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            CandyBarError::ProvisioningFailed {
                code: ProvisioningErrorCode::DhcpTimeout,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn succeeds_against_local_tcp_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status = ActiveWifiStatus {
            connected: true,
            is_ap_mode: false,
            ssid: Some("HomeWiFi".into()),
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 42)),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            active_connection_path: None,
        };
        check_connectivity(&status, true, &addr.to_string(), Duration::from_secs(2))
            .await
            .expect("probe should pass against reachable listener");
    }
}
