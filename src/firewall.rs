use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use crate::config::validate_interface_name;
use crate::error::CandyBarError;

pub const NFT_TABLE_NAME: &str = "candybar_ap";
const NFT_CMD_TIMEOUT: Duration = Duration::from_secs(5);

/// Generate an isolated `nftables` ruleset strictly scoped to `interface` in AP mode.
/// - Never flushes global rules or touches `ufw`/`firewalld`/`docker` tables.
/// - Allows DHCP (67/68), DNS (53), HTTP (portal_port), mDNS (5353), and properly rate-limited ICMP echo.
/// - Blocks weak-host-model access to AP gateway:portal_port from non-AP interfaces (e.g., `eth0`).
/// - Fast-rejects HTTPS/QUIC (443) and DoT (853) on both input and forward chains so phones pop CNA in <5 ms.
/// - Blocks SSH (22) and all cross-interface forwarding.
pub fn render_nft_ruleset(
    interface: &str,
    gateway: Ipv4Addr,
    portal_port: u16,
) -> Result<String, CandyBarError> {
    validate_interface_name(interface)?;
    let http_redirect = if portal_port == 80 {
        format!(
            "iifname \"{interface}\" ip daddr != {gateway} tcp dport 80 dnat ip to {gateway}:80"
        )
    } else {
        // Redirect ALL port-80 traffic (including direct gateway:80) to custom portal_port
        format!("iifname \"{interface}\" tcp dport 80 dnat ip to {gateway}:{portal_port}")
    };

    Ok(format!(
        r#"table inet {NFT_TABLE_NAME} {{
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        iifname "{interface}" ip daddr != {gateway} udp dport 53 dnat ip to {gateway}:53
        iifname "{interface}" ip daddr != {gateway} tcp dport 53 dnat ip to {gateway}:53
        {http_redirect}
    }}

    chain input {{
        type filter hook input priority filter - 10; policy accept;

        # Prevent weak-host-model access to AP gateway portal from unrelated interfaces (e.g. eth0)
        iifname != "{interface}" ip daddr {gateway} tcp dport {portal_port} drop
        iifname != "{interface}" return

        ct state established,related accept
        meta nfproto ipv6 drop
        icmp type echo-request limit rate 10/second accept
        icmp type echo-request drop
        icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept
        udp dport {{ 67, 68 }} accept
        udp dport 53 accept
        tcp dport 53 accept
        tcp dport {portal_port} accept
        udp dport 5353 accept

        # Fast-reject HTTPS, QUIC/HTTP3, and DoT so OS captive portal detection pops immediately
        tcp dport {{ 443, 853 }} reject with tcp reset
        udp dport {{ 443, 853 }} reject with icmpx type port-unreachable

        # Block SSH and all unrelated host services from AP clients
        drop
    }}

    chain forward {{
        type filter hook forward priority filter - 10; policy accept;
        # Fast-reject external HTTPS/DoT probes on hardcoded IPs (e.g. 8.8.8.8:853), then drop all forwarding
        iifname "{interface}" tcp dport {{ 443, 853 }} reject with tcp reset
        iifname "{interface}" udp dport {{ 443, 853 }} reject with icmpx type port-unreachable
        iifname "{interface}" drop
        oifname "{interface}" drop
    }}
}}
"#
    ))
}

#[async_trait]
pub trait FirewallController: Send + Sync {
    async fn apply_ap_rules(
        &self,
        interface: &str,
        gateway: Ipv4Addr,
        portal_port: u16,
    ) -> Result<(), CandyBarError>;
    async fn remove_ap_rules(&self) -> Result<(), CandyBarError>;
}

/// Production firewall controller using `nftables` (with timeouts and graceful no-op when disabled).
pub struct NftFirewallController {
    enabled: bool,
    nft_bin: PathBuf,
}

impl NftFirewallController {
    pub fn new(enabled: bool, nft_bin: PathBuf) -> Self {
        Self { enabled, nft_bin }
    }
}

#[async_trait]
impl FirewallController for NftFirewallController {
    async fn apply_ap_rules(
        &self,
        interface: &str,
        gateway: Ipv4Addr,
        portal_port: u16,
    ) -> Result<(), CandyBarError> {
        if !self.enabled {
            debug!("Firewall management disabled in config; skipping nft apply");
            return Ok(());
        }

        let _ = self.remove_ap_rules().await;

        let ruleset = render_nft_ruleset(interface, gateway, portal_port)?;
        debug!(%interface, %gateway, portal_port, "Applying isolated nftables AP table");

        let mut child = Command::new(&self.nft_bin)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                CandyBarError::Firewall(format!(
                    "failed to execute {}: {e}",
                    self.nft_bin.display()
                ))
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(ruleset.as_bytes()).await?;
            stdin.shutdown().await?;
        }

        let output = timeout(NFT_CMD_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| CandyBarError::Firewall("nftables apply timed out".into()))??;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(CandyBarError::Firewall(format!(
                "nftables apply failed ({}): {}",
                output.status,
                stderr.trim()
            )));
        }

        info!(table = NFT_TABLE_NAME, %interface, "Applied isolated AP firewall rules");
        Ok(())
    }

    async fn remove_ap_rules(&self) -> Result<(), CandyBarError> {
        if !self.enabled {
            return Ok(());
        }
        let cmd = Command::new(&self.nft_bin)
            .args(["delete", "table", "inet", NFT_TABLE_NAME])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output();

        match timeout(NFT_CMD_TIMEOUT, cmd).await {
            Ok(Ok(out)) if out.status.success() => {
                info!(table = NFT_TABLE_NAME, "Removed isolated AP firewall table");
            }
            Ok(Ok(out)) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !stderr.contains("No such file or directory") {
                    warn!(stderr = %stderr.trim(), "nft delete table returned non-zero");
                }
            }
            Ok(Err(e)) => {
                warn!(error = %e, "Failed to invoke nft for cleanup");
            }
            Err(_) => {
                warn!("nft delete table timed out");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_ruleset_enforces_icmp_rate_limit_eth0_block_and_forward_fast_reject() {
        let rules = render_nft_ruleset("wlan0", Ipv4Addr::new(192, 168, 4, 1), 80).unwrap();
        assert!(rules.contains("table inet candybar_ap"));
        assert!(rules.contains("iifname != \"wlan0\" ip daddr 192.168.4.1 tcp dport 80 drop"));
        assert!(rules.contains("icmp type echo-request limit rate 10/second accept"));
        assert!(rules.contains("icmp type echo-request drop"));
        assert!(!rules.contains("ip protocol icmp accept"));
        assert!(rules.contains("udp dport 5353 accept"));
        assert!(rules.contains("iifname \"wlan0\" tcp dport { 443, 853 } reject with tcp reset"));
        assert!(rules.contains("iifname \"wlan0\" drop"));
        assert!(rules.contains("oifname \"wlan0\" drop"));
    }

    #[test]
    fn nft_ruleset_handles_non_80_portal_port() {
        let rules = render_nft_ruleset("wlan0", Ipv4Addr::new(192, 168, 4, 1), 8080).unwrap();
        assert!(rules.contains("iifname \"wlan0\" tcp dport 80 dnat ip to 192.168.4.1:8080"));
        assert!(rules.contains("tcp dport 8080 accept"));
    }

    #[test]
    fn rejects_invalid_interface_injection() {
        assert!(
            render_nft_ruleset("wlan0\"; flush ruleset", Ipv4Addr::new(192, 168, 4, 1), 80)
                .is_err()
        );
    }
}
