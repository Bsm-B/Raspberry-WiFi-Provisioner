use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::config::{atomic_write_file, validate_interface_name, Config};
use crate::error::CandyBarError;

/// Parameters for generating and running the AP-scoped `dnsmasq` instance.
#[derive(Debug, Clone)]
pub struct DnsmasqParams {
    pub interface: String,
    pub gateway: Ipv4Addr,
    pub subnet: Ipv4Addr,
    pub dhcp_range_start: Ipv4Addr,
    pub dhcp_range_end: Ipv4Addr,
    pub dhcp_lease_time: String,
    pub hostname: String,
    pub fqdn: String,
    pub portal_port: u16,
    pub rfc8910_option_114: bool,
    pub run_dir: PathBuf,
    pub dnsmasq_bin: PathBuf,
}

impl DnsmasqParams {
    pub fn from_config(cfg: &Config, interface: &str) -> Result<Self, CandyBarError> {
        validate_interface_name(interface)?;
        Ok(Self {
            interface: interface.to_string(),
            gateway: cfg.ap.gateway,
            subnet: cfg.ap.subnet,
            dhcp_range_start: cfg.ap.dhcp_range_start,
            dhcp_range_end: cfg.ap.dhcp_range_end,
            dhcp_lease_time: cfg.ap.dhcp_lease_time.clone(),
            hostname: cfg.device.hostname.clone(),
            fqdn: cfg.device.fqdn(),
            portal_port: cfg.portal.port,
            rfc8910_option_114: cfg.portal.rfc8910_option_114,
            run_dir: cfg.runtime.run_dir.clone(),
            dnsmasq_bin: cfg.runtime.dnsmasq_bin.clone(),
        })
    }

    pub fn ap_hosts_path(&self) -> PathBuf {
        self.run_dir.join("ap-hosts")
    }

    pub fn lease_file_path(&self) -> PathBuf {
        self.run_dir.join("dnsmasq-ap.leases")
    }

    pub fn pid_file_path(&self) -> PathBuf {
        self.run_dir.join("dnsmasq-ap.pid")
    }

    /// Build discrete `execve()` argv for `dnsmasq`.
    /// Never invokes a shell; binds strictly to the AP gateway IP on port 53 so the host's
    /// local resolver and Avahi never see a unicast `.local` SOA.
    pub fn build_args(&self) -> Vec<String> {
        let mut args = vec![
            "--keep-in-foreground".to_string(),
            "--conf-file=/dev/null".to_string(),
            format!("--interface={}", self.interface),
            format!("--listen-address={}", self.gateway),
            "--bind-interfaces".to_string(),
            "--except-interface=lo".to_string(),
            "--no-resolv".to_string(),
            "--no-hosts".to_string(),
            "--no-poll".to_string(),
            "--local-ttl=5".to_string(),
            format!("--addn-hosts={}", self.ap_hosts_path().display()),
            format!("--address=/#/{}", self.gateway),
            "--dhcp-authoritative".to_string(),
            format!(
                "--dhcp-range={},{},{},{}",
                self.dhcp_range_start, self.dhcp_range_end, self.subnet, self.dhcp_lease_time
            ),
            format!("--dhcp-option=option:router,{}", self.gateway),
            format!("--dhcp-option=option:dns-server,{}", self.gateway),
            // Suppress Windows WPAD proxy discovery stalls (hex 0x0a single newline byte)
            "--dhcp-option=252,0a".to_string(),
            format!("--dhcp-leasefile={}", self.lease_file_path().display()),
            "--pid-file=".to_string(),
            "--log-facility=-".to_string(),
        ];

        if self.rfc8910_option_114 {
            let capport_url = if self.portal_port == 80 {
                format!("http://{}/api/v1/captive-portal", self.gateway)
            } else {
                format!(
                    "http://{}:{}/api/v1/captive-portal",
                    self.gateway, self.portal_port
                )
            };
            args.push(format!("--dhcp-option=114,{capport_url}"));
        }

        args
    }

    /// Format `/run/candybar/ap-hosts` content resolving `<hostname>.local` and `<hostname>`
    /// to the AP gateway IPv4 without creating an authoritative `.local` SOA.
    pub fn render_ap_hosts(&self) -> String {
        format!("{} {} {}\n", self.gateway, self.fqdn, self.hostname)
    }
}

#[async_trait]
pub trait DhcpDnsController: Send + Sync {
    async fn cleanup_stale(&self) -> Result<(), CandyBarError>;
    async fn start(&self, params: &DnsmasqParams) -> Result<(), CandyBarError>;
    async fn reload_hosts(&self, params: &DnsmasqParams) -> Result<(), CandyBarError>;
    async fn stop(&self) -> Result<(), CandyBarError>;
    async fn is_running(&self) -> bool;
    async fn active_lease_count(&self) -> usize;
}

/// Production supervisor for the AP-scoped `dnsmasq` child process.
pub struct DnsmasqSupervisor {
    run_dir: PathBuf,
    child: Arc<Mutex<Option<Child>>>,
}

impl DnsmasqSupervisor {
    pub fn new(run_dir: PathBuf) -> Self {
        Self {
            run_dir,
            child: Arc::new(Mutex::new(None)),
        }
    }

    fn pid_file(&self) -> PathBuf {
        self.run_dir.join("dnsmasq-ap.pid")
    }

    fn lease_file(&self) -> PathBuf {
        self.run_dir.join("dnsmasq-ap.leases")
    }
}

#[async_trait]
impl DhcpDnsController for DnsmasqSupervisor {
    async fn cleanup_stale(&self) -> Result<(), CandyBarError> {
        let pid_path = self.pid_file();
        if let Ok(raw) = fs::read_to_string(&pid_path) {
            if let Ok(pid) = raw.trim().parse::<i32>() {
                if pid > 1 && is_pid_candybar_dnsmasq(pid) {
                    warn!(pid, "Stopping orphaned CandyBar dnsmasq process");
                    // SAFETY: Verified PID belongs to our candybar dnsmasq instance via /proc/<pid>/cmdline.
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                    sleep(Duration::from_millis(300)).await;
                    if is_pid_candybar_dnsmasq(pid) {
                        unsafe {
                            libc::kill(pid, libc::SIGKILL);
                        }
                    }
                }
            }
            let _ = fs::remove_file(&pid_path);
        }
        Ok(())
    }

    async fn start(&self, params: &DnsmasqParams) -> Result<(), CandyBarError> {
        self.stop().await?;
        fs::create_dir_all(&params.run_dir)?;

        atomic_write_file(
            &params.ap_hosts_path(),
            params.render_ap_hosts().as_bytes(),
            0o644,
        )?;
        // Truncate stale leases on fresh AP start so idle_recovery_secs is accurate
        atomic_write_file(&params.lease_file_path(), b"", 0o644)?;

        let args = params.build_args();
        debug!(bin = %params.dnsmasq_bin.display(), ?args, "Spawning AP-scoped dnsmasq");

        let mut cmd = Command::new(&params.dnsmasq_bin);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        // Guarantee child receives SIGTERM immediately if parent daemon dies (SIGKILL/crash).
        // SAFETY: prctl(PR_SET_PDEATHSIG, SIGTERM) is async-signal-safe between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|e| {
            CandyBarError::Dnsmasq(format!(
                "failed to spawn {}: {e}",
                params.dnsmasq_bin.display()
            ))
        })?;

        if let Some(pid) = child.id() {
            let _ = atomic_write_file(
                &params.pid_file_path(),
                format!("{pid}\n").as_bytes(),
                0o644,
            );
        }

        // Brief liveness check; capture stderr if dnsmasq fails immediately (e.g. port 53 busy)
        sleep(Duration::from_millis(250)).await;
        if let Some(exit) = child.try_wait()? {
            let mut err_buf = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err_buf).await;
            }
            let _ = fs::remove_file(params.pid_file_path());
            return Err(CandyBarError::Dnsmasq(format!(
                "dnsmasq exited prematurely ({exit}): {}",
                err_buf.trim()
            )));
        }

        // Drain stderr asynchronously into tracing so the pipe never fills and blocks dnsmasq
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, BufReader};
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    debug!(target: "dnsmasq", "{}", line);
                }
            });
        }

        info!(
            interface = %params.interface,
            gateway = %params.gateway,
            fqdn = %params.fqdn,
            "Started AP-scoped dnsmasq"
        );
        *self.child.lock().await = Some(child);
        Ok(())
    }

    async fn reload_hosts(&self, params: &DnsmasqParams) -> Result<(), CandyBarError> {
        atomic_write_file(
            &params.ap_hosts_path(),
            params.render_ap_hosts().as_bytes(),
            0o644,
        )?;
        let guard = self.child.lock().await;
        if let Some(ref child) = *guard {
            if let Some(pid) = child.id() {
                // SAFETY: Sending SIGHUP to our own running dnsmasq child reloads addn-hosts without dropping DHCP leases.
                unsafe {
                    libc::kill(pid as i32, libc::SIGHUP);
                }
                debug!(pid, fqdn = %params.fqdn, "Reloaded dnsmasq ap-hosts via SIGHUP");
            }
        }
        Ok(())
    }

    async fn stop(&self) -> Result<(), CandyBarError> {
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            if let Some(pid) = child.id() {
                info!(pid, "Stopping AP-scoped dnsmasq");
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                }
                let wait_res = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                if wait_res.is_err() {
                    warn!(pid, "dnsmasq did not exit on SIGTERM; sending SIGKILL");
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                }
            } else {
                let _ = child.kill().await;
            }
        }
        let _ = fs::remove_file(self.pid_file());
        Ok(())
    }

    async fn is_running(&self) -> bool {
        let mut guard = self.child.lock().await;
        if let Some(ref mut child) = *guard {
            match child.try_wait() {
                Ok(None) => true,
                _ => {
                    *guard = None;
                    false
                }
            }
        } else {
            false
        }
    }

    async fn active_lease_count(&self) -> usize {
        count_leases_in_file(&self.lease_file())
    }
}

/// Verify PID belongs specifically to CandyBar's AP dnsmasq instance (prevents killing unrelated dnsmasq on PID reuse).
fn is_pid_candybar_dnsmasq(pid: i32) -> bool {
    let comm_ok = fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim() == "dnsmasq")
        .unwrap_or(false);
    if !comm_ok {
        return false;
    }
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| String::from_utf8_lossy(&bytes).contains("dnsmasq-ap.leases"))
        .unwrap_or(false)
}

pub fn count_leases_in_file(path: &Path) -> usize {
    let Ok(content) = fs::read_to_string(path) else {
        return 0;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    content
        .lines()
        .filter(|line| {
            let mut parts = line.split_whitespace();
            let Some(exp_str) = parts.next() else {
                return false;
            };
            let Ok(exp) = exp_str.parse::<u64>() else {
                return false;
            };
            exp == 0 || exp > now
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_safe_isolated_dnsmasq_args() {
        let cfg = Config::default();
        let params = DnsmasqParams::from_config(&cfg, "wlan0").unwrap();
        let args = params.build_args();

        assert!(args.contains(&"--conf-file=/dev/null".to_string()));
        assert!(args.contains(&"--interface=wlan0".to_string()));
        assert!(args.contains(&"--listen-address=192.168.4.1".to_string()));
        assert!(args.contains(&"--bind-interfaces".to_string()));
        assert!(args.contains(&"--except-interface=lo".to_string()));
        assert!(args.contains(&"--no-resolv".to_string()));
        assert!(args.contains(&"--no-hosts".to_string()));
        assert!(args.contains(&"--local-ttl=5".to_string()));
        assert!(args.contains(&"--address=/#/192.168.4.1".to_string()));
        assert!(args.contains(&"--dhcp-authoritative".to_string()));
        assert!(args.contains(&"--dhcp-option=252,0a".to_string()));
        assert!(args
            .contains(&"--dhcp-option=114,http://192.168.4.1/api/v1/captive-portal".to_string()));
        assert!(!args.iter().any(|a| a.contains("auth-zone")));
        assert!(!args.iter().any(|a| a.contains("--domain=")));
    }

    #[test]
    fn renders_ap_hosts_without_loopback() {
        let cfg = Config::default();
        let params = DnsmasqParams::from_config(&cfg, "wlan0").unwrap();
        assert_eq!(
            params.render_ap_hosts(),
            "192.168.4.1 candybar.local candybar\n"
        );
    }

    #[test]
    fn counts_non_expired_dhcp_leases() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("leases");
        let future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let data = format!(
            "100 aa:bb:cc:dd:ee:01 192.168.4.10 expired *\n{future} aa:bb:cc:dd:ee:02 192.168.4.11 phone *\n"
        );
        fs::write(&p, data).unwrap();
        assert_eq!(count_leases_in_file(&p), 1);
    }
}
