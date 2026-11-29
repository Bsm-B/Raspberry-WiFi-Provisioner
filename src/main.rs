use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use candybar_wifi::config::Config;
use candybar_wifi::diag::run_diagnostics;
use candybar_wifi::dnsmasq::DnsmasqSupervisor;
use candybar_wifi::firewall::{render_nft_ruleset, NftFirewallController};
use candybar_wifi::hostname::LinuxHostnameController;
use candybar_wifi::network::nm_dbus::NmDbusBackend;
use candybar_wifi::state::ProvisioningOrchestrator;

#[derive(Parser, Debug)]
#[command(
    name = "candybar-wifi",
    version,
    about = "CandyBar Wi-Fi Provisioning, Captive Portal & mDNS Service for Raspberry Pi / Linux ARM64"
)]
struct Cli {
    /// Path to external YAML configuration file
    #[arg(short, long, default_value = "/etc/candybar/wifi.yaml", global = true)]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run the Wi-Fi provisioning daemon (default)
    Run,
    /// Validate configuration file and exit
    ValidateConfig,
    /// Run host environment & networking diagnostics
    Diagnose,
    /// Print the isolated AP nftables ruleset for inspection
    RenderNft {
        #[arg(short, long, default_value = "wlan0")]
        interface: String,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Disable core dumps to prevent Wi-Fi passphrases from ever landing on disk.
    // SAFETY: prctl(PR_SET_DUMPABLE, 0) is a standard Linux process hardening call.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    let cli = Cli::parse();

    match cli.command.unwrap_or(Commands::Run) {
        Commands::ValidateConfig => match Config::load_from_path(&cli.config, false) {
            Ok(cfg) => {
                println!(
                    "Configuration OK: hostname={}, ap.ssid={}, gateway={}/{}, portal.port={}",
                    cfg.device.fqdn(),
                    cfg.ap.ssid,
                    cfg.ap.gateway,
                    cfg.ap.prefix_len().unwrap_or(24),
                    cfg.portal.port
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Configuration INVALID: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Diagnose => {
            let code = run_diagnostics(&cli.config).await;
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Commands::RenderNft { interface } => {
            let cfg = match Config::load_from_path(&cli.config, true) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Config error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match render_nft_ruleset(&interface, cfg.ap.gateway, cfg.portal.port) {
                Ok(rules) => {
                    print!("{rules}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Run => run_daemon(cli.config).await,
    }
}

async fn run_daemon(config_path: PathBuf) -> ExitCode {
    let config = match Config::load_from_path(&config_path, false) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("Fatal configuration error: {e}");
            return ExitCode::FAILURE;
        }
    };

    init_tracing(&config.logging.level);
    info!(
        version = env!("CARGO_PKG_VERSION"),
        hostname = %config.device.fqdn(),
        ap_ssid = %config.ap.ssid,
        gateway = %config.ap.gateway,
        "Starting CandyBar Wi-Fi Provisioning Service"
    );

    let nm_backend = match NmDbusBackend::connect_system().await {
        Ok(nm) => Arc::new(nm),
        Err(e) => {
            error!(error = %e, "Failed to connect to Linux System D-Bus");
            return ExitCode::FAILURE;
        }
    };

    let dnsmasq = Arc::new(DnsmasqSupervisor::new(config.runtime.run_dir.clone()));
    let firewall = Arc::new(NftFirewallController::new(
        config.runtime.manage_firewall,
        config.runtime.nft_bin.clone(),
    ));
    let hostname = Arc::new(LinuxHostnameController::default());

    let orchestrator =
        ProvisioningOrchestrator::new(config, nm_backend, dnsmasq, firewall, hostname, true);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("Received termination signal; initiating graceful shutdown");
        let _ = shutdown_tx.send(true);
    });

    orchestrator.run(shutdown_rx).await;
    ExitCode::SUCCESS
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(format!("candybar_wifi={},warn", level.to_ascii_lowercase()))
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .compact()
        .init();
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
