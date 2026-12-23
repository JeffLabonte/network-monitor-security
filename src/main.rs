use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use std::{fs, path::PathBuf};

use clap::{Parser, Subcommand};
use network_monitor::persistence::{ExportKind, PersistenceHandle, RetentionPolicy, StoreConfig};
use network_monitor::{DetectionConfig, InventoryConfig, PassiveRuntime, RuntimeConfig};
use serde::Deserialize;
use thiserror::Error;
use tracing::{debug, error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Cli {
    #[arg(
        short,
        long,
        env = "NETWORK_MONITOR_CONFIG",
        default_value = "config.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    ValidateConfig,
    Run,
    UpdateGeoIp,
    Detect {
        #[arg(long)]
        country: Option<String>,
        #[arg(long, default_value_t = 0)]
        deauthentication_frames: u64,
        #[arg(long, default_value_t = 0)]
        disassociation_frames: u64,
        #[arg(long)]
        baseline_bytes: Option<u64>,
        #[arg(long)]
        observed_bytes: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    Quarantine {
        #[arg(long)]
        target: String,
        #[arg(long)]
        apply: bool,
    },
    Store {
        #[arg(value_enum)]
        kind: StoreKind,
        #[arg(long)]
        jsonl: bool,
    },
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum StoreKind {
    Alerts,
    Devices,
    Flows,
    Notifications,
    DeadLetters,
}

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(default = "default_interface")]
    interface: String,
    #[serde(default)]
    blocked_countries: Vec<String>,
    #[serde(default)]
    notify: Option<notify::NotifyConfig>,
    #[serde(default)]
    geoip: Option<GeoIpConfig>,
    #[serde(default)]
    inventory: InventoryConfig,
    #[serde(default)]
    detection: DetectionConfig,
    #[serde(default)]
    retention: RetentionConfig,
    #[serde(default)]
    persistence: Option<PersistenceConfig>,
    #[serde(default)]
    capture: CaptureConfig,
    #[serde(default)]
    wireless: WirelessConfig,
    #[serde(default)]
    dashboard: DashboardConfig,
}

#[derive(Clone, Debug, Deserialize)]
struct DashboardConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_dashboard_bind")]
    bind: String,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_dashboard_bind(),
        }
    }
}

fn default_dashboard_bind() -> String {
    "127.0.0.1:8080".to_owned()
}

#[derive(Clone, Debug, Default, Deserialize)]
struct WirelessConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    interface: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct CaptureConfig {
    #[serde(default)]
    filter: Option<String>,
    #[serde(default = "default_stats_interval_secs")]
    stats_interval_secs: u64,
    #[serde(default = "default_summary_interval_secs")]
    summary_interval_secs: u64,
    #[serde(default = "default_capture_restarts")]
    max_restarts: usize,
}

fn default_stats_interval_secs() -> u64 {
    30
}
fn default_summary_interval_secs() -> u64 {
    30
}
fn default_capture_restarts() -> usize {
    3
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            filter: None,
            stats_interval_secs: default_stats_interval_secs(),
            summary_interval_secs: default_summary_interval_secs(),
            max_restarts: default_capture_restarts(),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
struct GeoIpConfig {
    database_path: PathBuf,
    #[serde(default)]
    update_url: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct RetentionConfig {
    #[serde(default = "default_flow_window_capacity")]
    flow_window_capacity: usize,
}

#[derive(Clone, Debug, Deserialize)]
struct PersistenceConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_store_path")]
    path: PathBuf,
    #[serde(default)]
    retention: RetentionPolicy,
}

fn default_store_path() -> PathBuf {
    PathBuf::from("network-monitor.sqlite")
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            flow_window_capacity: default_flow_window_capacity(),
        }
    }
}

#[derive(Debug, Error)]
enum ConfigError {
    #[error("interface must be `auto` or a non-empty interface name")]
    InvalidInterface,
    #[error("blocked_countries entry `{0}` must be a two-letter country code")]
    InvalidCountry(String),
    #[error("retention.flow_window_capacity must be between 2 and 100000")]
    InvalidFlowWindowCapacity,
    #[error("geoip.database_path must not be empty")]
    EmptyGeoIpPath,
    #[error("geoip.update_url must use http or https")]
    InvalidGeoIpUrl,
    #[error("capture.filter must be at most 4096 bytes")]
    InvalidCaptureFilter,
    #[error("capture intervals must be greater than zero")]
    InvalidCaptureInterval,
    #[error("wireless.interface is required when wireless capture is enabled")]
    MissingWirelessInterface,
    #[error("wireless.interface must not contain whitespace")]
    InvalidWirelessInterface,
    #[error("dashboard.bind must not be empty or contain whitespace")]
    InvalidDashboardBind,
    #[error("dashboard.bind must use 127.0.0.1 only")]
    NonLocalDashboardBind,
    #[error("notification configuration is invalid: {0}")]
    InvalidNotifications(#[from] notify::NotifyConfigError),
    #[error("detection configuration is invalid: {0}")]
    InvalidDetection(#[from] network_monitor::DetectionConfigError),
}

fn default_interface() -> String {
    "auto".to_owned()
}

fn default_flow_window_capacity() -> usize {
    64
}

impl Config {
    fn validate(&self) -> Result<(), ConfigError> {
        let interface = self.interface.trim();
        if interface.is_empty() || (interface != "auto" && interface.contains(char::is_whitespace))
        {
            return Err(ConfigError::InvalidInterface);
        }
        for country in &self.blocked_countries {
            if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_alphabetic()) {
                return Err(ConfigError::InvalidCountry(country.clone()));
            }
        }
        if !(2..=100_000).contains(&self.retention.flow_window_capacity) {
            return Err(ConfigError::InvalidFlowWindowCapacity);
        }
        if let Some(geoip) = &self.geoip {
            if geoip.database_path.as_os_str().is_empty() {
                return Err(ConfigError::EmptyGeoIpPath);
            }
            if let Some(url) = &geoip.update_url
                && !(url.starts_with("https://") || url.starts_with("http://"))
            {
                return Err(ConfigError::InvalidGeoIpUrl);
            }
        }
        self.notify
            .as_ref()
            .map_or(Ok(()), notify::NotifyConfig::validate)?;
        self.detection.validate()?;
        if self
            .capture
            .filter
            .as_ref()
            .is_some_and(|filter| filter.len() > 4096)
            || self
                .capture
                .filter
                .as_ref()
                .is_some_and(|filter| filter.trim().is_empty())
        {
            return Err(ConfigError::InvalidCaptureFilter);
        }
        if self.capture.stats_interval_secs == 0 || self.capture.summary_interval_secs == 0 {
            return Err(ConfigError::InvalidCaptureInterval);
        }
        if self.wireless.enabled {
            let Some(interface) = self.wireless.interface.as_deref() else {
                return Err(ConfigError::MissingWirelessInterface);
            };
            if interface.trim().is_empty() || interface.contains(char::is_whitespace) {
                return Err(ConfigError::InvalidWirelessInterface);
            }
            if self.detection.disruption_window_secs == 0 {
                return Err(ConfigError::InvalidDetection(
                    network_monitor::DetectionConfigError::InvalidDisruptionWindow,
                ));
            }
        }
        if self.dashboard.enabled {
            if self.dashboard.bind.trim().is_empty()
                || self.dashboard.bind.contains(char::is_whitespace)
            {
                return Err(ConfigError::InvalidDashboardBind);
            }
            let bind = self
                .dashboard
                .bind
                .parse::<SocketAddr>()
                .map_err(|_| ConfigError::InvalidDashboardBind)?;
            if bind.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
                return Err(ConfigError::NonLocalDashboardBind);
            }
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("network_monitor=info")),
        )
        .init();
    let cli = Cli::parse();
    debug!(config = %cli.config.display(), "loading configuration");
    let config = load_config(&cli.config)?;
    config.validate()?;

    match cli.command {
        Command::ValidateConfig => {
            if let Some(geoip) = &config.geoip {
                geoip::Database::open(&geoip.database_path)?;
            }
            println!(
                "configuration is valid (interface: {}, ntfy: {}, geoip: {}, inventory: {})",
                config.interface,
                if config.notify.as_ref().is_some_and(|notify| notify.enabled) {
                    "configured"
                } else {
                    "disabled"
                },
                if config.geoip.is_some() {
                    "configured"
                } else {
                    "disabled"
                },
                if config.inventory.enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );
        }
        Command::Run => {
            let geoip_database = config
                .geoip
                .as_ref()
                .map(|geoip| geoip::Database::open(&geoip.database_path))
                .transpose()?;
            info!(
                interface = %config.interface,
                countries = ?config.blocked_countries,
                notifications_enabled = config.notify.as_ref().is_some_and(|notify| notify.enabled),
                geoip_configured = geoip_database.is_some(),
                inventory_enabled = config.inventory.enabled,
                inventory_eol_labels = ?config.inventory.eol_labels,
                detection_enabled = config.detection.enabled,
                "monitor ready"
            );
            let notification_config = config.notify.clone().unwrap_or(notify::NotifyConfig {
                enabled: false,
                max_attempts: 3,
                retry_delay_ms: 1_000,
                dead_letter_path: None,
                email: None,
                sms: None,
                ntfy: None,
                pushover: None,
            });
            let persistence = if let Some(persistence) = config
                .persistence
                .as_ref()
                .filter(|persistence| persistence.enabled)
            {
                let store = PersistenceHandle::open(StoreConfig {
                    path: persistence.path.clone(),
                    retention: persistence.retention.clone(),
                })?;
                store.retain();
                Some(store)
            } else {
                None
            };
            let mut runtime = PassiveRuntime::new(
                notify::ReqwestTransport::default(),
                RuntimeConfig {
                    blocked_countries: config.blocked_countries.clone(),
                    inventory: config.inventory.clone(),
                    detection: config.detection.clone(),
                    notifications: notification_config,
                    flow_window_capacity: config.retention.flow_window_capacity,
                    flow_tracker_capacity: config.retention.flow_window_capacity,
                    persistence,
                },
            );
            let (dashboard, mut dashboard_commands) =
                network_monitor::dashboard::DashboardState::new();
            if config.dashboard.enabled {
                dashboard.start_server(&config.dashboard.bind)?;
                info!(bind = %config.dashboard.bind, "dashboard available");
            }
            dashboard.mark_running();
            debug!("opening passive capture interface");
            let stop = Arc::new(AtomicBool::new(false));
            let capture_stop = Arc::clone(&stop);
            enum CaptureEvent {
                Observation(capture::PacketObservation),
                Stats(capture::CaptureStats),
                Wireless(capture::WirelessFrameKind),
            }
            let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel();
            let interface = config.interface.clone();
            let capture_config = capture::CaptureConfig {
                filter: config.capture.filter.clone(),
                stats_interval: Duration::from_secs(config.capture.stats_interval_secs),
            };
            let max_restarts = config.capture.max_restarts;
            let capture_events_tx = events_tx.clone();
            let mut capture_task = tokio::task::spawn_blocking(move || {
                let mut restarts = 0;
                loop {
                    let result = capture::sniff_with_config_metadata(
                        &interface,
                        &capture_stop,
                        &capture_config,
                        |observation| {
                            capture_events_tx
                                .send(CaptureEvent::Observation(observation))
                                .is_ok()
                        },
                        |stats| {
                            let _ = capture_events_tx.send(CaptureEvent::Stats(stats));
                        },
                    );
                    if result.is_ok()
                        || capture_stop.load(Ordering::Relaxed)
                        || restarts >= max_restarts
                    {
                        return result;
                    }
                    restarts += 1;
                    std::thread::sleep(Duration::from_secs(1));
                }
            });
            let wireless_stop = Arc::clone(&stop);
            let wireless_events_tx = events_tx.clone();
            let wireless = config.wireless.clone();
            let mut wireless_task =
                tokio::task::spawn_blocking(move || -> Result<(), capture::CaptureError> {
                    if !wireless.enabled {
                        return Ok(());
                    }
                    let interface = wireless
                        .interface
                        .as_deref()
                        .expect("validated wireless interface");
                    let config = capture::CaptureConfig {
                        filter: Some(
                            "wlan type mgt subtype disassoc or wlan type mgt subtype deauth"
                                .to_owned(),
                        ),
                        stats_interval: Duration::from_secs(30),
                    };
                    capture::sniff_wireless(interface, &wireless_stop, &config, |kind| {
                        wireless_events_tx
                            .send(CaptureEvent::Wireless(kind))
                            .is_ok()
                    })
                });
            let mut wireless_detector =
                capture::WirelessDisruptionDetector::new(capture::WirelessDetectorConfig {
                    window: Duration::from_secs(config.detection.disruption_window_secs),
                    threshold: config.detection.disruption_threshold,
                });
            let ctrl_c = tokio::signal::ctrl_c();
            tokio::pin!(ctrl_c);
            let mut next_summary =
                Instant::now() + Duration::from_secs(config.capture.summary_interval_secs);

            loop {
                tokio::select! {
                    result = &mut ctrl_c => {
                        result?;
                        info!("shutdown requested");
                        break;
                    }
                    result = &mut capture_task => {
                        let result = result
                            .map_err(|error| format!("capture worker failed: {error}"))?;
                        if let Err(error) = result {
                            error!(%error, "passive capture stopped");
                            return Err(format!("passive capture stopped: {error}").into());
                        }
                        break;
                    }
                    result = &mut wireless_task, if config.wireless.enabled => {
                        let result = result
                            .map_err(|error| format!("wireless capture worker failed: {error}"))?;
                        if let Err(error) = result {
                            error!(%error, "wireless capture stopped");
                            return Err(format!("wireless capture stopped: {error}").into());
                        }
                        break;
                    }
                    event = events_rx.recv() => {
                        let Some(event) = event else { break };
                        match event {
                            CaptureEvent::Observation(observation) => {
                                if let Some(device) = observation.device {
                                    runtime.observe(network_monitor::PassiveObservation::Device(device));
                                }
                                if let Some(flow) = observation.flow {
                                    let (destination_country, source_country) = geoip_database
                                        .as_ref()
                                        .map_or((None, None), |database| {
                                            (
                                                database.country(flow.key.destination),
                                                database.country(flow.key.source),
                                            )
                                        });
                                    runtime.observe(network_monitor::PassiveObservation::Flow {
                                        observation: flow,
                                        destination_country,
                                        source_country,
                                    });
                                }
                                runtime.deliver_notifications().await?;
                                dashboard.update_runtime(&runtime);
                            }
                            CaptureEvent::Stats(stats) => {
                                debug!(received = stats.received, dropped = stats.dropped, interface_dropped = stats.interface_dropped, "capture health");
                                dashboard.update_capture(stats);
                            }
                            CaptureEvent::Wireless(kind) => {
                                if let Some(disruption) =
                                    wireless_detector.observe_at(kind, Instant::now())
                                {
                                    runtime.observe(network_monitor::PassiveObservation::Disruption {
                                        deauthentication_frames: disruption.deauthentication_frames,
                                        disassociation_frames: disruption.disassociation_frames,
                                    });
                                    runtime.deliver_notifications().await?;
                                    dashboard.update_runtime(&runtime);
                                }
                            }
                        }
                        if Instant::now() >= next_summary {
                            let summary = runtime.summary();
                            debug!(tracked_flows = summary.tracked_flows, tracked_bytes = summary.tracked_bytes, tracked_packets = summary.tracked_packets, window_observations = summary.window_observations, "capture flow summary");
                            next_summary = Instant::now() + Duration::from_secs(config.capture.summary_interval_secs);
                        }
                    }
                    command = dashboard_commands.recv() => {
                        if let Some(network_monitor::dashboard::DashboardCommand::SendAlert { index }) = command
                            && let Some(alert) = runtime.recent_alerts().get(index).cloned()
                        {
                            info!(index, rule = %alert.rule, "sending dashboard alert");
                            runtime.send_alert(alert);
                            runtime.deliver_notifications().await?;
                            dashboard.update_runtime(&runtime);
                        }
                    }
                }
            }
            stop.store(true, Ordering::Relaxed);
            dashboard.mark_stopped();
            let result = capture_task
                .await
                .map_err(|error| format!("capture worker failed: {error}"))?;
            if let Err(error) = result {
                error!(%error, "passive capture stopped during shutdown");
                return Err(format!("passive capture stopped: {error}").into());
            }
            let _ = wireless_task.await;
        }
        Command::UpdateGeoIp => {
            let geoip = config.geoip.as_ref().ok_or("GeoIP is not configured")?;
            let url = geoip
                .update_url
                .as_deref()
                .ok_or("geoip.update_url is not configured")?;
            geoip::Database::update_from_url(&geoip.database_path, url)?;
            println!("GeoIP database updated: {}", geoip.database_path.display());
        }
        Command::Detect {
            country,
            deauthentication_frames,
            disassociation_frames,
            baseline_bytes,
            observed_bytes,
            json,
        } => {
            let mut alerts = Vec::new();
            if config.detection.enabled {
                if let Some(country) = country
                    && let Some(alert) =
                        alert::outbound_country_alert(&country, &config.blocked_countries)
                {
                    alerts.push(alert);
                }
                if let Some(alert) = alert::passive_disruption_alert(
                    deauthentication_frames,
                    disassociation_frames,
                    config.detection.disruption_threshold,
                ) {
                    alerts.push(alert);
                }
                if let (Some(baseline), Some(observed)) = (baseline_bytes, observed_bytes) {
                    let observations = [
                        detection_observation(baseline),
                        detection_observation(observed),
                    ];
                    if let Some(alert) = alert::behavioural_anomaly_alert(
                        &observations,
                        config.detection.anomaly_minimum_bytes,
                        config.detection.anomaly_multiplier,
                    ) {
                        alerts.push(alert);
                    }
                }
            }
            if json {
                println!("{}", serde_json::to_string(&alerts)?);
            } else {
                for alert in alerts {
                    println!("{:?}: {} — {}", alert.severity, alert.rule, alert.evidence);
                }
            }
        }
        Command::Quarantine { target, apply } => {
            let plan = quarantine::build_plan(&target)?;
            if apply {
                return Err(
                    "--apply is reserved until privileged rule application is explicitly enabled"
                        .into(),
                );
            }
            println!("{}", plan.render());
        }
        Command::Store { kind, jsonl } => {
            let persistence = config
                .persistence
                .as_ref()
                .ok_or("persistence is not configured")?;
            let kind = match kind {
                StoreKind::Alerts => ExportKind::Alerts,
                StoreKind::Devices => ExportKind::Devices,
                StoreKind::Flows => ExportKind::Flows,
                StoreKind::Notifications => ExportKind::Notifications,
                StoreKind::DeadLetters => ExportKind::DeadLetters,
            };
            let rows = network_monitor::persistence::export_json(&persistence.path, kind)?;
            if jsonl {
                for row in rows {
                    println!("{}", serde_json::to_string(&row)?);
                }
            } else {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            }
        }
    }
    Ok(())
}

fn detection_observation(bytes: u64) -> capture::FlowObservation {
    capture::FlowObservation {
        key: capture::FlowKey {
            source: "192.0.2.1".parse().expect("static source address"),
            destination: "198.51.100.1".parse().expect("static destination address"),
            source_port: 0,
            destination_port: 0,
            protocol: capture::Protocol::Other(0),
        },
        bytes,
        packets: 1,
    }
}

fn load_config(path: &PathBuf) -> Result<Config, Box<dyn std::error::Error>> {
    let contents = fs::read_to_string(path)?;
    Ok(toml::from_str(&contents)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_interface_is_auto() {
        assert_eq!(default_interface(), "auto");
    }

    #[test]
    fn config_can_be_loaded_from_toml() {
        let path = PathBuf::from("target/network-monitor-config-test.toml");
        fs::write(
            &path,
            "interface = \"eth0\"\nblocked_countries = [\"CN\"]\n",
        )
        .unwrap();
        let config = load_config(&path).unwrap();
        assert_eq!(config.interface, "eth0");
        assert_eq!(config.blocked_countries, ["CN"]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn validation_rejects_invalid_runtime_limits() {
        let config = Config {
            interface: "eth0".to_owned(),
            blocked_countries: vec!["CN".to_owned()],
            notify: None,
            geoip: None,
            inventory: InventoryConfig::default(),
            detection: DetectionConfig::default(),
            retention: RetentionConfig {
                flow_window_capacity: 1,
            },
            persistence: None,
            capture: CaptureConfig::default(),
            wireless: WirelessConfig::default(),
            dashboard: DashboardConfig::default(),
        };
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidFlowWindowCapacity)
        ));
    }

    #[test]
    fn validation_accepts_legacy_defaults() {
        let config: Config =
            toml::from_str("interface = \"eth0\"\nblocked_countries = [\"CN\"]\n").unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.retention.flow_window_capacity, 64);
    }

    #[test]
    fn adversarial_dashboard_bindings_are_rejected() {
        let config: Config = toml::from_str(
            "interface = \"eth0\"\n[dashboard]\nenabled = true\nbind = \"0.0.0.0:8080\"\n",
        )
        .unwrap();
        assert!(matches!(
            config.validate(),
            Err(ConfigError::NonLocalDashboardBind)
        ));
    }

    #[test]
    fn validation_rejects_invalid_detection_thresholds() {
        let config: Config =
            toml::from_str("interface = \"eth0\"\n[detection]\nanomaly_multiplier = 1\n").unwrap();
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidDetection(
                network_monitor::DetectionConfigError::InvalidMultiplier
            ))
        ));
    }

    #[test]
    fn validation_rejects_unbounded_or_empty_capture_filters() {
        let mut config: Config =
            toml::from_str("interface = \"eth0\"\n[capture]\nfilter = \"   \"\n").unwrap();
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidCaptureFilter)
        ));
        config.capture.filter = Some("x".repeat(4097));
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidCaptureFilter)
        ));
    }

    #[test]
    fn wireless_capture_requires_an_explicit_interface() {
        let config: Config = toml::from_str("wireless.enabled = true").unwrap();
        assert!(matches!(
            config.validate(),
            Err(ConfigError::MissingWirelessInterface)
        ));
    }

    #[test]
    fn missing_config_is_an_error() {
        assert!(load_config(&PathBuf::from("/definitely/missing.toml")).is_err());
    }

    #[test]
    fn run_does_not_implicitly_update_geoip() {
        assert!(!matches!(Command::Run, Command::UpdateGeoIp));
    }
}
