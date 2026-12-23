use serde::Deserialize;
use std::{collections::HashMap, net::IpAddr};
use thiserror::Error;
use tracing::debug;
pub mod dashboard;
pub mod persistence;

#[derive(Clone, Debug)]
pub enum PassiveObservation {
    Flow {
        observation: capture::FlowObservation,
        destination_country: Option<String>,
        source_country: Option<String>,
    },
    Device(inventory::DeviceObservation),
    Disruption {
        deauthentication_frames: u64,
        disassociation_frames: u64,
    },
}

#[derive(Clone, Debug, Deserialize)]
pub struct DetectionConfig {
    #[serde(default = "default_detection_enabled")]
    pub enabled: bool,
    #[serde(default = "default_anomaly_minimum_bytes")]
    pub anomaly_minimum_bytes: u64,
    #[serde(default = "default_anomaly_multiplier")]
    pub anomaly_multiplier: u64,
    #[serde(default = "default_disruption_threshold")]
    pub disruption_threshold: u64,
    #[serde(default = "default_disruption_window_secs")]
    pub disruption_window_secs: u64,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DetectionConfigError {
    #[error("detection.anomaly_minimum_bytes must be greater than zero")]
    InvalidMinimumBytes,
    #[error("detection.anomaly_multiplier must be at least 2")]
    InvalidMultiplier,
    #[error("detection.disruption_threshold must be greater than zero")]
    InvalidDisruptionThreshold,
    #[error("detection.disruption_window_secs must be greater than zero")]
    InvalidDisruptionWindow,
}

impl DetectionConfig {
    pub fn validate(&self) -> Result<(), DetectionConfigError> {
        if self.anomaly_minimum_bytes == 0 {
            return Err(DetectionConfigError::InvalidMinimumBytes);
        }
        if self.anomaly_multiplier < 2 {
            return Err(DetectionConfigError::InvalidMultiplier);
        }
        if self.disruption_threshold == 0 {
            return Err(DetectionConfigError::InvalidDisruptionThreshold);
        }
        if self.disruption_window_secs == 0 {
            return Err(DetectionConfigError::InvalidDisruptionWindow);
        }
        Ok(())
    }
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            enabled: default_detection_enabled(),
            anomaly_minimum_bytes: default_anomaly_minimum_bytes(),
            anomaly_multiplier: default_anomaly_multiplier(),
            disruption_threshold: default_disruption_threshold(),
            disruption_window_secs: default_disruption_window_secs(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct InventoryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub eol_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub blocked_countries: Vec<String>,
    pub inventory: InventoryConfig,
    pub detection: DetectionConfig,
    pub notifications: notify::NotifyConfig,
    pub flow_window_capacity: usize,
    pub flow_tracker_capacity: usize,
    pub persistence: Option<persistence::PersistenceHandle>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            blocked_countries: Vec::new(),
            inventory: InventoryConfig::default(),
            detection: DetectionConfig::default(),
            notifications: notify::NotifyConfig {
                enabled: false,
                max_attempts: 3,
                retry_delay_ms: 1_000,
                dead_letter_path: None,
                email: None,
                sms: None,
                ntfy: None,
                pushover: None,
            },
            flow_window_capacity: 64,
            flow_tracker_capacity: 4096,
            persistence: None,
        }
    }
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("notification delivery failed: {0}")]
    Notification(#[from] notify::PipelineError),
}

pub struct PassiveRuntime<T> {
    flows: capture::FlowTracker,
    window: capture::RollingWindow,
    inventory: Option<inventory::DeviceInventory>,
    blocked_countries: Vec<String>,
    inventory_eol_labels: Vec<String>,
    detection: DetectionConfig,
    notifications: notify::NotificationPipeline<T>,
    persistence: Option<persistence::PersistenceHandle>,
    persisted_dead_letters: usize,
    recent_alerts: Vec<alert::Alert>,
    flow_countries: HashMap<IpAddr, String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct RuntimeSummary {
    pub tracked_flows: usize,
    pub tracked_bytes: u64,
    pub tracked_packets: u64,
    pub window_observations: usize,
}

impl<T: notify::DeliveryTransport + 'static> PassiveRuntime<T> {
    pub fn new(transport: T, config: RuntimeConfig) -> Self {
        Self {
            flows: capture::FlowTracker::with_capacity(config.flow_tracker_capacity),
            window: capture::RollingWindow::new(config.flow_window_capacity.max(2)),
            inventory: config
                .inventory
                .enabled
                .then(inventory::DeviceInventory::new),
            blocked_countries: config.blocked_countries,
            inventory_eol_labels: config.inventory.eol_labels,
            detection: config.detection,
            notifications: notify::NotificationPipeline::new(transport, config.notifications),
            persistence: config.persistence,
            persisted_dead_letters: 0,
            recent_alerts: Vec::new(),
            flow_countries: HashMap::new(),
        }
    }

    pub fn observe(&mut self, observation: PassiveObservation) {
        debug!(?observation, "passive observation received");
        match &observation {
            PassiveObservation::Flow {
                observation,
                destination_country,
                source_country,
            } => {
                if let Some(store) = &self.persistence {
                    store.record_flow(observation.clone());
                }
                if let Some(country) = destination_country {
                    self.flow_countries
                        .insert(observation.key.destination, country.clone());
                }
                if let Some(country) = source_country {
                    self.flow_countries
                        .insert(observation.key.source, country.clone());
                }
            }
            PassiveObservation::Device(device) => {
                if let Some(store) = &self.persistence {
                    store.record_device(device.clone());
                }
            }
            PassiveObservation::Disruption { .. } => {}
        }
        if !self.detection.enabled {
            if let PassiveObservation::Device(device) = observation
                && let Some(inventory) = &mut self.inventory
            {
                inventory.observe(device);
            }
            return;
        }
        match observation {
            PassiveObservation::Flow {
                observation,
                destination_country,
                ..
            } => {
                self.flows
                    .observe(observation.key.clone(), observation.bytes);
                self.window.push(observation);
                if let Some(country) = destination_country
                    && let Some(alert) =
                        alert::outbound_country_alert(&country, &self.blocked_countries)
                {
                    self.enqueue(alert);
                }
                if let Some(alert) = alert::behavioural_anomaly_alert(
                    self.window.observations(),
                    self.detection.anomaly_minimum_bytes,
                    self.detection.anomaly_multiplier,
                ) {
                    self.enqueue(alert);
                }
            }
            PassiveObservation::Device(device) => {
                if let Some(inventory) = &mut self.inventory {
                    inventory.observe(device);
                }
            }
            PassiveObservation::Disruption {
                deauthentication_frames,
                disassociation_frames,
            } => {
                if let Some(alert) = alert::passive_disruption_alert(
                    deauthentication_frames,
                    disassociation_frames,
                    self.detection.disruption_threshold,
                ) {
                    self.enqueue(alert);
                }
            }
        }
    }

    pub async fn deliver_notifications(&mut self) -> Result<(), RuntimeError> {
        debug!(
            pending = self.notifications.pending().len(),
            "delivering pending notifications"
        );
        self.notifications.deliver_pending().await?;
        if let Some(store) = &self.persistence {
            for dead_letter in self
                .notifications
                .dead_letters()
                .iter()
                .skip(self.persisted_dead_letters)
            {
                store.record_dead_letter(dead_letter.clone());
            }
            self.persisted_dead_letters = self.notifications.dead_letters().len();
        }
        debug!("notification delivery complete");
        Ok(())
    }

    fn enqueue(&mut self, alert: alert::Alert) {
        debug!(
            rule = %alert.rule,
            severity = ?alert.severity,
            "alert queued"
        );
        self.notifications.enqueue(alert);
        if let Some(alert) = self.notifications.pending().last() {
            self.recent_alerts.push(alert.clone());
            if self.recent_alerts.len() > 100 {
                self.recent_alerts.remove(0);
            }
        }
        if let Some(store) = &self.persistence
            && let Some(alert) = self.notifications.pending().last()
        {
            store.record_alert(alert.clone());
            store.record_notification(alert.clone());
        }
    }

    #[must_use]
    pub fn flows(&self) -> Vec<capture::FlowObservation> {
        self.flows.snapshot()
    }

    #[must_use]
    pub fn summary(&self) -> RuntimeSummary {
        let flows = self.flows.snapshot();
        RuntimeSummary {
            tracked_flows: flows.len(),
            tracked_bytes: flows.iter().map(|flow| flow.bytes).sum(),
            tracked_packets: flows.iter().map(|flow| flow.packets).sum(),
            window_observations: self.window.observations().len(),
        }
    }

    #[must_use]
    pub fn inventory(&self) -> Vec<inventory::DeviceFingerprint> {
        self.inventory.as_ref().map_or_else(Vec::new, |inventory| {
            inventory
                .observations()
                .map(|observation| {
                    inventory::fingerprint_with_eol(observation, &self.inventory_eol_labels)
                })
                .collect()
        })
    }

    #[must_use]
    pub fn pending_notifications(&self) -> &[alert::Alert] {
        self.notifications.pending()
    }

    #[must_use]
    pub fn recent_alerts(&self) -> Vec<alert::Alert> {
        self.recent_alerts.clone()
    }

    pub fn send_alert(&mut self, alert: alert::Alert) {
        self.enqueue(alert);
    }

    #[must_use]
    pub fn flow_countries(&self) -> HashMap<IpAddr, String> {
        self.flow_countries.clone()
    }
}

fn default_detection_enabled() -> bool {
    true
}

fn default_anomaly_minimum_bytes() -> u64 {
    100_000
}

fn default_anomaly_multiplier() -> u64 {
    4
}

fn default_disruption_threshold() -> u64 {
    10
}

fn default_disruption_window_secs() -> u64 {
    10
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct FakeTransport {
        requests: Arc<Mutex<Vec<notify::DeliveryRequest>>>,
    }

    #[async_trait]
    impl notify::DeliveryTransport for FakeTransport {
        async fn deliver(
            &self,
            request: notify::DeliveryRequest,
        ) -> Result<(), notify::DeliveryError> {
            self.requests.lock().unwrap().push(request);
            Ok(())
        }
    }

    fn flow(bytes: u64) -> capture::FlowObservation {
        capture::FlowObservation {
            key: capture::FlowKey {
                source: "192.0.2.1".parse().unwrap(),
                destination: "198.51.100.1".parse().unwrap(),
                source_port: 1234,
                destination_port: 443,
                protocol: capture::Protocol::Tcp,
            },
            bytes,
            packets: 1,
        }
    }

    fn runtime(transport: FakeTransport) -> PassiveRuntime<FakeTransport> {
        PassiveRuntime::new(
            transport,
            RuntimeConfig {
                blocked_countries: vec!["CN".to_owned()],
                inventory: InventoryConfig {
                    enabled: true,
                    eol_labels: vec!["Example OS".to_owned()],
                },
                notifications: notify::NotifyConfig {
                    enabled: true,
                    max_attempts: 1,
                    retry_delay_ms: 0,
                    dead_letter_path: None,
                    email: Some(notify::ChannelConfig {
                        endpoint: "https://example.invalid".to_owned(),
                        token_env: None,
                    }),
                    sms: None,
                    ntfy: None,
                    pushover: None,
                },
                ..RuntimeConfig::default()
            },
        )
    }

    #[tokio::test]
    async fn observations_update_state_alert_and_deliver_through_fake() {
        let transport = FakeTransport::default();
        let requests = Arc::clone(&transport.requests);
        let mut runtime = runtime(transport);
        runtime.observe(PassiveObservation::Device(inventory::DeviceObservation {
            mac: "02:00:00:00:00:01".to_owned(),
            dhcp_vendor: Some("Example OS".to_owned()),
            ..Default::default()
        }));
        runtime.observe(PassiveObservation::Flow {
            observation: flow(100),
            destination_country: Some("CN".to_owned()),
            source_country: None,
        });
        runtime.observe(PassiveObservation::Flow {
            observation: flow(500_000),
            destination_country: None,
            source_country: None,
        });
        assert_eq!(runtime.flows()[0].bytes, 500_100);
        assert!(runtime.inventory()[0].end_of_life);
        assert_eq!(runtime.pending_notifications().len(), 2);
        runtime.deliver_notifications().await.unwrap();
        assert_eq!(requests.lock().unwrap().len(), 2);
    }

    #[test]
    fn disruption_observation_is_alerted_and_persisted_as_metadata() {
        let mut runtime = runtime(FakeTransport::default());
        runtime.observe(PassiveObservation::Disruption {
            deauthentication_frames: 6,
            disassociation_frames: 4,
        });
        assert_eq!(runtime.pending_notifications().len(), 1);
        assert_eq!(
            runtime.pending_notifications()[0].rule,
            "wireless-disruption-observation"
        );
    }
}
