use alert::Alert;
use inventory::DeviceObservation;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::mpsc,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

pub const SCHEMA_VERSION: i64 = 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RetentionPolicy {
    #[serde(default = "default_alert_days")]
    pub alert_days: u64,
    #[serde(default = "default_device_days")]
    pub device_days: u64,
    #[serde(default = "default_flow_days")]
    pub flow_days: u64,
    #[serde(default = "default_notification_days")]
    pub notification_days: u64,
    #[serde(default = "default_flow_summary_capacity")]
    pub flow_summary_capacity: usize,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            alert_days: default_alert_days(),
            device_days: default_device_days(),
            flow_days: default_flow_days(),
            notification_days: default_notification_days(),
            flow_summary_capacity: default_flow_summary_capacity(),
        }
    }
}

fn default_alert_days() -> u64 {
    30
}
fn default_device_days() -> u64 {
    90
}
fn default_flow_days() -> u64 {
    7
}
fn default_notification_days() -> u64 {
    30
}
fn default_flow_summary_capacity() -> usize {
    10_000
}

#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub path: PathBuf,
    pub retention: RetentionPolicy,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("could not open local store: {0}")]
    Open(#[source] rusqlite::Error),
    #[error("local store worker stopped")]
    WorkerStopped,
    #[error("local store query failed: {0}")]
    Query(#[source] rusqlite::Error),
    #[error("local store serialization failed: {0}")]
    Serialization(#[source] serde_json::Error),
}

#[derive(Clone, Debug)]
pub struct PersistenceHandle {
    sender: mpsc::Sender<Command>,
}

enum Command {
    Alert(Alert, i64),
    Device(DeviceObservation, i64),
    Flow(capture::FlowObservation, i64),
    Notification(Alert, i64),
    DeadLetter(notify::DeadLetter, i64),
    Retain(i64),
    Flush(mpsc::Sender<()>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportKind {
    Alerts,
    Devices,
    Flows,
    Notifications,
    DeadLetters,
}

impl PersistenceHandle {
    pub fn open(config: StoreConfig) -> Result<Self, StoreError> {
        let connection = Connection::open(&config.path).map_err(StoreError::Open)?;
        migrate(&connection).map_err(StoreError::Open)?;
        let (sender, receiver) = mpsc::channel();
        thread::Builder::new()
            .name("network-monitor-store".to_owned())
            .spawn(move || {
                let Ok(connection) = Connection::open(config.path) else {
                    return;
                };
                if migrate(&connection).is_err() {
                    return;
                }
                while let Ok(command) = receiver.recv() {
                    let result = match command {
                        Command::Alert(alert, observed_at) => {
                            insert_alert(&connection, &alert, observed_at)
                        }
                        Command::Device(device, observed_at) => {
                            insert_device(&connection, &device, observed_at)
                        }
                        Command::Flow(flow, observed_at) => {
                            insert_flow(&connection, &flow, observed_at).and_then(|()| {
                                trim_flows(&connection, config.retention.flow_summary_capacity)
                            })
                        }
                        Command::Notification(alert, observed_at) => {
                            insert_notification(&connection, &alert, observed_at)
                        }
                        Command::DeadLetter(dead_letter, observed_at) => {
                            insert_dead_letter(&connection, &dead_letter, observed_at)
                        }
                        Command::Retain(now) => retain(&connection, &config.retention, now),
                        Command::Flush(done) => {
                            let _ = done.send(());
                            Ok(())
                        }
                    };
                    if let Err(error) = result {
                        tracing::warn!(%error, "local store write failed");
                    }
                }
            })
            .map_err(|_| StoreError::WorkerStopped)?;
        Ok(Self { sender })
    }

    pub fn record_alert(&self, alert: Alert) {
        self.send(Command::Alert(alert, now()));
    }
    pub fn record_device(&self, device: DeviceObservation) {
        self.send(Command::Device(device, now()));
    }
    pub fn record_flow(&self, flow: capture::FlowObservation) {
        self.send(Command::Flow(flow, now()));
    }
    pub fn record_notification(&self, alert: Alert) {
        self.send(Command::Notification(alert, now()));
    }
    pub fn record_dead_letter(&self, dead_letter: notify::DeadLetter) {
        self.send(Command::DeadLetter(dead_letter, now()));
    }
    pub fn retain(&self) {
        self.send(Command::Retain(now()));
    }

    pub fn flush(&self) -> Result<(), StoreError> {
        let (done, received) = mpsc::channel();
        self.sender
            .send(Command::Flush(done))
            .map_err(|_| StoreError::WorkerStopped)?;
        received.recv().map_err(|_| StoreError::WorkerStopped)
    }

    fn send(&self, command: Command) {
        if self.sender.send(command).is_err() {
            tracing::warn!("local store worker is unavailable");
        }
    }
}

pub fn export_json(path: &Path, kind: ExportKind) -> Result<Vec<serde_json::Value>, StoreError> {
    let connection = Connection::open(path).map_err(StoreError::Query)?;
    migrate(&connection).map_err(StoreError::Query)?;
    let sql = match kind {
        ExportKind::Alerts => {
            "SELECT observed_at, severity, rule, evidence FROM alert_events ORDER BY observed_at, id"
        }
        ExportKind::Devices => {
            "SELECT mac, dhcp_vendor, mdns_name, ttl, tcp_signature, observed_at FROM devices ORDER BY mac"
        }
        ExportKind::Flows => {
            "SELECT source, destination, source_port, destination_port, protocol, bytes, packets, last_seen FROM flow_summaries ORDER BY last_seen, source"
        }
        ExportKind::Notifications => {
            "SELECT observed_at, status, rule, evidence FROM notification_state ORDER BY observed_at, id"
        }
        ExportKind::DeadLetters => {
            "SELECT observed_at, channel, attempts, rule, evidence, error FROM dead_letters ORDER BY observed_at, id"
        }
    };
    let mut statement = connection.prepare(sql).map_err(StoreError::Query)?;
    let columns = statement
        .column_names()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let rows = statement
        .query_map([], |row| {
            let mut object = serde_json::Map::new();
            for (index, name) in columns.iter().enumerate() {
                let value: rusqlite::types::Value = row.get(index)?;
                object.insert(name.clone(), sqlite_value(value));
            }
            Ok(serde_json::Value::Object(object))
        })
        .map_err(StoreError::Query)?;
    rows.collect::<Result<_, _>>().map_err(StoreError::Query)
}

fn sqlite_value(value: rusqlite::types::Value) -> serde_json::Value {
    match value {
        rusqlite::types::Value::Null => serde_json::Value::Null,
        rusqlite::types::Value::Integer(value) => value.into(),
        rusqlite::types::Value::Real(value) => value.into(),
        rusqlite::types::Value::Text(value) => value.into(),
        rusqlite::types::Value::Blob(_) => serde_json::Value::Null,
    }
}

fn migrate(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);",
    )?;
    let version: i64 = connection
        .query_row(
            "SELECT value FROM schema_meta WHERE key='version'",
            [],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(0);
    if version < 1 {
        connection.execute_batch(
            "CREATE TABLE alert_events (id INTEGER PRIMARY KEY, observed_at INTEGER NOT NULL, severity TEXT NOT NULL, rule TEXT NOT NULL, evidence TEXT NOT NULL);
             CREATE INDEX alert_events_recent ON alert_events(observed_at DESC);
             CREATE TABLE devices (mac TEXT PRIMARY KEY, dhcp_vendor TEXT, mdns_name TEXT, ttl INTEGER, tcp_signature TEXT, observed_at INTEGER NOT NULL);
             CREATE INDEX devices_recent ON devices(observed_at DESC);
             CREATE TABLE flow_summaries (source TEXT NOT NULL, destination TEXT NOT NULL, source_port INTEGER NOT NULL, destination_port INTEGER NOT NULL, protocol TEXT NOT NULL, bytes INTEGER NOT NULL, packets INTEGER NOT NULL, last_seen INTEGER NOT NULL, PRIMARY KEY(source, destination, source_port, destination_port, protocol));
             CREATE INDEX flow_summaries_recent ON flow_summaries(last_seen DESC);
             CREATE TABLE notification_state (id INTEGER PRIMARY KEY, observed_at INTEGER NOT NULL, status TEXT NOT NULL, rule TEXT NOT NULL, evidence TEXT NOT NULL);
             CREATE INDEX notification_recent ON notification_state(observed_at DESC);
             CREATE TABLE dead_letters (id INTEGER PRIMARY KEY, observed_at INTEGER NOT NULL, channel TEXT NOT NULL, attempts INTEGER NOT NULL, rule TEXT NOT NULL, evidence TEXT NOT NULL, error TEXT NOT NULL);
             CREATE INDEX dead_letters_recent ON dead_letters(observed_at DESC);
             INSERT INTO schema_meta(key, value) VALUES ('version', 1);",
        )?;
    }
    Ok(())
}

fn insert_alert(connection: &Connection, alert: &Alert, observed_at: i64) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO alert_events(observed_at, severity, rule, evidence) VALUES (?1, ?2, ?3, ?4)",
        params![
            observed_at,
            format!("{:?}", alert.severity),
            alert.rule,
            alert.evidence
        ],
    )?;
    Ok(())
}

fn insert_device(
    connection: &Connection,
    device: &DeviceObservation,
    observed_at: i64,
) -> rusqlite::Result<()> {
    connection.execute("INSERT INTO devices(mac, dhcp_vendor, mdns_name, ttl, tcp_signature, observed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(mac) DO UPDATE SET dhcp_vendor=COALESCE(excluded.dhcp_vendor, devices.dhcp_vendor), mdns_name=COALESCE(excluded.mdns_name, devices.mdns_name), ttl=COALESCE(excluded.ttl, devices.ttl), tcp_signature=COALESCE(excluded.tcp_signature, devices.tcp_signature), observed_at=excluded.observed_at", params![device.mac, device.dhcp_vendor, device.mdns_name, device.ttl, device.tcp_signature, observed_at])?;
    Ok(())
}

fn insert_flow(
    connection: &Connection,
    flow: &capture::FlowObservation,
    observed_at: i64,
) -> rusqlite::Result<()> {
    let protocol = format!("{:?}", flow.key.protocol);
    connection.execute("INSERT INTO flow_summaries(source, destination, source_port, destination_port, protocol, bytes, packets, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(source, destination, source_port, destination_port, protocol) DO UPDATE SET bytes=flow_summaries.bytes + excluded.bytes, packets=flow_summaries.packets + excluded.packets, last_seen=excluded.last_seen", params![flow.key.source.to_string(), flow.key.destination.to_string(), flow.key.source_port, flow.key.destination_port, protocol, flow.bytes, flow.packets, observed_at])?;
    Ok(())
}

fn trim_flows(connection: &Connection, capacity: usize) -> rusqlite::Result<()> {
    let capacity = i64::try_from(capacity).unwrap_or(i64::MAX);
    connection.execute(
        "DELETE FROM flow_summaries WHERE rowid NOT IN (SELECT rowid FROM flow_summaries ORDER BY last_seen DESC, rowid DESC LIMIT ?1)",
        [capacity],
    )?;
    Ok(())
}

fn insert_notification(
    connection: &Connection,
    alert: &Alert,
    observed_at: i64,
) -> rusqlite::Result<()> {
    connection.execute("INSERT INTO notification_state(observed_at, status, rule, evidence) VALUES (?1, 'pending', ?2, ?3)", params![observed_at, alert.rule, alert.evidence])?;
    Ok(())
}

fn insert_dead_letter(
    connection: &Connection,
    dead_letter: &notify::DeadLetter,
    observed_at: i64,
) -> rusqlite::Result<()> {
    connection.execute("INSERT INTO dead_letters(observed_at, channel, attempts, rule, evidence, error) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![observed_at, format!("{:?}", dead_letter.channel), dead_letter.attempts, dead_letter.alert.rule, dead_letter.alert.evidence, dead_letter.error])?;
    Ok(())
}

fn retain(connection: &Connection, policy: &RetentionPolicy, now: i64) -> rusqlite::Result<()> {
    for (table, days) in [
        ("alert_events", policy.alert_days),
        ("devices", policy.device_days),
        ("flow_summaries", policy.flow_days),
        ("notification_state", policy.notification_days),
        ("dead_letters", policy.notification_days),
    ] {
        let cutoff =
            now.saturating_sub(i64::try_from(days.saturating_mul(86_400)).unwrap_or(i64::MAX));
        connection.execute(
            &format!(
                "DELETE FROM {table} WHERE {} < ?1",
                if table == "flow_summaries" {
                    "last_seen"
                } else {
                    "observed_at"
                }
            ),
            [cutoff],
        )?;
    }
    Ok(())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .try_into()
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn migrations_are_versioned_and_export_has_no_payloads() {
        let path = PathBuf::from("target/persistence-migration-test.sqlite");
        let _ = fs::remove_file(&path);
        let store = PersistenceHandle::open(StoreConfig {
            path: path.clone(),
            retention: RetentionPolicy::default(),
        })
        .unwrap();
        store.record_alert(Alert {
            severity: alert::Severity::Warning,
            rule: "test".into(),
            evidence: "metadata".into(),
        });
        store.retain();
        store.flush().unwrap();
        let rows = export_json(&path, ExportKind::Alerts).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].get("payload").is_none());
        let connection = Connection::open(&path).unwrap();
        assert_eq!(
            connection
                .query_row(
                    "SELECT value FROM schema_meta WHERE key='version'",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            SCHEMA_VERSION
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn retention_removes_only_records_before_each_cutoff() {
        let connection = Connection::open_in_memory().unwrap();
        migrate(&connection).unwrap();
        insert_alert(
            &connection,
            &Alert {
                severity: alert::Severity::Info,
                rule: "old".into(),
                evidence: "old".into(),
            },
            1,
        )
        .unwrap();
        insert_alert(
            &connection,
            &Alert {
                severity: alert::Severity::Info,
                rule: "new".into(),
                evidence: "new".into(),
            },
            101,
        )
        .unwrap();
        retain(
            &connection,
            &RetentionPolicy {
                alert_days: 0,
                ..RetentionPolicy::default()
            },
            100,
        )
        .unwrap();
        assert_eq!(
            connection
                .query_row("SELECT COUNT(*) FROM alert_events", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn flow_summaries_are_bounded_by_capacity() {
        let connection = Connection::open_in_memory().unwrap();
        migrate(&connection).unwrap();
        for (source, seen) in [("192.0.2.1", 1), ("192.0.2.2", 2), ("192.0.2.3", 3)] {
            let flow = capture::FlowObservation {
                key: capture::FlowKey {
                    source: source.parse().unwrap(),
                    destination: "198.51.100.1".parse().unwrap(),
                    source_port: 1,
                    destination_port: 2,
                    protocol: capture::Protocol::Tcp,
                },
                bytes: 1,
                packets: 1,
            };
            insert_flow(&connection, &flow, seen).unwrap();
        }
        trim_flows(&connection, 2).unwrap();
        assert_eq!(
            connection
                .query_row("SELECT COUNT(*) FROM flow_summaries", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }
}
