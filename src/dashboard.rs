use crate::{PassiveRuntime, RuntimeSummary};
use alert::Alert;
use capture::{CaptureStats, FlowObservation};
use inventory::DeviceFingerprint;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream},
    sync::{Arc, RwLock},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

const HTML: &str = include_str!("../web/dashboard.html");

#[derive(Clone)]
pub struct DashboardState {
    snapshot: Arc<RwLock<DashboardSnapshot>>,
    commands: UnboundedSender<DashboardCommand>,
}

#[derive(Debug)]
pub enum DashboardCommand {
    SendAlert { index: usize },
}

#[derive(Deserialize)]
struct SendAlertRequest {
    index: usize,
}

#[derive(Clone, Debug, Serialize)]
struct DashboardSnapshot {
    status: &'static str,
    started_at: u64,
    last_event_at: Option<u64>,
    capture: CaptureHealth,
    runtime: RuntimeSummary,
    flows: Vec<FlowObservation>,
    flow_details: Vec<FlowDetails>,
    devices: Vec<DeviceFingerprint>,
    alerts: Vec<Alert>,
    pending_notifications: usize,
}

#[derive(Clone, Debug, Serialize)]
struct FlowDetails {
    source: String,
    destination: String,
    source_scope: &'static str,
    destination_scope: &'static str,
    path: &'static str,
    source_country: Option<String>,
    destination_country: Option<String>,
    protocol: capture::Protocol,
    bytes: u64,
    packets: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
struct CaptureHealth {
    received: u64,
    dropped: u64,
    interface_dropped: u64,
}

impl Default for DashboardSnapshot {
    fn default() -> Self {
        Self {
            status: "starting",
            started_at: now(),
            last_event_at: None,
            capture: CaptureHealth::default(),
            runtime: RuntimeSummary::default(),
            flows: Vec::new(),
            flow_details: Vec::new(),
            devices: Vec::new(),
            alerts: Vec::new(),
            pending_notifications: 0,
        }
    }
}

impl DashboardState {
    #[must_use]
    pub fn new() -> (Self, UnboundedReceiver<DashboardCommand>) {
        let (commands, receiver) = tokio::sync::mpsc::unbounded_channel();
        (
            Self {
                snapshot: Arc::new(RwLock::new(DashboardSnapshot::default())),
                commands,
            },
            receiver,
        )
    }

    pub fn mark_running(&self) {
        if let Ok(mut snapshot) = self.snapshot.write() {
            snapshot.status = "running";
        }
    }

    pub fn mark_stopped(&self) {
        if let Ok(mut snapshot) = self.snapshot.write() {
            snapshot.status = "stopped";
        }
    }

    pub fn update_capture(&self, stats: CaptureStats) {
        if let Ok(mut snapshot) = self.snapshot.write() {
            snapshot.capture = CaptureHealth {
                received: stats.received,
                dropped: stats.dropped,
                interface_dropped: stats.interface_dropped,
            };
            snapshot.last_event_at = Some(now());
        }
    }

    pub fn update_runtime<T>(&self, runtime: &PassiveRuntime<T>)
    where
        T: notify::DeliveryTransport + 'static,
    {
        if let Ok(mut snapshot) = self.snapshot.write() {
            snapshot.runtime = runtime.summary();
            snapshot.flows = runtime.flows();
            let countries = runtime.flow_countries();
            snapshot.flow_details = snapshot
                .flows
                .iter()
                .map(|flow| flow_details(flow, &countries))
                .collect();
            snapshot.devices = runtime.inventory();
            snapshot.alerts = runtime.recent_alerts();
            snapshot.pending_notifications = runtime.pending_notifications().len();
            snapshot.last_event_at = Some(now());
        }
    }

    pub fn start_server(&self, bind: &str) -> std::io::Result<()> {
        let listener = TcpListener::bind(bind)?;
        let state = self.clone();
        thread::Builder::new()
            .name("network-monitor-dashboard".to_owned())
            .spawn(move || {
                for stream in listener.incoming().flatten() {
                    let state = state.clone();
                    let _ = thread::Builder::new()
                        .name("network-monitor-dashboard-client".to_owned())
                        .spawn(move || handle_connection(stream, &state));
                }
            })?;
        Ok(())
    }
}

fn flow_details(flow: &FlowObservation, countries: &HashMap<IpAddr, String>) -> FlowDetails {
    let source_scope = address_scope(flow.key.source);
    let destination_scope = address_scope(flow.key.destination);
    let path = match (source_scope, destination_scope) {
        ("LAN", "Internet") => "outbound",
        ("Internet", "LAN") => "inbound",
        ("LAN", "LAN") => "LAN",
        _ => "Internet",
    };
    FlowDetails {
        source: format!("{}:{}", flow.key.source, flow.key.source_port),
        destination: format!("{}:{}", flow.key.destination, flow.key.destination_port),
        source_scope,
        destination_scope,
        path,
        source_country: countries.get(&flow.key.source).cloned(),
        destination_country: countries.get(&flow.key.destination).cloned(),
        protocol: flow.key.protocol,
        bytes: flow.bytes,
        packets: flow.packets,
    }
}

fn address_scope(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(address) if address.is_private() || address.is_loopback() => "LAN",
        IpAddr::V4(address) if address.is_link_local() || address.is_unspecified() => "local",
        IpAddr::V6(address)
            if address.is_unique_local()
                || address.is_loopback()
                || address.is_unicast_link_local() =>
        {
            "LAN"
        }
        IpAddr::V6(address) if address.is_unspecified() => "local",
        _ => "Internet",
    }
}

fn handle_connection(mut stream: TcpStream, state: &DashboardState) {
    let Ok(peer) = stream.peer_addr() else {
        return;
    };
    if peer.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return;
    }
    let mut request = [0_u8; 4096];
    let Ok(size) = stream.read(&mut request) else {
        return;
    };
    let request = String::from_utf8_lossy(&request[..size]);
    let mut request_lines = request.lines();
    let request_line = request_lines.next().unwrap_or_default();
    let method = request_line.split_whitespace().next().unwrap_or_default();
    let path = request_line
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let body = request.split("\r\n\r\n").nth(1).unwrap_or_default();

    let (status, content_type, body) = match (method, path) {
        ("GET", "/") => ("200 OK", "text/html; charset=utf-8", HTML.to_owned()),
        ("GET", "/api/status") => match state.snapshot.read() {
            Ok(snapshot) => match serde_json::to_string(&*snapshot) {
                Ok(body) => ("200 OK", "application/json; charset=utf-8", body),
                Err(_) => (
                    "500 Internal Server Error",
                    "text/plain; charset=utf-8",
                    "serialization error".to_owned(),
                ),
            },
            Err(_) => (
                "500 Internal Server Error",
                "text/plain; charset=utf-8",
                "dashboard unavailable".to_owned(),
            ),
        },
        ("POST", "/api/alerts/send") => match parse_alert_index(body).and_then(|index| {
            state
                .commands
                .send(DashboardCommand::SendAlert { index })
                .ok()
                .map(|()| index)
        }) {
            Some(index) => (
                "202 Accepted",
                "application/json; charset=utf-8",
                format!(r#"{{"accepted":true,"index":{index}}}"#),
            ),
            None => (
                "400 Bad Request",
                "application/json; charset=utf-8",
                r#"{"accepted":false,"error":"invalid alert index"}"#.to_owned(),
            ),
        },
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found".to_owned(),
        ),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
}

fn parse_alert_index(body: &str) -> Option<usize> {
    serde_json::from_str::<SendAlertRequest>(body)
        .ok()
        .map(|request| request.index)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn classifies_lan_and_internet_addresses() {
        assert_eq!(
            address_scope("192.168.1.10".parse::<IpAddr>().unwrap()),
            "LAN"
        );
        assert_eq!(
            address_scope("2001:db8::10".parse::<IpAddr>().unwrap()),
            "Internet"
        );
    }

    #[test]
    fn labels_outbound_flow_and_country() {
        let flow = FlowObservation {
            key: capture::FlowKey {
                source: "192.168.1.10".parse().unwrap(),
                destination: "203.0.113.20".parse().unwrap(),
                source_port: 54321,
                destination_port: 443,
                protocol: capture::Protocol::Tcp,
            },
            bytes: 10,
            packets: 1,
        };
        let countries = HashMap::from([("203.0.113.20".parse().unwrap(), "CA".to_owned())]);
        let details = flow_details(&flow, &countries);
        assert_eq!(details.path, "outbound");
        assert_eq!(details.source_scope, "LAN");
        assert_eq!(details.destination_scope, "Internet");
        assert_eq!(details.destination_country.as_deref(), Some("CA"));
    }

    #[test]
    fn adversarial_alert_requests_are_rejected() {
        assert_eq!(parse_alert_index(r#"{"index":3}"#), Some(3));
        assert_eq!(parse_alert_index(r#"{"index":"3"}"#), None);
        assert_eq!(parse_alert_index(r#"{"index":-1}"#), None);
        assert_eq!(parse_alert_index(r#"{"index":18446744073709551616}"#), None);
        assert_eq!(
            parse_alert_index(r#"{"index":0,"command":"rm -rf /"}"#),
            Some(0)
        );
        assert_eq!(parse_alert_index("not json"), None);
    }

    #[test]
    fn dashboard_html_escapes_alert_values_in_the_browser() {
        assert!(HTML.contains("replace(/[&<>\"']/g"));
    }
}
