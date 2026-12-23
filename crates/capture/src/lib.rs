use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use thiserror::Error;

const MAX_METADATA_TEXT: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WirelessFrameKind {
    Deauthentication,
    Disassociation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WirelessDisruption {
    pub deauthentication_frames: u64,
    pub disassociation_frames: u64,
}

impl WirelessDisruption {
    fn for_kind(kind: WirelessFrameKind) -> Self {
        match kind {
            WirelessFrameKind::Deauthentication => Self {
                deauthentication_frames: 1,
                disassociation_frames: 0,
            },
            WirelessFrameKind::Disassociation => Self {
                deauthentication_frames: 0,
                disassociation_frames: 1,
            },
        }
    }

    fn add_assign(&mut self, other: Self) {
        self.deauthentication_frames = self
            .deauthentication_frames
            .saturating_add(other.deauthentication_frames);
        self.disassociation_frames = self
            .disassociation_frames
            .saturating_add(other.disassociation_frames);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WirelessDetectorConfig {
    pub window: Duration,
    pub threshold: u64,
}

#[derive(Debug)]
pub struct WirelessDisruptionDetector {
    config: WirelessDetectorConfig,
    events: std::collections::VecDeque<(Instant, WirelessFrameKind)>,
    alerted: bool,
}

impl WirelessDisruptionDetector {
    #[must_use]
    pub fn new(config: WirelessDetectorConfig) -> Self {
        Self {
            config,
            events: std::collections::VecDeque::new(),
            alerted: false,
        }
    }

    pub fn observe_at(
        &mut self,
        kind: WirelessFrameKind,
        observed_at: Instant,
    ) -> Option<WirelessDisruption> {
        self.events.push_back((observed_at, kind));
        let cutoff = observed_at
            .checked_sub(self.config.window)
            .unwrap_or(observed_at);
        while self
            .events
            .front()
            .is_some_and(|(timestamp, _)| *timestamp < cutoff)
        {
            self.events.pop_front();
        }
        let mut disruption = WirelessDisruption {
            deauthentication_frames: 0,
            disassociation_frames: 0,
        };
        for (_, event) in &self.events {
            disruption.add_assign(WirelessDisruption::for_kind(*event));
        }
        let total = disruption
            .deauthentication_frames
            .saturating_add(disruption.disassociation_frames);
        if total >= self.config.threshold {
            if self.alerted {
                None
            } else {
                self.alerted = true;
                Some(disruption)
            }
        } else {
            self.alerted = false;
            None
        }
    }
}

#[must_use]
pub fn parse_wireless_frame(frame: &[u8]) -> Option<WirelessFrameKind> {
    let header_len = usize::from(u16::from_le_bytes([*frame.get(2)?, *frame.get(3)?]));
    if header_len < 8 || frame.len() < header_len + 24 {
        return None;
    }
    let control = u16::from_le_bytes([frame[header_len], frame[header_len + 1]]);
    if control & 0x000c != 0 {
        return None;
    }
    match (control >> 4) & 0x0f {
        0x0a => Some(WirelessFrameKind::Disassociation),
        0x0c => Some(WirelessFrameKind::Deauthentication),
        _ => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub protocol: Protocol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Other(u8),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowObservation {
    pub key: FlowKey,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PacketObservation {
    pub flow: Option<FlowObservation>,
    pub device: Option<inventory::DeviceObservation>,
}

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("could not enumerate capture interfaces: {0}")]
    List(#[source] pcap::Error),
    #[error("no capture interface was found for `auto`")]
    NoDefaultInterface,
    #[error("capture interface `{0}` was not found")]
    InterfaceNotFound(String),
    #[error("could not open capture interface `{interface}`: {source}")]
    Open {
        interface: String,
        #[source]
        source: pcap::Error,
    },
    #[error("capture failed on `{interface}`: {source}")]
    Read {
        interface: String,
        #[source]
        source: pcap::Error,
    },
    #[error("invalid capture filter on `{interface}`: {source}")]
    Filter {
        interface: String,
        #[source]
        source: pcap::Error,
    },
    #[error("wireless capture is only supported on Linux")]
    WirelessUnsupportedPlatform,
    #[error("wireless interface `{0}` must already be in monitor mode")]
    WirelessMonitorModeRequired(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureConfig {
    pub filter: Option<String>,
    pub stats_interval: Duration,
}
impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            filter: None,
            stats_interval: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureStats {
    pub received: u64,
    pub dropped: u64,
    pub interface_dropped: u64,
}

/// Captures management frames from an administrator-provisioned monitor-mode
/// interface without retaining frame payloads.
///
/// # Errors
///
/// Returns an error when the interface cannot be opened, is not using a
/// radiotap link type, or libpcap reports a read/filter failure.
pub fn sniff_wireless<F>(
    interface: &str,
    stop: &AtomicBool,
    config: &CaptureConfig,
    mut on_frame: F,
) -> Result<(), CaptureError>
where
    F: FnMut(WirelessFrameKind) -> bool,
{
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (interface, stop, config, on_frame);
        return Err(CaptureError::WirelessUnsupportedPlatform);
    }
    #[cfg(target_os = "linux")]
    {
        let device = resolve_device(interface)?;
        let name = device.name.clone();
        let mut capture = pcap::Capture::from_device(device)
            .map_err(|source| CaptureError::Open {
                interface: name.clone(),
                source,
            })?
            .promisc(false)
            .snaplen(256)
            .timeout(500)
            .open()
            .map_err(|source| CaptureError::Open {
                interface: name.clone(),
                source,
            })?;
        if capture.get_datalink() != pcap::Linktype(127) {
            return Err(CaptureError::WirelessMonitorModeRequired(name));
        }
        if let Some(filter) = config.filter.as_deref() {
            capture
                .filter(filter, true)
                .map_err(|source| CaptureError::Filter {
                    interface: name.clone(),
                    source,
                })?;
        }
        while !stop.load(Ordering::Relaxed) {
            match capture.next_packet() {
                Ok(packet) => {
                    if let Some(kind) = parse_wireless_frame(packet.data)
                        && !on_frame(kind)
                    {
                        break;
                    }
                }
                Err(pcap::Error::TimeoutExpired) => {}
                Err(source) => {
                    return Err(CaptureError::Read {
                        interface: name,
                        source,
                    });
                }
            }
        }
        Ok(())
    }
}

#[must_use]
pub fn parse_ethernet_frame(frame: &[u8]) -> Option<FlowObservation> {
    parse_packet(frame).flow
}

#[must_use]
pub fn parse_packet(frame: &[u8]) -> PacketObservation {
    let (ether_type, offset) = match ethernet_payload(frame) {
        Some(v) => v,
        None => return PacketObservation::default(),
    };
    let mac = format_mac(frame.get(0..6).unwrap_or_default());
    match ether_type {
        0x0800 => parse_ipv4_packet(frame, offset, &mac),
        0x86dd => PacketObservation {
            flow: parse_ipv6(frame, offset),
            device: None,
        },
        _ => PacketObservation::default(),
    }
}

pub fn sniff<F>(interface: &str, stop: &AtomicBool, on_observation: F) -> Result<(), CaptureError>
where
    F: FnMut(FlowObservation) -> bool,
{
    sniff_with_config(
        interface,
        stop,
        &CaptureConfig::default(),
        on_observation,
        |_| {},
    )
}

pub fn sniff_with_config<F, S>(
    interface: &str,
    stop: &AtomicBool,
    config: &CaptureConfig,
    mut on_observation: F,
    on_stats: S,
) -> Result<(), CaptureError>
where
    F: FnMut(FlowObservation) -> bool,
    S: FnMut(CaptureStats),
{
    sniff_with_config_metadata(
        interface,
        stop,
        config,
        |packet| packet.flow.is_none() || packet.flow.is_some_and(&mut on_observation),
        on_stats,
    )
}

pub fn sniff_with_config_metadata<F, S>(
    interface: &str,
    stop: &AtomicBool,
    config: &CaptureConfig,
    mut on_observation: F,
    mut on_stats: S,
) -> Result<(), CaptureError>
where
    F: FnMut(PacketObservation) -> bool,
    S: FnMut(CaptureStats),
{
    let device = resolve_device(interface)?;
    let name = device.name.clone();
    let mut capture = pcap::Capture::from_device(device)
        .map_err(|source| CaptureError::Open {
            interface: name.clone(),
            source,
        })?
        .promisc(false)
        .snaplen(65_535)
        .timeout(500)
        .open()
        .map_err(|source| CaptureError::Open {
            interface: name.clone(),
            source,
        })?;
    if let Some(filter) = config.filter.as_deref() {
        capture
            .filter(filter, true)
            .map_err(|source| CaptureError::Filter {
                interface: name.clone(),
                source,
            })?;
    }
    let mut last_stats = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match capture.next_packet() {
            Ok(packet) => {
                if !on_observation(parse_packet(packet.data)) {
                    break;
                }
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(source) => {
                return Err(CaptureError::Read {
                    interface: name,
                    source,
                });
            }
        }
        if last_stats.elapsed() >= config.stats_interval {
            if let Ok(stats) = capture.stats() {
                on_stats(CaptureStats {
                    received: u64::from(stats.received),
                    dropped: u64::from(stats.dropped),
                    interface_dropped: u64::from(stats.if_dropped),
                });
            }
            last_stats = Instant::now();
        }
    }
    if let Ok(stats) = capture.stats() {
        on_stats(CaptureStats {
            received: u64::from(stats.received),
            dropped: u64::from(stats.dropped),
            interface_dropped: u64::from(stats.if_dropped),
        });
    }
    Ok(())
}

fn resolve_device(interface: &str) -> Result<pcap::Device, CaptureError> {
    if interface != "auto" {
        return pcap::Device::list()
            .map_err(CaptureError::List)?
            .into_iter()
            .find(|d| d.name == interface)
            .ok_or_else(|| CaptureError::InterfaceNotFound(interface.to_owned()));
    }
    pcap::Device::lookup()
        .map_err(CaptureError::List)?
        .ok_or(CaptureError::NoDefaultInterface)
}
fn ethernet_payload(frame: &[u8]) -> Option<(u16, usize)> {
    if frame.len() < 14 {
        return None;
    }
    let mut kind = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14;
    for _ in 0..2 {
        if !matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        if frame.len() < offset + 4 {
            return None;
        }
        kind = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
    }
    Some((kind, offset))
}
fn parse_ipv4_packet(frame: &[u8], offset: usize, mac: &str) -> PacketObservation {
    let Some(h) = frame.get(offset..) else {
        return PacketObservation::default();
    };
    if h.len() < 20 || h[0] >> 4 != 4 {
        return PacketObservation::default();
    }
    let hl = usize::from(h[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([h[2], h[3]]));
    if hl < 20
        || total < hl
        || frame.len() < offset + total
        || u16::from_be_bytes([h[6], h[7]]) & 0x1fff != 0
    {
        return PacketObservation::default();
    }
    let src = IpAddr::V4(Ipv4Addr::new(h[12], h[13], h[14], h[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(h[16], h[17], h[18], h[19]));
    let at = offset + hl;
    let device = if valid_mac(mac) {
        match h[9] {
            6 => tcp_signal(frame, at, total - hl, h[8], mac),
            17 => dhcp_mdns(frame, at, total - hl, mac).or_else(|| {
                Some(inventory::DeviceObservation {
                    mac: mac.to_owned(),
                    ttl: Some(h[8]),
                    ..Default::default()
                })
            }),
            _ => None,
        }
    } else {
        None
    };
    let flow = match h[9] {
        6 => ports(frame, at, src, dst, Protocol::Tcp),
        17 => ports(frame, at, src, dst, Protocol::Udp),
        _ => None,
    };
    PacketObservation { flow, device }
}
fn parse_ipv6(frame: &[u8], offset: usize) -> Option<FlowObservation> {
    let h = frame.get(offset..)?;
    if h.len() < 40 || h[0] >> 4 != 6 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
    if frame.len() < offset + 40 + len {
        return None;
    }
    let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&h[8..24]).ok()?));
    let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&h[24..40]).ok()?));
    let mut next = h[6];
    let mut transport = offset + 40;
    let end = offset + 40 + len;
    for _ in 0..8 {
        match next {
            6 => return ports(frame, transport, src, dst, Protocol::Tcp),
            17 => return ports(frame, transport, src, dst, Protocol::Udp),
            0 | 43 | 60 => {
                if transport + 2 > end {
                    return None;
                }
                next = frame[transport];
                transport += (usize::from(frame[transport + 1]) + 1) * 8;
                if transport > end {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}
fn ports(
    frame: &[u8],
    at: usize,
    src: IpAddr,
    dst: IpAddr,
    p: Protocol,
) -> Option<FlowObservation> {
    let x = frame.get(at..at + 4)?;
    Some(FlowObservation {
        key: FlowKey {
            source: src,
            destination: dst,
            source_port: u16::from_be_bytes([x[0], x[1]]),
            destination_port: u16::from_be_bytes([x[2], x[3]]),
            protocol: p,
        },
        bytes: frame.len() as u64,
        packets: 1,
    })
}
fn tcp_signal(
    frame: &[u8],
    at: usize,
    len: usize,
    ttl: u8,
    mac: &str,
) -> Option<inventory::DeviceObservation> {
    let t = frame.get(at..at + 20)?;
    let hl = usize::from(t[12] >> 4) * 4;
    if hl < 20 || hl > len {
        return None;
    }
    let win = u16::from_be_bytes([t[14], t[15]]);
    let flags = u16::from_be_bytes([t[12] & 1, t[13]]);
    Some(inventory::DeviceObservation {
        mac: mac.to_owned(),
        ttl: Some(ttl),
        tcp_signature: Some(format!("w{win};f{flags:04x};o{}", hl - 20)),
        ..Default::default()
    })
}
fn dhcp_mdns(
    frame: &[u8],
    at: usize,
    len: usize,
    mac: &str,
) -> Option<inventory::DeviceObservation> {
    let u = frame.get(at..at + 8)?;
    let sp = u16::from_be_bytes([u[0], u[1]]);
    let dp = u16::from_be_bytes([u[2], u[3]]);
    let p = frame.get(at + 8..at + len)?;
    if (sp == 67 || sp == 68) && p.len() >= 240 {
        let o = &p[240..];
        let mut i = 0;
        while i < o.len() {
            let k = o[i];
            i += 1;
            if k == 255 {
                break;
            }
            if k == 0 {
                continue;
            }
            let n = usize::from(*o.get(i)?);
            i += 1;
            let v = o.get(i..i + n)?;
            i += n;
            if k == 60 {
                return Some(inventory::DeviceObservation {
                    mac: mac.to_owned(),
                    dhcp_vendor: Some(bounded(v)?),
                    ..Default::default()
                });
            }
        }
    }
    if sp == 5353 || dp == 5353 {
        return Some(inventory::DeviceObservation {
            mac: mac.to_owned(),
            mdns_name: Some(dns_name(p, 12)?),
            ..Default::default()
        });
    }
    None
}
fn dns_name(p: &[u8], mut o: usize) -> Option<String> {
    let mut labels = Vec::new();
    for _ in 0..16 {
        let n = usize::from(*p.get(o)?);
        o += 1;
        if n == 0 {
            break;
        }
        if n > 63 || n & 0xc0 != 0 {
            return None;
        }
        let l = p.get(o..o + n)?;
        if !l.iter().all(|b| b.is_ascii_graphic() && *b != b'.') {
            return None;
        }
        labels.push(std::str::from_utf8(l).ok()?);
        o += n
    }
    let s = labels.join(".");
    (!s.is_empty() && s.len() <= MAX_METADATA_TEXT).then_some(s)
}
fn bounded(v: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(v).ok()?.trim();
    (!s.is_empty() && s.len() <= MAX_METADATA_TEXT).then(|| s.to_owned())
}
fn format_mac(v: &[u8]) -> String {
    v.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
fn valid_mac(s: &str) -> bool {
    s.len() == 17 && s != "00:00:00:00:00:00" && !s.starts_with("01:00:5e")
}

#[derive(Debug, Default)]
pub struct FlowTracker {
    flows: HashMap<FlowKey, FlowObservation>,
    order: std::collections::VecDeque<FlowKey>,
    capacity: usize,
}
impl FlowTracker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_capacity(c: usize) -> Self {
        Self {
            flows: HashMap::new(),
            order: Default::default(),
            capacity: c.max(1),
        }
    }
    pub fn observe(&mut self, key: FlowKey, bytes: u64) {
        if !self.flows.contains_key(&key) {
            if self.flows.len() >= self.capacity
                && let Some(k) = self.order.pop_front()
            {
                self.flows.remove(&k);
            }
            self.order.push_back(key.clone())
        }
        let f = self.flows.entry(key.clone()).or_insert(FlowObservation {
            key,
            bytes: 0,
            packets: 0,
        });
        f.bytes = f.bytes.saturating_add(bytes);
        f.packets = f.packets.saturating_add(1)
    }
    pub fn snapshot(&self) -> Vec<FlowObservation> {
        self.flows.values().cloned().collect()
    }
}
#[derive(Debug, Default)]
pub struct RollingWindow {
    observations: Vec<FlowObservation>,
    capacity: usize,
}
impl RollingWindow {
    pub fn new(c: usize) -> Self {
        Self {
            observations: Vec::new(),
            capacity: c,
        }
    }
    pub fn push(&mut self, o: FlowObservation) {
        if self.capacity == 0 {
            return;
        }
        if self.observations.len() == self.capacity {
            self.observations.remove(0);
        }
        self.observations.push(o)
    }
    pub fn observations(&self) -> &[FlowObservation] {
        &self.observations
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ipv4_udp(payload: &[u8], source_port: u16, destination_port: u16) -> Vec<u8> {
        let mut frame = vec![0; 14 + 20 + 8 + payload.len()];
        frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18]
            .copy_from_slice(&(u16::try_from(20 + 8 + payload.len()).unwrap()).to_be_bytes());
        frame[22] = 64;
        frame[23] = 17;
        frame[26..30].copy_from_slice(&[192, 0, 2, 10]);
        frame[30..34].copy_from_slice(&[192, 0, 2, 1]);
        frame[34..36].copy_from_slice(&source_port.to_be_bytes());
        frame[36..38].copy_from_slice(&destination_port.to_be_bytes());
        frame[38..40].copy_from_slice(&(u16::try_from(8 + payload.len()).unwrap()).to_be_bytes());
        frame[42..].copy_from_slice(payload);
        frame
    }

    #[test]
    fn decodes_bounded_dhcp_vendor_and_mac() {
        let mut payload = vec![0; 240];
        payload.extend_from_slice(&[60, 10]);
        payload.extend_from_slice(b"Example OS");
        payload.push(255);
        let packet = parse_packet(&ipv4_udp(&payload, 68, 67));
        let device = packet.device.unwrap();
        assert_eq!(device.mac, "02:00:00:00:00:01");
        assert_eq!(device.dhcp_vendor.as_deref(), Some("Example OS"));
    }

    #[test]
    fn decodes_mdns_question_name_without_payload_storage() {
        let mut payload = vec![0; 12];
        payload.extend_from_slice(&[6]);
        payload.extend_from_slice(b"laptop");
        payload.extend_from_slice(&[5]);
        payload.extend_from_slice(b"local");
        payload.extend_from_slice(&[0, 0, 1, 0, 1]);
        let packet = parse_packet(&ipv4_udp(&payload, 5353, 5353));
        assert_eq!(
            packet.device.unwrap().mdns_name.as_deref(),
            Some("laptop.local")
        );
    }

    #[test]
    fn attaches_ttl_and_tcp_signal_to_source_mac() {
        let mut frame = vec![0; 14 + 20 + 20];
        frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&40_u16.to_be_bytes());
        frame[22] = 63;
        frame[23] = 6;
        frame[26..30].copy_from_slice(&[192, 0, 2, 10]);
        frame[30..34].copy_from_slice(&[198, 51, 100, 2]);
        frame[34..36].copy_from_slice(&1234_u16.to_be_bytes());
        frame[36..38].copy_from_slice(&443_u16.to_be_bytes());
        frame[46] = 0x50;
        frame[47] = 0x02;
        frame[48..50].copy_from_slice(&4096_u16.to_be_bytes());
        let device = parse_packet(&frame).device.unwrap();
        assert_eq!(device.ttl, Some(63));
        assert_eq!(device.tcp_signature.as_deref(), Some("w4096;f0002;o0"));
    }

    #[test]
    fn malformed_metadata_is_ignored_but_flow_remains_safe() {
        let packet = parse_packet(&ipv4_udp(&[0xff; 4], 5353, 5353));
        assert_eq!(packet.device.unwrap().mdns_name, None);
        assert!(packet.flow.is_some());
    }

    fn radiotap_frame(subtype: u8) -> Vec<u8> {
        let mut frame = vec![0; 8 + 24];
        frame[2..4].copy_from_slice(&8_u16.to_le_bytes());
        frame[8] = subtype << 4;
        frame
    }

    #[test]
    fn parses_only_management_disruption_frames() {
        assert_eq!(
            parse_wireless_frame(&radiotap_frame(0x0c)),
            Some(WirelessFrameKind::Deauthentication)
        );
        assert_eq!(
            parse_wireless_frame(&radiotap_frame(0x0a)),
            Some(WirelessFrameKind::Disassociation)
        );
        assert_eq!(parse_wireless_frame(&radiotap_frame(0x08)), None);
        let mut data = radiotap_frame(0x0c);
        data[8] |= 0x000c_u16.to_le_bytes()[0];
        assert_eq!(parse_wireless_frame(&data), None);
    }

    #[test]
    fn detector_counts_frames_within_a_bounded_window() {
        let start = Instant::now();
        let mut detector = WirelessDisruptionDetector::new(WirelessDetectorConfig {
            window: Duration::from_secs(10),
            threshold: 2,
        });
        assert!(
            detector
                .observe_at(WirelessFrameKind::Deauthentication, start)
                .is_none()
        );
        let disruption = detector
            .observe_at(
                WirelessFrameKind::Disassociation,
                start + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(disruption.deauthentication_frames, 1);
        assert_eq!(disruption.disassociation_frames, 1);
        assert!(
            detector
                .observe_at(
                    WirelessFrameKind::Deauthentication,
                    start + Duration::from_secs(12),
                )
                .is_none()
        );
        assert!(
            detector
                .observe_at(
                    WirelessFrameKind::Deauthentication,
                    start + Duration::from_secs(13),
                )
                .is_some()
        );
    }
}
