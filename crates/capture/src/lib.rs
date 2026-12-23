use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::IpAddr};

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

#[derive(Debug, Default)]
pub struct FlowTracker {
    flows: HashMap<FlowKey, FlowObservation>,
}

impl FlowTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, key: FlowKey, bytes: u64) {
        let flow = self.flows.entry(key.clone()).or_insert(FlowObservation {
            key,
            bytes: 0,
            packets: 0,
        });
        flow.bytes = flow.bytes.saturating_add(bytes);
        flow.packets = flow.packets.saturating_add(1);
    }

    #[must_use]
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
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            observations: Vec::new(),
            capacity,
        }
    }

    pub fn push(&mut self, observation: FlowObservation) {
        if self.capacity == 0 {
            return;
        }
        if self.observations.len() == self.capacity {
            self.observations.remove(0);
        }
        self.observations.push(observation);
    }

    #[must_use]
    pub fn observations(&self) -> &[FlowObservation] {
        &self.observations
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_is_bounded() {
        let key = FlowKey {
            source: "192.0.2.1".parse().unwrap(),
            destination: "198.51.100.1".parse().unwrap(),
            source_port: 1234,
            destination_port: 443,
            protocol: Protocol::Tcp,
        };
        let mut window = RollingWindow::new(1);
        window.push(FlowObservation {
            key: key.clone(),
            bytes: 1,
            packets: 1,
        });
        window.push(FlowObservation {
            key,
            bytes: 2,
            packets: 1,
        });
        assert_eq!(window.observations().len(), 1);
        assert_eq!(window.observations()[0].bytes, 2);
    }

    #[test]
    fn tracker_aggregates_a_flow() {
        let key = FlowKey {
            source: "192.0.2.1".parse().unwrap(),
            destination: "198.51.100.1".parse().unwrap(),
            source_port: 1234,
            destination_port: 443,
            protocol: Protocol::Tcp,
        };
        let mut tracker = FlowTracker::new();
        tracker.observe(key.clone(), 10);
        tracker.observe(key, 5);
        assert_eq!(tracker.snapshot()[0].bytes, 15);
        assert_eq!(tracker.snapshot()[0].packets, 2);
    }

    #[test]
    fn zero_capacity_window_discards_observations() {
        let mut window = RollingWindow::new(0);
        window.push(FlowObservation {
            key: FlowKey {
                source: "192.0.2.1".parse().unwrap(),
                destination: "198.51.100.1".parse().unwrap(),
                source_port: 1,
                destination_port: 2,
                protocol: Protocol::Udp,
            },
            bytes: 1,
            packets: 1,
        });
        assert!(window.observations().is_empty());
    }
}
