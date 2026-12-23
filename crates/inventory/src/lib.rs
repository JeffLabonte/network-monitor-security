use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceObservation {
    pub mac: String,
    pub dhcp_vendor: Option<String>,
    pub mdns_name: Option<String>,
    pub ttl: Option<u8>,
    pub tcp_signature: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceFingerprint {
    pub label: String,
    pub confidence: u8,
    pub end_of_life: bool,
}

#[must_use]
pub fn fingerprint(observation: &DeviceObservation) -> DeviceFingerprint {
    let confidence = u8::from(observation.dhcp_vendor.is_some()) * 40
        + u8::from(observation.mdns_name.is_some()) * 30
        + u8::from(observation.ttl.is_some()) * 15
        + u8::from(observation.tcp_signature.is_some()) * 15;
    DeviceFingerprint {
        label: observation
            .dhcp_vendor
            .clone()
            .unwrap_or_else(|| "unknown".to_owned()),
        confidence,
        end_of_life: false,
    }
}
