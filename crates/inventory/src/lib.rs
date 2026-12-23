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
pub fn is_end_of_life(label: &str, eol_labels: &[String]) -> bool {
    eol_labels
        .iter()
        .any(|known| known.eq_ignore_ascii_case(label))
}

#[must_use]
pub fn fingerprint(observation: &DeviceObservation) -> DeviceFingerprint {
    fingerprint_with_eol(observation, &[])
}

#[must_use]
pub fn fingerprint_with_eol(
    observation: &DeviceObservation,
    eol_labels: &[String],
) -> DeviceFingerprint {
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
        end_of_life: is_end_of_life(
            observation.dhcp_vendor.as_deref().unwrap_or("unknown"),
            eol_labels,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_scores_observation_fields() {
        let result = fingerprint(&DeviceObservation {
            mac: "02:00:00:00:00:01".to_owned(),
            dhcp_vendor: Some("Example OS".to_owned()),
            mdns_name: Some("laptop.local".to_owned()),
            ttl: Some(64),
            tcp_signature: Some("sig".to_owned()),
        });
        assert_eq!(result.label, "Example OS");
        assert_eq!(result.confidence, 100);
        assert!(!result.end_of_life);
    }

    #[test]
    fn eol_matching_is_case_insensitive() {
        assert!(is_end_of_life("Windows 7", &[String::from("windows 7")]));
        assert!(!is_end_of_life("Linux", &[String::from("windows 7")]));
        let observation = DeviceObservation {
            dhcp_vendor: Some("Windows 7".to_owned()),
            ..DeviceObservation::default()
        };
        assert!(fingerprint_with_eol(&observation, &[String::from("windows 7")]).end_of_life);
    }

    #[test]
    fn unknown_observation_has_zero_confidence() {
        let result = fingerprint(&DeviceObservation::default());
        assert_eq!(result.label, "unknown");
        assert_eq!(result.confidence, 0);
    }
}
