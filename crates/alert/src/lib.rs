use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub severity: Severity,
    pub rule: String,
    pub evidence: String,
}

impl Alert {
    /// Serializes the alert for machine-readable output.
    ///
    /// # Errors
    ///
    /// Returns a serialization error if the alert schema cannot be encoded.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[must_use]
pub fn deauthentication_alert(frame_count: u64, threshold: u64) -> Option<Alert> {
    (frame_count >= threshold).then(|| Alert {
        severity: Severity::Critical,
        rule: "wireless-disruption-observation".to_owned(),
        evidence: format!("{frame_count} deauthentication frames observed"),
    })
}

#[must_use]
pub fn passive_disruption_alert(
    deauthentication_frames: u64,
    disassociation_frames: u64,
    threshold: u64,
) -> Option<Alert> {
    let total = deauthentication_frames.saturating_add(disassociation_frames);
    (total >= threshold).then(|| Alert {
        severity: Severity::Critical,
        rule: "wireless-disruption-observation".to_owned(),
        evidence: format!(
            "{total} disruption frames observed ({deauthentication_frames} deauthentication, \
             {disassociation_frames} disassociation)"
        ),
    })
}

#[must_use]
pub fn outbound_country_alert(country: &str, blocked: &[String]) -> Option<Alert> {
    blocked
        .iter()
        .any(|item| item.eq_ignore_ascii_case(country))
        .then(|| Alert {
            severity: Severity::Warning,
            rule: "outbound-country".to_owned(),
            evidence: format!("outbound connection to {country}"),
        })
}

/// Detects a large increase in bytes in the newest passive flow observation.
///
/// The observations are expected to be ordered oldest to newest, as produced
/// by [`capture::RollingWindow`]. At least one baseline observation is
/// required; no alert is emitted for an empty or single-observation window.
#[must_use]
pub fn behavioural_anomaly_alert(
    observations: &[capture::FlowObservation],
    minimum_bytes: u64,
    multiplier: u64,
) -> Option<Alert> {
    let (latest, baseline) = observations.split_last()?;
    if baseline.is_empty() || multiplier < 2 || latest.bytes < minimum_bytes {
        return None;
    }
    let baseline_bytes = baseline.iter().fold(0_u64, |total, observation| {
        total.saturating_add(observation.bytes)
    }) / u64::try_from(baseline.len()).ok()?;
    (latest.bytes >= baseline_bytes.saturating_mul(multiplier)).then(|| Alert {
        severity: Severity::Warning,
        rule: "behavioural-anomaly".to_owned(),
        evidence: format!(
            "flow grew to {} bytes from a {} byte baseline",
            latest.bytes, baseline_bytes
        ),
    })
}

#[must_use]
pub fn behavioral_anomaly_alert(
    observations: &[capture::FlowObservation],
    minimum_bytes: u64,
    multiplier: u64,
) -> Option<Alert> {
    behavioural_anomaly_alert(observations, minimum_bytes, multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn observation(bytes: u64) -> capture::FlowObservation {
        capture::FlowObservation {
            key: capture::FlowKey {
                source: IpAddr::from([192, 0, 2, 1]),
                destination: IpAddr::from([198, 51, 100, 1]),
                source_port: 1234,
                destination_port: 443,
                protocol: capture::Protocol::Tcp,
            },
            bytes,
            packets: 1,
        }
    }

    #[test]
    fn country_alert_matches_configured_country() {
        let alert = outbound_country_alert("CN", &[String::from("cn")]).unwrap();
        assert_eq!(alert.severity, Severity::Warning);
        assert!(alert.evidence.contains("CN"));
    }

    #[test]
    fn country_alert_ignores_unconfigured_country() {
        assert!(outbound_country_alert("CA", &[String::from("CN")]).is_none());
    }

    #[test]
    fn deauthentication_alert_respects_threshold() {
        assert!(deauthentication_alert(10, 10).is_some());
        assert!(deauthentication_alert(9, 10).is_none());
    }

    #[test]
    fn passive_disruption_alert_counts_both_frame_types() {
        let alert = passive_disruption_alert(4, 6, 10).unwrap();
        assert!(alert.evidence.contains("4 deauthentication"));
        assert!(passive_disruption_alert(4, 5, 10).is_none());
    }

    #[test]
    fn behavioural_anomaly_requires_a_large_newest_observation() {
        assert!(behavioural_anomaly_alert(&[observation(100), observation(500)], 100, 4).is_some());
        assert!(behavioural_anomaly_alert(&[observation(100), observation(300)], 100, 4).is_none());
        assert!(behavioural_anomaly_alert(&[observation(500)], 100, 4).is_none());
    }

    #[test]
    fn alert_serializes_to_json() {
        let alert = Alert {
            severity: Severity::Info,
            rule: "test".to_owned(),
            evidence: "fixture".to_owned(),
        };
        assert!(alert.to_json().unwrap().contains("\"rule\":\"test\""));
    }
}
