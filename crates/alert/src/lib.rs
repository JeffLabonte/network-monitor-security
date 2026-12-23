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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn alert_serializes_to_json() {
        let alert = Alert {
            severity: Severity::Info,
            rule: "test".to_owned(),
            evidence: "fixture".to_owned(),
        };
        assert!(alert.to_json().unwrap().contains("\"rule\":\"test\""));
    }
}
