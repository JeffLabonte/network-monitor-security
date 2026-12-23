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
