use std::env;

use alert::Alert;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub trait Notifier {
    fn name(&self) -> &'static str;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmailNotifier {
    pub smtp_host: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmsNotifier {
    pub provider: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtfyNotifier {
    pub endpoint: String,
    pub topic: String,
    pub token: Option<String>,
    pub priority: String,
    pub tags: Vec<String>,
    pub title: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NtfyConfig {
    pub endpoint: String,
    pub topic: String,
    #[serde(default)]
    pub token_env: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum NtfyConfigError {
    #[error("ntfy endpoint must use http or https")]
    InvalidEndpoint,
    #[error("ntfy topic must not be empty")]
    EmptyTopic,
    #[error("ntfy token environment variable is not set: {0}")]
    MissingToken(String),
}

fn default_priority() -> String {
    "default".to_owned()
}

impl NtfyConfig {
    /// Resolves configuration and an optional token from the environment.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid endpoint, an empty topic, or a missing
    /// configured token environment variable.
    pub fn build_notifier(&self) -> Result<NtfyNotifier, NtfyConfigError> {
        let endpoint = self.endpoint.trim_end_matches('/');
        if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
            return Err(NtfyConfigError::InvalidEndpoint);
        }
        if self.topic.trim().is_empty() {
            return Err(NtfyConfigError::EmptyTopic);
        }
        let token = self
            .token_env
            .as_deref()
            .map(|name| env::var(name).map_err(|_| NtfyConfigError::MissingToken(name.to_owned())))
            .transpose()?;
        Ok(NtfyNotifier {
            endpoint: endpoint.to_owned(),
            topic: self.topic.trim().to_owned(),
            token,
            priority: self.priority.clone(),
            tags: self.tags.clone(),
            title: self.title.clone(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushoverNotifier {
    pub endpoint: String,
}

macro_rules! notifier_names {
    ($(($type:ty, $name:literal)),+ $(,)?) => {
        $(impl Notifier for $type {
            fn name(&self) -> &'static str {
                $name
            }
        })+
    };
}

notifier_names!(
    (EmailNotifier, "email"),
    (SmsNotifier, "sms"),
    (NtfyNotifier, "ntfy"),
    (PushoverNotifier, "pushover"),
);

#[derive(Debug, Default)]
pub struct NotificationPipeline {
    pending: Vec<Alert>,
}

impl NotificationPipeline {
    pub fn enqueue(&mut self, alert: Alert) {
        self.pending.push(alert);
    }

    #[must_use]
    pub fn pending(&self) -> &[Alert] {
        &self.pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alert::{Alert, Severity};

    #[test]
    fn pipeline_queues_alerts() {
        let mut pipeline = NotificationPipeline::default();
        pipeline.enqueue(Alert {
            severity: Severity::Warning,
            rule: "test".to_owned(),
            evidence: "fixture".to_owned(),
        });
        assert_eq!(pipeline.pending().len(), 1);
    }

    #[test]
    fn notifier_names_are_stable() {
        assert_eq!(
            EmailNotifier {
                smtp_host: "smtp.example".to_owned()
            }
            .name(),
            "email"
        );
        assert_eq!(
            SmsNotifier {
                provider: "provider".to_owned()
            }
            .name(),
            "sms"
        );
        assert_eq!(
            NtfyNotifier {
                endpoint: "https://ntfy".to_owned(),
                topic: "alerts".to_owned(),
                token: None,
                priority: "default".to_owned(),
                tags: Vec::new(),
                title: None,
            }
            .name(),
            "ntfy"
        );
        assert_eq!(
            PushoverNotifier {
                endpoint: "https://pushover".to_owned()
            }
            .name(),
            "pushover"
        );
    }

    #[test]
    fn ntfy_config_supports_optional_token() {
        let notifier = NtfyConfig {
            endpoint: "https://ntfy.example/".to_owned(),
            topic: "alerts".to_owned(),
            token_env: None,
            priority: "high".to_owned(),
            tags: vec!["network".to_owned()],
            title: Some("Monitor".to_owned()),
        }
        .build_notifier()
        .unwrap();
        assert_eq!(notifier.endpoint, "https://ntfy.example");
        assert_eq!(notifier.token, None);
    }

    #[test]
    fn ntfy_config_rejects_invalid_values() {
        let base = NtfyConfig {
            endpoint: "ftp://ntfy.example".to_owned(),
            topic: "alerts".to_owned(),
            token_env: None,
            priority: "default".to_owned(),
            tags: Vec::new(),
            title: None,
        };
        assert_eq!(
            base.build_notifier().unwrap_err(),
            NtfyConfigError::InvalidEndpoint
        );
        let empty_topic = NtfyConfig {
            endpoint: "https://ntfy.example".to_owned(),
            topic: " ".to_owned(),
            ..base
        };
        assert_eq!(
            empty_topic.build_notifier().unwrap_err(),
            NtfyConfigError::EmptyTopic
        );
        let missing_token = NtfyConfig {
            endpoint: "https://ntfy.example".to_owned(),
            topic: "alerts".to_owned(),
            token_env: Some("NETWORK_MONITOR_TOKEN_THAT_IS_NOT_SET".to_owned()),
            priority: empty_topic.priority,
            tags: empty_topic.tags,
            title: empty_topic.title,
        };
        assert!(matches!(
            missing_token.build_notifier(),
            Err(NtfyConfigError::MissingToken(_))
        ));
    }
}
