use std::{env, fs::OpenOptions, io::Write, path::PathBuf, sync::Arc, time::Duration};

use alert::Alert;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Email,
    Sms,
    Ntfy,
    Pushover,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct ChannelConfig {
    pub endpoint: String,
    #[serde(default)]
    pub token_env: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
pub struct NotifyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    #[serde(default)]
    pub dead_letter_path: Option<PathBuf>,
    #[serde(default)]
    pub email: Option<ChannelConfig>,
    #[serde(default)]
    pub sms: Option<ChannelConfig>,
    #[serde(default)]
    pub ntfy: Option<NtfyConfig>,
    #[serde(default)]
    pub pushover: Option<ChannelConfig>,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum NotifyConfigError {
    #[error("max_attempts must be between 1 and 100")]
    InvalidMaxAttempts,
    #[error("retry_delay_ms must be at most 86400000")]
    InvalidRetryDelay,
    #[error("{channel:?} endpoint must use http or https")]
    InvalidEndpoint { channel: Channel },
    #[error("{channel:?} token_env must be a valid environment variable name")]
    InvalidTokenEnvironment { channel: Channel },
}

fn default_max_attempts() -> u32 {
    3
}

fn default_retry_delay_ms() -> u64 {
    1_000
}

impl NotifyConfig {
    /// Validates static configuration without resolving secret values.
    ///
    /// # Errors
    ///
    /// Returns an error when retry limits, endpoints, or environment variable
    /// names are malformed.
    pub fn validate(&self) -> Result<(), NotifyConfigError> {
        if !(1..=100).contains(&self.max_attempts) {
            return Err(NotifyConfigError::InvalidMaxAttempts);
        }
        if self.retry_delay_ms > 86_400_000 {
            return Err(NotifyConfigError::InvalidRetryDelay);
        }
        for (channel, config) in [
            (Channel::Email, self.email.as_ref()),
            (Channel::Sms, self.sms.as_ref()),
            (Channel::Pushover, self.pushover.as_ref()),
        ] {
            validate_channel(channel, config)?;
        }
        if let Some(config) = &self.ntfy {
            if !(config.endpoint.starts_with("https://") || config.endpoint.starts_with("http://"))
            {
                return Err(NotifyConfigError::InvalidEndpoint {
                    channel: Channel::Ntfy,
                });
            }
            if let Some(name) = &config.token_env
                && !valid_env_name(name)
            {
                return Err(NotifyConfigError::InvalidTokenEnvironment {
                    channel: Channel::Ntfy,
                });
            }
        }
        Ok(())
    }
}

fn validate_channel(
    channel: Channel,
    config: Option<&ChannelConfig>,
) -> Result<(), NotifyConfigError> {
    let Some(config) = config else {
        return Ok(());
    };
    if !(config.endpoint.starts_with("https://") || config.endpoint.starts_with("http://")) {
        return Err(NotifyConfigError::InvalidEndpoint { channel });
    }
    if let Some(name) = &config.token_env
        && !valid_env_name(name)
    {
        return Err(NotifyConfigError::InvalidTokenEnvironment { channel });
    }
    Ok(())
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_alphanumeric() && (index > 0 || !byte.is_ascii_digit())
        })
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

#[derive(Clone, Eq, PartialEq)]
pub struct NtfyNotifier {
    pub endpoint: String,
    pub topic: String,
    pub token: Option<String>,
    pub priority: String,
    pub tags: Vec<String>,
    pub title: Option<String>,
}

impl std::fmt::Debug for NtfyNotifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NtfyNotifier")
            .field("endpoint", &self.endpoint)
            .field("topic", &self.topic)
            .field("token", &self.token.as_ref().map(|_| "[redacted]"))
            .field("priority", &self.priority)
            .field("tags", &self.tags)
            .field("title", &self.title)
            .finish()
    }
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
    /// Resolves this configuration into a notifier without exposing its token.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint, topic, or configured token variable is
    /// invalid or unavailable.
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

#[derive(Clone, Eq, PartialEq)]
pub struct DeliveryRequest {
    pub channel: Channel,
    pub endpoint: String,
    pub token: Option<String>,
    pub body: String,
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for DeliveryRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeliveryRequest")
            .field("channel", &self.channel)
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "[redacted]"))
            .field("body", &"[redacted]")
            .field("headers", &self.headers)
            .finish()
    }
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DeliveryError {
    #[error("transient delivery failure")]
    Transient(String),
    #[error("permanent delivery failure")]
    Permanent(String),
}

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("invalid ntfy configuration: {0}")]
    InvalidNtfy(#[from] NtfyConfigError),
    #[error("{channel:?} token environment variable is not set: {name}")]
    MissingToken { channel: Channel, name: String },
    #[error("could not open dead-letter file: {0}")]
    DeadLetterIo(#[source] std::io::Error),
    #[error("could not serialize dead letter: {0}")]
    DeadLetterSerialization(#[source] serde_json::Error),
    #[error("could not write dead letter: {0}")]
    DeadLetterWrite(#[source] std::io::Error),
}

#[async_trait]
pub trait DeliveryTransport: Send + Sync {
    async fn deliver(&self, request: DeliveryRequest) -> Result<(), DeliveryError>;
}

#[derive(Clone, Default)]
pub struct ReqwestTransport {
    client: reqwest::Client,
}

#[async_trait]
impl DeliveryTransport for ReqwestTransport {
    async fn deliver(&self, request: DeliveryRequest) -> Result<(), DeliveryError> {
        let mut builder = self.client.post(&request.endpoint).body(request.body);
        for (name, value) in request.headers {
            builder = builder.header(name, value);
        }
        if let Some(token) = request.token {
            builder = builder.bearer_auth(token);
        }
        let response = builder
            .send()
            .await
            .map_err(|error| DeliveryError::Transient(error.to_string()))?;
        if response.status().is_success() {
            Ok(())
        } else if response.status().is_server_error() || response.status().as_u16() == 429 {
            Err(DeliveryError::Transient(format!(
                "remote status {}",
                response.status()
            )))
        } else {
            Err(DeliveryError::Permanent(format!(
                "remote status {}",
                response.status()
            )))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeadLetter {
    pub channel: Channel,
    pub alert: Alert,
    pub attempts: u32,
    pub error: String,
}

#[derive(Clone, Debug)]
pub struct NotificationPipeline<T> {
    transport: Arc<T>,
    config: NotifyConfig,
    pending: Vec<Alert>,
    dead_letters: Vec<DeadLetter>,
}

impl<T: DeliveryTransport + 'static> NotificationPipeline<T> {
    pub fn new(transport: T, config: NotifyConfig) -> Self {
        Self {
            transport: Arc::new(transport),
            config,
            pending: Vec::new(),
            dead_letters: Vec::new(),
        }
    }

    pub fn enqueue(&mut self, alert: Alert) {
        self.pending.push(alert);
    }

    #[must_use]
    pub fn pending(&self) -> &[Alert] {
        &self.pending
    }

    #[must_use]
    pub fn dead_letters(&self) -> &[DeadLetter] {
        &self.dead_letters
    }

    /// Delivers all queued alerts, retrying transient transport failures.
    ///
    /// # Errors
    ///
    /// Returns configuration errors before any transport request is sent, or
    /// errors encountered while persisting a dead letter. Transport failures
    /// are retained as dead letters and do not abort other queued deliveries.
    pub async fn deliver_pending(&mut self) -> Result<(), PipelineError> {
        if !self.config.enabled {
            self.pending.clear();
            return Ok(());
        }
        self.validate_config()?;
        let alerts = std::mem::take(&mut self.pending);
        for alert in alerts {
            for (channel, request) in self.requests(&alert)? {
                self.deliver_one(channel, alert.clone(), request).await?;
            }
        }
        Ok(())
    }

    fn validate_config(&self) -> Result<(), PipelineError> {
        if let Some(config) = &self.config.ntfy {
            config.build_notifier()?;
        }
        for (channel, config) in [
            (Channel::Email, self.config.email.as_ref()),
            (Channel::Sms, self.config.sms.as_ref()),
            (Channel::Pushover, self.config.pushover.as_ref()),
        ] {
            resolve_token(channel, config)?;
        }
        Ok(())
    }

    fn requests(&self, alert: &Alert) -> Result<Vec<(Channel, DeliveryRequest)>, PipelineError> {
        let body = format!("{:?}: {} — {}", alert.severity, alert.rule, alert.evidence);
        let mut requests = Vec::new();
        if let Some(config) = &self.config.email {
            requests.push((
                Channel::Email,
                webhook_request(Channel::Email, config, &body)?,
            ));
        }
        if let Some(config) = &self.config.sms {
            requests.push((Channel::Sms, webhook_request(Channel::Sms, config, &body)?));
        }
        if let Some(config) = &self.config.ntfy {
            let notifier = config.build_notifier()?;
            let mut headers = vec![
                ("X-Priority".to_owned(), notifier.priority),
                ("X-Tags".to_owned(), notifier.tags.join(",")),
            ];
            if let Some(title) = notifier.title {
                headers.push(("X-Title".to_owned(), title));
            }
            requests.push((
                Channel::Ntfy,
                DeliveryRequest {
                    channel: Channel::Ntfy,
                    endpoint: format!("{}/{}", notifier.endpoint, notifier.topic),
                    token: notifier.token,
                    body: body.clone(),
                    headers,
                },
            ));
        }
        if let Some(config) = &self.config.pushover {
            requests.push((
                Channel::Pushover,
                webhook_request(Channel::Pushover, config, &body)?,
            ));
        }
        Ok(requests)
    }

    async fn deliver_one(
        &mut self,
        channel: Channel,
        alert: Alert,
        request: DeliveryRequest,
    ) -> Result<(), PipelineError> {
        let attempts = self.config.max_attempts.max(1);
        let mut last_error = None;
        let mut attempts_made = 0;
        for attempt in 1..=attempts {
            attempts_made = attempt;
            match self.transport.deliver(request.clone()).await {
                Ok(()) => return Ok(()),
                Err(DeliveryError::Permanent(error)) => {
                    last_error = Some(error);
                    break;
                }
                Err(DeliveryError::Transient(error)) => {
                    last_error = Some(error);
                    if attempt < attempts {
                        tokio::time::sleep(Duration::from_millis(self.config.retry_delay_ms)).await;
                    }
                }
            }
        }
        let dead_letter = DeadLetter {
            channel,
            alert,
            attempts: attempts_made,
            error: last_error.unwrap_or_else(|| "delivery failed".to_owned()),
        };
        if let Some(path) = &self.config.dead_letter_path {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(PipelineError::DeadLetterIo)?;
            let line = serde_json::to_string(&dead_letter)
                .map_err(PipelineError::DeadLetterSerialization)?;
            writeln!(file, "{line}").map_err(PipelineError::DeadLetterWrite)?;
        }
        self.dead_letters.push(dead_letter);
        Ok(())
    }
}

fn webhook_request(
    channel: Channel,
    config: &ChannelConfig,
    body: &str,
) -> Result<DeliveryRequest, PipelineError> {
    let token = config
        .token_env
        .as_deref()
        .map(|name| {
            env::var(name).map_err(|_| PipelineError::MissingToken {
                channel,
                name: name.to_owned(),
            })
        })
        .transpose()?;
    Ok(DeliveryRequest {
        channel,
        endpoint: config.endpoint.clone(),
        token,
        body: body.to_owned(),
        headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
    })
}

fn resolve_token(channel: Channel, config: Option<&ChannelConfig>) -> Result<(), PipelineError> {
    if let Some(name) = config.and_then(|config| config.token_env.as_deref())
        && env::var(name).is_err()
    {
        return Err(PipelineError::MissingToken {
            channel,
            name: name.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct MockTransport {
        calls: AtomicUsize,
        failures: usize,
    }

    #[async_trait]
    impl DeliveryTransport for MockTransport {
        async fn deliver(&self, _request: DeliveryRequest) -> Result<(), DeliveryError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call < self.failures {
                Err(DeliveryError::Transient("fixture failure".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    fn alert() -> Alert {
        Alert {
            severity: alert::Severity::Warning,
            rule: "test".to_owned(),
            evidence: "fixture".to_owned(),
        }
    }

    fn config() -> NotifyConfig {
        NotifyConfig {
            enabled: true,
            max_attempts: 3,
            retry_delay_ms: 0,
            dead_letter_path: None,
            email: Some(ChannelConfig {
                endpoint: "https://example.invalid".to_owned(),
                token_env: None,
            }),
            sms: None,
            ntfy: None,
            pushover: None,
        }
    }

    #[tokio::test]
    async fn retries_transient_failures_without_network() {
        let transport = MockTransport {
            failures: 2,
            ..Default::default()
        };
        let mut pipeline = NotificationPipeline::new(transport, config());
        pipeline.enqueue(alert());
        pipeline.deliver_pending().await.unwrap();
        assert!(pipeline.dead_letters().is_empty());
        assert_eq!(pipeline.pending().len(), 0);
    }

    #[tokio::test]
    async fn dead_letters_after_exhausting_retries() {
        let transport = MockTransport {
            failures: 10,
            ..Default::default()
        };
        let mut pipeline = NotificationPipeline::new(transport, config());
        pipeline.enqueue(alert());
        pipeline.deliver_pending().await.unwrap();
        assert_eq!(pipeline.dead_letters().len(), 1);
        assert_eq!(pipeline.dead_letters()[0].attempts, 3);
    }

    #[tokio::test]
    async fn disabled_notifications_are_explicitly_noop() {
        let mut config = config();
        config.enabled = false;
        let mut pipeline = NotificationPipeline::new(MockTransport::default(), config);
        pipeline.enqueue(alert());
        pipeline.deliver_pending().await.unwrap();
        assert!(pipeline.dead_letters().is_empty());
        assert!(pipeline.pending().is_empty());
    }

    #[test]
    fn ntfy_rejects_invalid_endpoint_and_empty_topic() {
        let invalid_endpoint = NtfyConfig {
            endpoint: "ftp://ntfy.example".to_owned(),
            topic: "alerts".to_owned(),
            token_env: None,
            priority: "default".to_owned(),
            tags: Vec::new(),
            title: None,
        };
        assert_eq!(
            invalid_endpoint.build_notifier().unwrap_err(),
            NtfyConfigError::InvalidEndpoint
        );
        let empty_topic = NtfyConfig {
            endpoint: "https://ntfy.example".to_owned(),
            topic: " ".to_owned(),
            ..invalid_endpoint
        };
        assert_eq!(
            empty_topic.build_notifier().unwrap_err(),
            NtfyConfigError::EmptyTopic
        );
    }

    #[test]
    fn ntfy_rejects_missing_token_environment_variable() {
        let config = NtfyConfig {
            endpoint: "https://ntfy.example".to_owned(),
            topic: "alerts".to_owned(),
            token_env: Some("NETWORK_MONITOR_NOTIFY_MISSING_TOKEN".to_owned()),
            priority: "default".to_owned(),
            tags: Vec::new(),
            title: None,
        };
        assert!(matches!(
            config.build_notifier(),
            Err(NtfyConfigError::MissingToken(_))
        ));
    }

    #[test]
    fn static_validation_rejects_invalid_retry_and_endpoint_settings() {
        let mut config = config();
        config.max_attempts = 0;
        assert_eq!(
            config.validate().unwrap_err(),
            NotifyConfigError::InvalidMaxAttempts
        );

        config.max_attempts = 1;
        config.email.as_mut().unwrap().endpoint = "ftp://example".to_owned();
        assert_eq!(
            config.validate().unwrap_err(),
            NotifyConfigError::InvalidEndpoint {
                channel: Channel::Email
            }
        );
    }

    #[tokio::test]
    async fn invalid_ntfy_configuration_is_returned_before_transport() {
        let mut config = config();
        config.email = None;
        config.ntfy = Some(NtfyConfig {
            endpoint: "ftp://ntfy.example".to_owned(),
            topic: "alerts".to_owned(),
            token_env: None,
            priority: "default".to_owned(),
            tags: Vec::new(),
            title: None,
        });
        let mut pipeline = NotificationPipeline::new(MockTransport::default(), config);
        pipeline.enqueue(alert());
        assert!(matches!(
            pipeline.deliver_pending().await,
            Err(PipelineError::InvalidNtfy(NtfyConfigError::InvalidEndpoint))
        ));
        assert_eq!(pipeline.pending().len(), 1);
    }

    #[tokio::test]
    async fn dead_letter_persistence_errors_are_returned() {
        let mut config = config();
        config.dead_letter_path = Some(PathBuf::from("."));
        let transport = MockTransport {
            failures: 10,
            ..Default::default()
        };
        let mut pipeline = NotificationPipeline::new(transport, config);
        pipeline.enqueue(alert());
        assert!(matches!(
            pipeline.deliver_pending().await,
            Err(PipelineError::DeadLetterIo(_))
        ));
        assert_eq!(pipeline.dead_letters().len(), 0);
    }
}
