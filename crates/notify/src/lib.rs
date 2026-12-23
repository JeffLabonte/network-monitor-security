use alert::Alert;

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
                topic: "alerts".to_owned()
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
}
