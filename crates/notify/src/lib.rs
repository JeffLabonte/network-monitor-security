use alert::Alert;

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
