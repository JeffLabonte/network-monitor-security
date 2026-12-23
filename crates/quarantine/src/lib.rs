use thiserror::Error;

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("quarantine target is empty")]
    EmptyTarget,
    #[error("quarantine target contains unsupported shell characters")]
    UnsafeTarget,
}

#[derive(Debug)]
pub struct Plan {
    target: String,
}

/// Builds a deterministic nftables quarantine plan without applying it.
///
/// # Errors
///
/// Returns [`QuarantineError::EmptyTarget`] when the target is blank.
pub fn build_plan(target: &str) -> Result<Plan, QuarantineError> {
    let target = target.trim();
    if target.is_empty() {
        return Err(QuarantineError::EmptyTarget);
    }
    if target
        .chars()
        .any(|character| character.is_whitespace() || matches!(character, ';' | '&' | '|' | '`'))
    {
        return Err(QuarantineError::UnsafeTarget);
    }
    Ok(Plan {
        target: target.to_owned(),
    })
}

impl Plan {
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "# dry-run only; no rules were applied\nadd rule inet network_monitor quarantine ip saddr {} drop",
            self.target
        )
    }
}
