use std::{io, net::IpAddr, process::Command};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("quarantine target is empty")]
    EmptyTarget,
    #[error("quarantine target contains unsupported shell characters")]
    UnsafeTarget,
    #[error("quarantine target is not a valid IP address")]
    InvalidTarget,
    #[error("failed to execute nft: {0}")]
    Execution(#[source] io::Error),
    #[error("nftables rejected the quarantine rule (status {status}): {message}")]
    CommandFailed { status: String, message: String },
}

#[derive(Debug)]
pub struct Plan {
    target: String,
    address_family: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionResult {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait Executor {
    /// Executes `nft` with the supplied structured arguments.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the process cannot be started or its output
    /// cannot be collected.
    fn execute(&self, arguments: &[String]) -> io::Result<ExecutionResult>;
}

#[derive(Debug, Default)]
pub struct NftExecutor;

impl Executor for NftExecutor {
    fn execute(&self, arguments: &[String]) -> io::Result<ExecutionResult> {
        let output = Command::new("nft").args(arguments).output()?;
        Ok(ExecutionResult {
            status: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

/// Builds a deterministic nftables quarantine plan without applying it.
///
/// # Errors
///
/// Returns an error when the target is blank, unsafe, or not an IP address.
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
    let address_family = match target.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => "ip",
        Ok(IpAddr::V6(_)) => "ip6",
        Err(_) => return Err(QuarantineError::InvalidTarget),
    };
    Ok(Plan {
        target: target.to_owned(),
        address_family,
    })
}

impl Plan {
    #[must_use]
    pub fn render(&self) -> String {
        format!(
            "# dry-run only; no rules were applied\nadd rule inet network_monitor quarantine {} saddr {} drop",
            self.address_family, self.target
        )
    }

    #[must_use]
    fn arguments(&self) -> Vec<String> {
        vec![
            "add".to_owned(),
            "rule".to_owned(),
            "inet".to_owned(),
            "network_monitor".to_owned(),
            "quarantine".to_owned(),
            self.address_family.to_owned(),
            "saddr".to_owned(),
            self.target.clone(),
            "drop".to_owned(),
        ]
    }

    /// Applies this plan through an injected executor.
    ///
    /// The executor receives each nftables argument separately; no shell is
    /// involved. Callers must opt in explicitly by invoking this method.
    ///
    /// # Errors
    ///
    /// Returns an error when the executor cannot start `nft` or when `nft`
    /// rejects the rule.
    pub fn apply<E: Executor>(&self, executor: &E) -> Result<(), QuarantineError> {
        let output = executor
            .execute(&self.arguments())
            .map_err(QuarantineError::Execution)?;
        if output.status == Some(0) {
            return Ok(());
        }

        let message = String::from_utf8_lossy(if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        })
        .trim()
        .to_owned();
        Err(QuarantineError::CommandFailed {
            status: output.status.map_or_else(
                || "terminated by signal".to_owned(),
                |status| status.to_string(),
            ),
            message: if message.is_empty() {
                "nft returned no error details".to_owned()
            } else {
                message
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeExecutor {
        arguments: RefCell<Vec<String>>,
        result: Result<ExecutionResult, String>,
    }

    impl Executor for FakeExecutor {
        fn execute(&self, arguments: &[String]) -> io::Result<ExecutionResult> {
            self.arguments
                .borrow_mut()
                .extend(arguments.iter().cloned());
            self.result.clone().map_err(io::Error::other)
        }
    }

    #[test]
    fn empty_target_is_rejected() {
        assert!(matches!(build_plan(" "), Err(QuarantineError::EmptyTarget)));
    }

    #[test]
    fn unsafe_target_is_rejected() {
        assert!(matches!(
            build_plan("192.0.2.1; touch /tmp/pwned"),
            Err(QuarantineError::UnsafeTarget)
        ));
    }

    #[test]
    fn plan_is_dry_run_and_deterministic() {
        let plan = build_plan("192.0.2.1").unwrap();
        assert_eq!(
            plan.render(),
            "# dry-run only; no rules were applied\nadd rule inet network_monitor quarantine ip saddr 192.0.2.1 drop"
        );
    }

    #[test]
    fn invalid_ip_target_is_rejected() {
        assert!(matches!(
            build_plan("router.example"),
            Err(QuarantineError::InvalidTarget)
        ));
    }

    #[test]
    fn apply_uses_structured_arguments() {
        let executor = FakeExecutor {
            arguments: RefCell::new(Vec::new()),
            result: Ok(ExecutionResult {
                status: Some(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            }),
        };
        build_plan("192.0.2.1").unwrap().apply(&executor).unwrap();
        assert_eq!(
            executor.arguments.into_inner(),
            [
                "add",
                "rule",
                "inet",
                "network_monitor",
                "quarantine",
                "ip",
                "saddr",
                "192.0.2.1",
                "drop"
            ]
        );
    }

    #[test]
    fn apply_reports_executor_errors() {
        let executor = FakeExecutor {
            arguments: RefCell::new(Vec::new()),
            result: Err("not executable".to_owned()),
        };
        let error = build_plan("192.0.2.1")
            .unwrap()
            .apply(&executor)
            .unwrap_err();
        assert!(matches!(error, QuarantineError::Execution(_)));
        assert!(error.to_string().contains("not executable"));
    }

    #[test]
    fn apply_reports_nft_failures() {
        let executor = FakeExecutor {
            arguments: RefCell::new(Vec::new()),
            result: Ok(ExecutionResult {
                status: Some(1),
                stdout: Vec::new(),
                stderr: b"table does not exist".to_vec(),
            }),
        };
        let error = build_plan("192.0.2.1")
            .unwrap()
            .apply(&executor)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "nftables rejected the quarantine rule (status 1): table does not exist"
        );
    }
}
