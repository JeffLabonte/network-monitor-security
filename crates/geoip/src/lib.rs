use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeoIpError {
    #[error("GeoIP database does not exist: {0}")]
    MissingDatabase(PathBuf),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CountryPolicy {
    blocked: Vec<String>,
}

impl CountryPolicy {
    #[must_use]
    pub fn new(blocked: impl IntoIterator<Item = String>) -> Self {
        Self {
            blocked: blocked
                .into_iter()
                .map(|country| country.to_ascii_uppercase())
                .collect(),
        }
    }

    #[must_use]
    pub fn is_blocked(&self, country: &str) -> bool {
        self.blocked
            .iter()
            .any(|blocked| blocked.eq_ignore_ascii_case(country))
    }
}

#[derive(Debug)]
pub struct Database {
    path: PathBuf,
}

impl Database {
    /// Opens and validates a local `MaxMind` database path.
    ///
    /// # Errors
    ///
    /// Returns [`GeoIpError::MissingDatabase`] when the path is not a file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GeoIpError> {
        let path = path.as_ref().to_path_buf();
        if !path.is_file() {
            return Err(GeoIpError::MissingDatabase(path));
        }
        Ok(Self { path })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn country(&self, _address: IpAddr) -> Option<&'static str> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_database_is_reported() {
        let error = Database::open("/definitely/missing.mmdb").unwrap_err();
        assert!(matches!(error, GeoIpError::MissingDatabase(_)));
    }

    #[test]
    fn existing_path_is_accepted() {
        let path = std::env::temp_dir().join("network-monitor-test.mmdb");
        std::fs::write(&path, b"fixture").unwrap();
        let database = Database::open(&path).unwrap();
        assert_eq!(database.path(), path);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn country_policy_is_case_insensitive() {
        let policy = CountryPolicy::new([String::from("cn")]);
        assert!(policy.is_blocked("CN"));
        assert!(!policy.is_blocked("CA"));
    }

    #[test]
    fn database_has_no_result_without_a_reader_backend() {
        let path = std::env::temp_dir().join("network-monitor-country.mmdb");
        std::fs::write(&path, b"fixture").unwrap();
        let database = Database::open(&path).unwrap();
        assert_eq!(database.country("192.0.2.1".parse().unwrap()), None);
        std::fs::remove_file(path).unwrap();
    }
}
