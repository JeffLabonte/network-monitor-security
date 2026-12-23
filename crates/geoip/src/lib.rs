use maxminddb::{Reader, geoip2};
use std::{
    io,
    net::IpAddr,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeoIpError {
    #[error("GeoIP database does not exist: {0}")]
    MissingDatabase(PathBuf),
    #[error("could not open GeoIP database: {0}")]
    Open(#[from] maxminddb::MaxMindDbError),
    #[error("could not download GeoIP database: {0}")]
    Download(#[from] reqwest::Error),
    #[error("could not write GeoIP database {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("could not atomically replace GeoIP database {path}: {source}")]
    Replace {
        path: PathBuf,
        source: std::io::Error,
    },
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
    reader: Reader<Vec<u8>>,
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
        let reader = Reader::open_readfile(&path)?;
        Ok(Self { path, reader })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn country(&self, address: IpAddr) -> Option<String> {
        self.reader
            .lookup(address)
            .ok()
            .and_then(|result| result.decode::<geoip2::Country<'_>>().ok().flatten())
            .and_then(|country| country.country.iso_code.map(str::to_owned))
    }

    /// Downloads a replacement database from an explicitly configured URL.
    ///
    /// The database is not bundled with this project. Callers must provide a
    /// licensed source and opt into updates in their configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when the download fails or the replacement cannot be
    /// written to `path`.
    pub fn update_from_url(path: impl AsRef<Path>, url: &str) -> Result<(), GeoIpError> {
        let path = path.as_ref();
        let mut response = reqwest::blocking::get(url)?.error_for_status()?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let mut temporary = NamedTempFile::new_in(parent).map_err(|source| GeoIpError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        io::copy(&mut response, temporary.as_file_mut()).map_err(|source| GeoIpError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        temporary
            .as_file_mut()
            .sync_all()
            .map_err(|source| GeoIpError::Write {
                path: path.to_path_buf(),
                source,
            })?;
        replace_validated(path, temporary)
    }
}

fn replace_validated(path: &Path, temporary: NamedTempFile) -> Result<(), GeoIpError> {
    Reader::open_readfile(temporary.path())?;
    temporary
        .persist(path)
        .map(|_| ())
        .map_err(|error| GeoIpError::Replace {
            path: path.to_path_buf(),
            source: error.error,
        })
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
    fn existing_path_is_rejected_when_not_a_database() {
        let path = std::env::temp_dir().join("network-monitor-test.mmdb");
        std::fs::write(&path, b"fixture").unwrap();
        assert!(matches!(Database::open(&path), Err(GeoIpError::Open(_))));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn country_policy_is_case_insensitive() {
        let policy = CountryPolicy::new([String::from("cn")]);
        assert!(policy.is_blocked("CN"));
        assert!(!policy.is_blocked("CA"));
    }

    #[test]
    fn invalid_replacement_preserves_existing_database() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("country.mmdb");
        std::fs::write(&path, b"old database").unwrap();
        let temporary = NamedTempFile::new_in(directory.path()).unwrap();
        std::fs::write(temporary.path(), b"invalid database").unwrap();

        assert!(replace_validated(&path, temporary).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old database");
    }
}
