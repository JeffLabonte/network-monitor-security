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
