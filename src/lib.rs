#![forbid(unsafe_code)]
#![allow(non_snake_case)]

//! SigmaOS osquery integration component
//!
//! Provides osquery system introspection and security monitoring for SigmaOS.

use std::path::PathBuf;

/// osquery configuration
#[derive(Debug, Clone)]
pub struct OsqueryConfig {
    pub config_path: PathBuf,
    pub log_path: PathBuf,
}

impl Default for OsqueryConfig {
    fn default() -> Self {
        Self {
            config_path: PathBuf::from("/etc/osquery/osquery.conf"),
            log_path: PathBuf::from("/var/log/osquery"),
        }
    }
}

impl OsqueryConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = path.into();
        self
    }
}

/// Check if osquery is installed
pub fn is_osquery_installed() -> bool {
    std::process::Command::new("osqueryi")
        .arg("--version")
        .output()
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_osquery_config_default() {
        let config = OsqueryConfig::new();
        assert_eq!(
            config.config_path,
            PathBuf::from("/etc/osquery/osquery.conf")
        );
    }
}
