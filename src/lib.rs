#![forbid(unsafe_code)]
#![allow(non_snake_case)]

//! SigmaOS osquery integration component
//!
//! Wraps the osquery endpoint: detects `osqueryi`/`osqueryd`, reports the
//! version, runs SQL queries through `osqueryi --json`, and manages the
//! daemon configuration and log directories.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Errors returned by osquery operations.
#[derive(Debug)]
pub enum OsqueryError {
    /// osquery could not be found on this system.
    NotInstalled,
    /// The query process failed or returned a non-zero exit status.
    QueryFailed(String),
    /// A filesystem or process operation failed.
    Io(std::io::Error),
}

impl std::fmt::Display for OsqueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInstalled => write!(
                f,
                "osquery not installed (looked for 'osqueryi'/'osqueryd' on PATH)"
            ),
            Self::QueryFailed(msg) => write!(f, "osquery query failed: {msg}"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for OsqueryError {}

impl From<std::io::Error> for OsqueryError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Result alias for osquery operations.
pub type OsqueryResult<T> = Result<T, OsqueryError>;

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
    pub fn with_log_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.log_path = path.into();
        self
    }

    /// Whether the configured osquery.conf exists and is non-empty.
    pub fn config_present(&self) -> bool {
        self.config_path
            .metadata()
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false)
    }

    /// List `.log` files in the configured log directory, newest name
    /// order. Missing directory yields an empty list.
    pub fn list_logs(&self) -> OsqueryResult<Vec<PathBuf>> {
        let mut out = Vec::new();
        if !self.log_path.is_dir() {
            return Ok(out);
        }
        for entry in std::fs::read_dir(&self.log_path)? {
            let path = entry?.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e == "log")
            {
                out.push(path);
            }
        }
        out.sort();
        Ok(out)
    }
}

/// A located osquery installation.
#[derive(Debug, Clone)]
pub struct Osquery {
    shell_path: PathBuf,
}

impl Osquery {
    /// Detect osquery: prefer `osqueryi` (interactive shell used for
    /// queries), fall back to `osqueryd`.
    pub fn detect() -> OsqueryResult<Self> {
        for name in ["osqueryi", "osqueryd"] {
            if let Ok(path) = find_on_path(name) {
                return Ok(Self { shell_path: path });
            }
        }
        Err(OsqueryError::NotInstalled)
    }

    /// Whether osquery is installed.
    pub fn is_installed() -> bool {
        Self::detect().is_ok()
    }

    /// Path to the resolved osquery binary.
    pub fn binary_path(&self) -> &Path {
        &self.shell_path
    }

    /// Query `osqueryi --version` (or `osqueryd --version`) and return the
    /// first non-empty line.
    pub fn version(&self) -> OsqueryResult<String> {
        let output = Command::new(&self.shell_path).arg("--version").output()?;
        let text = String::from_utf8_lossy(&output.stdout);
        text.lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(str::to_owned)
            .ok_or(OsqueryError::NotInstalled)
    }

    /// Run a SQL query through `osqueryi --json` and return the raw JSON
    /// result set. The caller owns JSON parsing.
    pub fn query(&self, sql: &str) -> OsqueryResult<String> {
        let output = Command::new(&self.shell_path)
            .args(["--json", sql])
            .output()?;
        if !output.status.success() {
            return Err(OsqueryError::QueryFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn find_on_path(name: &str) -> std::io::Result<PathBuf> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("{name} not found on PATH"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default_paths() {
        let config = OsqueryConfig::new();
        assert_eq!(
            config.config_path,
            PathBuf::from("/etc/osquery/osquery.conf")
        );
        assert_eq!(config.log_path, PathBuf::from("/var/log/osquery"));
    }

    #[test]
    fn test_config_present() {
        let tmp = std::env::temp_dir().join(format!("osq-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg = tmp.join("osquery.conf");
        let config = OsqueryConfig::new().with_config_path(&cfg);
        assert!(!config.config_present());
        std::fs::write(&cfg, b"{}").unwrap();
        assert!(config.config_present());
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn test_list_logs_filters_log_ext() {
        let tmp = std::env::temp_dir().join(format!("osq-log-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("osqueryd.results.log"), b"x").unwrap();
        std::fs::write(tmp.join("snapshot.txt"), b"x").unwrap();
        let config = OsqueryConfig::new().with_log_path(&tmp);
        let logs = config.list_logs().unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].file_name().unwrap(), "osqueryd.results.log");
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn test_builder_methods() {
        let config = OsqueryConfig::new()
            .with_config_path("/a")
            .with_log_path("/b");
        assert_eq!(config.config_path, PathBuf::from("/a"));
        assert_eq!(config.log_path, PathBuf::from("/b"));
    }
}
