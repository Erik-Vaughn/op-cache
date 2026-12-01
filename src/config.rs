use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,

    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: u64,

    #[serde(default = "default_max_entries")]
    pub max_entries: u64,

    #[serde(default = "default_op_path")]
    pub op_path: String,

    #[serde(default = "default_op_timeout_seconds")]
    pub op_timeout_seconds: u64,

    /// Lock the daemon's memory so secrets are never swapped to disk. Takes
    /// effect only when the RLIMIT_MEMLOCK hard limit is unlimited; otherwise
    /// the daemon logs a warning and runs unlocked.
    #[serde(default)]
    pub lock_memory: bool,
}

/// Prefer `$XDG_RUNTIME_DIR` (a per-user 0700 tmpfs); otherwise use a
/// per-user directory under `/tmp`. Either way the socket lives in a
/// directory that `fsutil::ensure_private_dir` can lock down.
fn default_socket_path() -> PathBuf {
    socket_path_for(
        std::env::var_os("XDG_RUNTIME_DIR"),
        crate::fsutil::effective_uid(),
    )
}

fn socket_path_for(xdg_runtime_dir: Option<OsString>, euid: u32) -> PathBuf {
    let dir = match xdg_runtime_dir.map(PathBuf::from) {
        Some(xdg) if xdg.is_absolute() => xdg.join("op-cache"),
        _ => PathBuf::from(format!("/tmp/op-cache-{}", euid)),
    };
    dir.join("op-cache.sock")
}

fn default_ttl_seconds() -> u64 {
    900 // 15 minutes
}

fn default_max_entries() -> u64 {
    1000
}

fn default_op_path() -> String {
    "op".to_string()
}

fn default_op_timeout_seconds() -> u64 {
    30
}

impl Default for Config {
    fn default() -> Self {
        Self {
            socket_path: default_socket_path(),
            ttl_seconds: default_ttl_seconds(),
            max_entries: default_max_entries(),
            op_path: default_op_path(),
            op_timeout_seconds: default_op_timeout_seconds(),
            lock_memory: false,
        }
    }
}

impl Config {
    pub fn load() -> Result<Self> {
        let config_path = Self::config_path()?;

        if config_path.exists() {
            let contents = std::fs::read_to_string(&config_path)?;
            let config: Config = serde_yaml::from_str(&contents)?;
            Ok(config)
        } else {
            Ok(Config::default())
        }
    }

    pub fn config_path() -> Result<PathBuf> {
        if let Some(proj_dirs) = directories::ProjectDirs::from("", "", "op-cache") {
            Ok(proj_dirs.config_dir().join("config.yaml"))
        } else {
            Ok(PathBuf::from("~/.config/op-cache/config.yaml"))
        }
    }

    /// Directory that holds the socket, pid file, and log file.
    pub fn socket_dir(&self) -> &Path {
        match self.socket_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        }
    }

    pub fn pid_path(&self) -> PathBuf {
        self.socket_path.with_extension("pid")
    }

    pub fn log_path(&self) -> PathBuf {
        self.socket_path.with_extension("log")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_path_uses_xdg_runtime_dir() {
        let path = socket_path_for(Some("/run/user/1000".into()), 1000);
        assert_eq!(path, PathBuf::from("/run/user/1000/op-cache/op-cache.sock"));
    }

    #[test]
    fn socket_path_falls_back_to_per_user_tmp_dir() {
        let path = socket_path_for(None, 1234);
        assert_eq!(path, PathBuf::from("/tmp/op-cache-1234/op-cache.sock"));
    }

    #[test]
    fn socket_path_ignores_relative_xdg_runtime_dir() {
        let path = socket_path_for(Some("relative/dir".into()), 1234);
        assert_eq!(path, PathBuf::from("/tmp/op-cache-1234/op-cache.sock"));
    }

    #[test]
    fn socket_path_ignores_empty_xdg_runtime_dir() {
        let path = socket_path_for(Some("".into()), 1234);
        assert_eq!(path, PathBuf::from("/tmp/op-cache-1234/op-cache.sock"));
    }

    #[test]
    fn socket_dir_of_bare_filename_is_current_dir() {
        let config = Config {
            socket_path: PathBuf::from("op-cache.sock"),
            ..Config::default()
        };
        assert_eq!(config.socket_dir(), Path::new("."));
    }
}
