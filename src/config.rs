use std::path::PathBuf;

use anyhow::Result;
use serde::Deserialize;

use crate::platform::process::default_socket_path;
use crate::platform::{fs, ipc};

/// An unknown key is an error, so a misspelled setting is reported instead
/// of silently left at its default.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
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

    /// Lock the daemon's memory so secrets are never swapped to disk. On Linux
    /// this takes effect only when the RLIMIT_MEMLOCK hard limit is unlimited;
    /// otherwise the daemon logs a warning and runs unlocked. On Windows it
    /// only logs a warning.
    #[serde(default)]
    pub lock_memory: bool,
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

/// The config file inside the user's config directory, or `None` if no home
/// directory could be found. There's then no place of the user's own to read
/// a config from, and a relative path would read one from whatever directory
/// op-cache runs in, so the defaults are used instead.
fn config_file_in(dirs: Option<directories::ProjectDirs>) -> Option<PathBuf> {
    dirs.map(|dirs| dirs.config_dir().join("config.yaml"))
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
    /// Load the config file, or use the defaults if there is none.
    pub fn load() -> Result<Self> {
        Self::load_from(config_file_in(directories::ProjectDirs::from(
            "", "", "op-cache",
        )))
    }

    /// Load the config file at `path`, or use the defaults if there is no
    /// path or no file there. Any other error reading it, such as a directory
    /// that can't be read, is reported, so a config isn't silently skipped.
    fn load_from(path: Option<PathBuf>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Config::default());
        };
        let fail =
            |e: &dyn std::fmt::Display| anyhow::anyhow!("failed to load {}: {}", path.display(), e);
        let contents = match std::fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(fail(&e)),
        };
        Self::parse(&contents).map_err(|e| fail(&e))
    }

    /// Parse and check the contents of a config file.
    fn parse(contents: &str) -> Result<Self> {
        // serde-saphyr's snippet of the file labels it `<input>` and repeats
        // the message, which already names the line and column.
        let mut options = serde_saphyr::Options::default();
        options.with_snippet = false;
        let config: Config = serde_saphyr::from_str_with_options(contents, options)?;

        ipc::check_socket_path(&config.socket_path)?;

        // `op` gets this long to answer, so 0 would fail every read.
        if config.op_timeout_seconds == 0 {
            anyhow::bail!("op_timeout_seconds must be at least 1");
        }

        Ok(config)
    }

    /// The private directory the daemon's files go in.
    pub fn socket_dir(&self) -> PathBuf {
        fs::socket_dir(&self.socket_path)
    }

    pub fn pid_path(&self) -> PathBuf {
        fs::pid_path(&self.socket_path)
    }

    pub fn log_path(&self) -> PathBuf {
        fs::log_path(&self.socket_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::platform::ipc::MAX_SOCKET_PATH_LEN;

    #[cfg(unix)]
    const SOCKET_PATH: &str = "/run/user/1000/op-cache/op-cache.sock";
    #[cfg(unix)]
    const OP_PATH: &str = "/usr/local/bin/op";
    #[cfg(windows)]
    const SOCKET_PATH: &str = r"\\.\pipe\op-cache-sample";
    #[cfg(windows)]
    const OP_PATH: &str = r"C:\Program Files\1Password CLI\op.exe";

    #[test]
    fn file_with_every_key_is_parsed() {
        // Single quotes keep YAML from reading backslashes as escapes.
        let config = Config::parse(&format!(
            "socket_path: '{SOCKET_PATH}'\n\
             ttl_seconds: 60\n\
             max_entries: 5\n\
             op_path: '{OP_PATH}'\n\
             op_timeout_seconds: 3\n\
             lock_memory: true\n"
        ))
        .unwrap();

        assert_eq!(config.socket_path, PathBuf::from(SOCKET_PATH));
        assert_eq!(config.ttl_seconds, 60);
        assert_eq!(config.max_entries, 5);
        assert_eq!(config.op_path, OP_PATH);
        assert_eq!(config.op_timeout_seconds, 3);
        assert!(config.lock_memory);
    }

    #[test]
    fn missing_keys_take_their_defaults() {
        let config = Config::parse("ttl_seconds: 60\n").unwrap();
        let defaults = Config::default();

        assert_eq!(config.ttl_seconds, 60);
        assert_eq!(config.socket_path, defaults.socket_path);
        assert_eq!(config.max_entries, defaults.max_entries);
        assert_eq!(config.op_path, defaults.op_path);
        assert_eq!(config.op_timeout_seconds, defaults.op_timeout_seconds);
        assert_eq!(config.lock_memory, defaults.lock_memory);
    }

    #[test]
    fn value_of_the_wrong_type_is_an_error() {
        assert!(Config::parse("ttl_seconds: abc\n").is_err());
    }

    #[test]
    fn unknown_key_is_an_error() {
        let err = Config::parse("ttl_second: 60\n").unwrap_err();
        assert!(err.to_string().contains("ttl_second"), "{}", err);
        assert!(!err.to_string().contains('\n'), "{}", err);
    }

    #[test]
    fn no_home_directory_means_no_config_file() {
        assert_eq!(config_file_in(None), None);
    }

    #[test]
    fn missing_config_file_means_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::load_from(Some(dir.path().join("config.yaml"))).unwrap();
        assert_eq!(config.socket_path, Config::default().socket_path);
        assert_eq!(config.ttl_seconds, default_ttl_seconds());
    }

    #[test]
    fn config_file_that_cannot_be_checked_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be can't be read as one.
        let path = dir.path().join("config.yaml");
        std::fs::create_dir(&path).unwrap();
        let err = Config::load_from(Some(path)).unwrap_err();
        assert!(err.to_string().contains("failed to load"), "{}", err);
    }

    #[test]
    fn zero_op_timeout_is_rejected() {
        let err = Config::parse("op_timeout_seconds: 0\n").unwrap_err();
        assert!(err.to_string().contains("at least 1"), "{}", err);
        assert!(Config::parse("op_timeout_seconds: 1\n").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn socket_path_length_is_checked() {
        use std::os::unix::net::SocketAddr;

        let longest = format!("/{}", "a".repeat(MAX_SOCKET_PATH_LEN - 1));
        let too_long = format!("{}a", longest);
        // The limit is the one bind() and connect() apply.
        assert!(SocketAddr::from_pathname(&longest).is_ok());
        assert!(SocketAddr::from_pathname(&too_long).is_err());

        assert!(Config::parse(&format!("socket_path: {}\n", longest)).is_ok());
        let err = Config::parse(&format!("socket_path: {}\n", too_long)).unwrap_err();
        assert!(err.to_string().contains("must be at most"), "{}", err);
    }

    #[cfg(unix)]
    #[test]
    fn relative_socket_path_is_rejected() {
        for path in ["a/s", "op-cache.sock", "~/op-cache.sock"] {
            let err = Config::parse(&format!("socket_path: {}\n", path)).unwrap_err();
            assert!(
                err.to_string().contains("must be an absolute path"),
                "{}: {}",
                path,
                err
            );
        }
        assert!(Config::parse("socket_path: /run/user/1000/op-cache.sock\n").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn socket_path_without_file_name_is_rejected() {
        for path in ["/", "/run/.."] {
            let err = Config::parse(&format!("socket_path: {}\n", path)).unwrap_err();
            assert!(
                err.to_string().contains("must end in a file name"),
                "{}: {}",
                path,
                err
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn socket_path_that_names_a_daemon_file_is_rejected() {
        for path in ["/run/op-cache.pid", "/run/op-cache.log"] {
            let err = Config::parse(&format!("socket_path: {}\n", path)).unwrap_err();
            assert!(
                err.to_string().contains("must not end in .pid or .log"),
                "{}: {}",
                path,
                err
            );
        }
        // A name that is only a suffix has no extension, so nothing collides.
        for path in ["/run/.pid", "/run/.log"] {
            let config = Config::parse(&format!("socket_path: {}\n", path)).unwrap();
            assert_ne!(config.pid_path(), config.socket_path);
            assert_ne!(config.log_path(), config.socket_path);
        }
    }
}
