use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Deserialize;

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

    /// Lock the daemon's memory so secrets are never swapped to disk. Takes
    /// effect only when the RLIMIT_MEMLOCK hard limit is unlimited; otherwise
    /// the daemon logs a warning and runs unlocked.
    #[serde(default)]
    pub lock_memory: bool,
}

/// Prefer `$XDG_RUNTIME_DIR` (a per-user 0700 tmpfs); otherwise use a
/// per-user directory under `/tmp`. Either way op-cache gets a directory of
/// its own, which `fsutil::ensure_private_dir` creates with mode 0700. One
/// that already exists and isn't private, such as a `/tmp/op-cache-<uid>`
/// made by another user, is refused.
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

/// The longest path a Unix socket can be bound to: the size of
/// `sockaddr_un.sun_path`, less its terminating NUL. 107 bytes on Linux.
const MAX_SOCKET_PATH_LEN: usize = std::mem::size_of::<libc::sockaddr_un>()
    - std::mem::offset_of!(libc::sockaddr_un, sun_path)
    - 1;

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

        // The background daemon runs from `/`, so a relative path would name
        // a different file there than in the client.
        if !config.socket_path.is_absolute() {
            anyhow::bail!(
                "socket_path must be an absolute path, not {:?}",
                config.socket_path
            );
        }

        // The socket, pid file, and log file are named after the last part of
        // the path and live in the directory above it, so `/` or a path ending
        // in `..` can't hold them.
        if config.socket_path.file_name().is_none() {
            anyhow::bail!(
                "socket_path must end in a file name, not {:?}",
                config.socket_path
            );
        }

        // A longer path can't be bound or connected to, so a daemon could
        // never start.
        let len = config.socket_path.as_os_str().len();
        if len > MAX_SOCKET_PATH_LEN {
            anyhow::bail!(
                "socket_path must be at most {} bytes long, not {}: {:?}",
                MAX_SOCKET_PATH_LEN,
                len,
                config.socket_path
            );
        }

        // `op` gets this long to answer, so 0 would fail every read.
        if config.op_timeout_seconds == 0 {
            anyhow::bail!("op_timeout_seconds must be at least 1");
        }

        Ok(config)
    }

    /// Directory that holds the socket, pid file, and log file. `parse` only
    /// accepts an absolute socket path that ends in a file name, so it always
    /// has a parent; if one doesn't, this is `/`, never a relative path.
    pub fn socket_dir(&self) -> &Path {
        self.socket_path.parent().unwrap_or(Path::new("/"))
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
    fn file_with_every_key_is_parsed() {
        let config = Config::parse(
            "socket_path: /run/user/1000/op-cache/op-cache.sock\n\
             ttl_seconds: 60\n\
             max_entries: 5\n\
             op_path: /usr/local/bin/op\n\
             op_timeout_seconds: 3\n\
             lock_memory: true\n",
        )
        .unwrap();

        assert_eq!(
            config.socket_path,
            PathBuf::from("/run/user/1000/op-cache/op-cache.sock")
        );
        assert_eq!(config.ttl_seconds, 60);
        assert_eq!(config.max_entries, 5);
        assert_eq!(config.op_path, "/usr/local/bin/op");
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
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let err = Config::load_from(Some(file.join("config.yaml"))).unwrap_err();
        assert!(err.to_string().contains("failed to load"), "{}", err);
    }

    #[test]
    fn zero_op_timeout_is_rejected() {
        let err = Config::parse("op_timeout_seconds: 0\n").unwrap_err();
        assert!(err.to_string().contains("at least 1"), "{}", err);
        assert!(Config::parse("op_timeout_seconds: 1\n").is_ok());
    }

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
}
