//! Helpers that let the unit tests run on every system.

use std::io;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::platform::ipc;

/// A temporary directory and a daemon endpoint that no other test uses.
///
/// On Windows a pipe is not a file, and its pid and log files are in the
/// user's own app folder, so dropping this removes them. Declare it before
/// anything that holds one of those files open.
pub struct TestDir {
    dir: tempfile::TempDir,
    socket: PathBuf,
}

impl TestDir {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let socket = dir.path().join("op-cache.sock");
        #[cfg(windows)]
        let socket = unique_pipe();

        let this = Self { dir, socket };
        // Clients check this folder before they connect, and only a daemon
        // creates it.
        #[cfg(windows)]
        crate::platform::fs::ensure_private_dir(&this.config().socket_dir()).unwrap();
        this
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The default config with this test's endpoint.
    pub fn config(&self) -> Config {
        Config {
            socket_path: self.socket.clone(),
            ..Config::default()
        }
    }

    /// An `op_path` that prints its arguments and a newline.
    pub fn echo_op(&self) -> String {
        #[cfg(unix)]
        return "echo".to_string();
        #[cfg(windows)]
        return self.script("echo-op.cmd", "@echo %*\r\n");
    }

    /// An `op_path` that always fails.
    pub fn failing_op(&self) -> String {
        #[cfg(unix)]
        return "false".to_string();
        #[cfg(windows)]
        return self.script("failing-op.cmd", "@exit /b 1\r\n");
    }

    #[cfg(windows)]
    fn script(&self, name: &str, contents: &str) -> String {
        let path = self.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    }
}

#[cfg(windows)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let config = self.config();
        let _ = std::fs::remove_file(config.pid_path());
        let _ = std::fs::remove_file(config.log_path());
    }
}

#[cfg(windows)]
fn unique_pipe() -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    PathBuf::from(format!(
        r"\\.\pipe\op-cache-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ))
}

/// A listener standing in for the daemon. It needs a Tokio runtime.
///
/// On Unix this is a plain socket, because `ipc::Listener::bind` changes the
/// umask of the whole process, which tests on other threads share.
pub struct TestListener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(windows)]
    inner: ipc::Listener,
}

impl TestListener {
    pub fn bind(path: &Path) -> Self {
        Self {
            #[cfg(unix)]
            inner: tokio::net::UnixListener::bind(path).unwrap(),
            #[cfg(windows)]
            inner: ipc::Listener::bind(path).unwrap(),
        }
    }

    pub async fn accept(&mut self) -> io::Result<ipc::ServerStream> {
        #[cfg(unix)]
        return self.inner.accept().await.map(|(stream, _)| stream);
        #[cfg(windows)]
        return self.inner.accept().await;
    }
}
