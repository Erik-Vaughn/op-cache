//! End-to-end tests that run the op-cache binary with a real daemon and a
//! fake `op`, all inside a temporary directory.

use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const REFERENCE: &str = "op://vault/item/field";
const SECRET: &str = "s3cret";

/// `run` arguments that print `$PLAIN`, and ones that print `$SECRET` and
/// `$PLAIN`, followed by what the platform's shell adds after them.
#[cfg(unix)]
const PRINT_PLAIN: &[&str] = &["run", "--", "sh", "-c", r#"printf %s "$PLAIN""#];
#[cfg(unix)]
const PRINT_BOTH: &[&str] = &[
    "run",
    "--",
    "sh",
    "-c",
    r#"printf '%s %s' "$SECRET" "$PLAIN""#,
];
#[cfg(unix)]
const LINE_END: &str = "";
#[cfg(windows)]
const PRINT_PLAIN: &[&str] = &["run", "--", "cmd", "/d", "/c", "echo", "%PLAIN%"];
#[cfg(windows)]
const PRINT_BOTH: &[&str] = &[
    "run", "--", "cmd", "/d", "/c", "echo", "%SECRET%", "%PLAIN%",
];
#[cfg(windows)]
const LINE_END: &str = "\r\n";

/// A temporary directory with a config that puts op-cache's files and its `op`
/// inside it. Dropping it stops any daemon still listening there.
struct Sandbox {
    dir: tempfile::TempDir,
    socket: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = socket_path(dir.path());
        let op = write_fake_op(dir.path());

        let config_dir = config_dir(dir.path());
        std::fs::create_dir_all(&config_dir).unwrap();
        // The daemon creates its own directory inside this one.
        #[cfg(windows)]
        std::fs::create_dir_all(dir.path().join(r"AppData\Local")).unwrap();
        // Single quotes keep YAML from reading backslashes as escapes.
        std::fs::write(
            config_dir.join("config.yaml"),
            format!(
                "socket_path: '{}'\nop_path: '{}'\n",
                socket.display(),
                op.display()
            ),
        )
        .unwrap();

        Self { dir, socket }
    }

    /// `op-cache` with `args`, using this sandbox's config. The user's own
    /// `OP_` settings and `op://` references are left out of its environment.
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_op-cache"));
        cmd.args(args).env("NO_COLOR", "1");
        #[cfg(unix)]
        cmd.env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"));
        // The config, pid, and log directories are all found from this.
        #[cfg(windows)]
        cmd.env("USERPROFILE", self.dir.path());
        for (name, value) in std::env::vars_os() {
            // Windows ignores case in variable names.
            let upper = name.to_ascii_uppercase();
            let is_op_var = if cfg!(windows) { &upper } else { &name }
                .as_encoded_bytes()
                .starts_with(b"OP_");
            if is_op_var || value.as_encoded_bytes().starts_with(b"op://") {
                cmd.env_remove(name);
            }
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Run `op-cache` with `args`, check that it succeeded, and return what it
    /// printed.
    fn stdout(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "op-cache {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn pid_path(&self) -> PathBuf {
        #[cfg(unix)]
        return self.socket.with_extension("pid");
        #[cfg(windows)]
        return self
            .dir
            .path()
            .join(r"AppData\Local\op-cache")
            .join(format!(
                "{}.pid",
                self.socket.file_name().unwrap().to_str().unwrap()
            ));
    }

    /// How many times the fake `op` has run.
    fn op_calls(&self) -> usize {
        std::fs::read_to_string(self.dir.path().join("op-calls"))
            .map(|calls| calls.lines().count())
            .unwrap_or(0)
    }

    /// Whether a daemon's socket file is there or its pid file holds a pid. A
    /// stopped daemon leaves the pid file empty. A Windows pipe is not a file,
    /// and looking for it would connect to it.
    fn daemon_files_exist(&self) -> bool {
        (cfg!(unix) && self.socket.exists())
            || std::fs::metadata(self.pid_path()).is_ok_and(|m| m.len() > 0)
    }

    /// Wait for the daemon to clean up its files as it stops.
    fn wait_for_cleanup(&self) {
        wait_until("the daemon's files to be cleaned up", || {
            !self.daemon_files_exist()
        });
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Stop a daemon that a failed test left running.
        let _ = self.command(&["stop"]).output();
    }
}

#[cfg(unix)]
fn socket_path(dir: &Path) -> PathBuf {
    dir.join("run").join("op-cache.sock")
}

/// Pipe names are shared by the whole machine, so each sandbox needs its own.
#[cfg(windows)]
fn socket_path(_dir: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    PathBuf::from(format!(
        r"\\.\pipe\op-cache-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

#[cfg(unix)]
fn config_dir(dir: &Path) -> PathBuf {
    dir.join("config").join("op-cache")
}

#[cfg(windows)]
fn config_dir(dir: &Path) -> PathBuf {
    dir.join(r"AppData\Roaming\op-cache\config")
}

/// Write a fake `op` that prints SECRET and adds a line to `op-calls` each time
/// it runs.
#[cfg(unix)]
fn write_fake_op(dir: &Path) -> PathBuf {
    let op = dir.join("op");
    // It is written by `sh` so that this process never holds it open for
    // writing: a process forked by another test at that moment would keep the
    // descriptor until it execs, and running the script would then fail with
    // ETXTBSY.
    let status = Command::new("sh")
        .arg("-c")
        .arg(r#"printf '#!/bin/sh\necho call >> "%s"\nprintf %%s %s\n' "$1" "$2" > "$3" && chmod 700 "$3""#)
        .arg("sh")
        .arg(dir.join("op-calls"))
        .arg(SECRET)
        .arg(&op)
        .status()
        .unwrap();
    assert!(status.success());
    op
}

/// Write a fake `op` that prints SECRET and adds a line to `op-calls` each time
/// it runs.
#[cfg(windows)]
fn write_fake_op(dir: &Path) -> PathBuf {
    let op = dir.join("op.cmd");
    // `set /p` prints without a newline but fails for lack of input, hence the
    // explicit exit code.
    std::fs::write(
        &op,
        format!(
            "@echo off\r\necho call>>\"%~dp0op-calls\"\r\n<nul set /p ={SECRET}\r\nexit /b 0\r\n"
        ),
    )
    .unwrap();
    op
}

/// Poll `done` until it holds, failing the test after five seconds.
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {}", what);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Connect to the daemon's socket and send nothing.
fn connect_idle(socket: &Path) -> impl Read + Send + 'static {
    #[cfg(unix)]
    return UnixStream::connect(socket).unwrap();
    #[cfg(windows)]
    return std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(socket)
        .unwrap();
}

/// Check that the other end closes `connection` within five seconds. The read
/// is on its own thread because a pipe opened this way has no read timeout.
fn assert_closed(mut connection: impl Read + Send + 'static) {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || sender.send(connection.read(&mut [0; 1])));
    let read = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("timed out waiting for the connection to close");
    assert_eq!(read.unwrap(), 0);
}

#[test]
fn commands_report_when_no_daemon_is_running() {
    let sandbox = Sandbox::new();

    for command in ["status", "stats", "clear", "stop"] {
        assert_eq!(
            sandbox.stdout(&[command]),
            "daemon not running\n",
            "{}",
            command
        );
    }
    // None of them starts a daemon.
    assert!(!sandbox.daemon_files_exist());
}

#[test]
fn read_starts_a_daemon_and_caches() {
    let sandbox = Sandbox::new();

    for _ in 0..2 {
        let output = sandbox.run(&["read", REFERENCE]);
        assert!(output.status.success(), "{:?}", output);
        assert_eq!(output.stdout, SECRET.as_bytes());
        // A read that bypassed the cache would say so here.
        assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    }
    assert_eq!(sandbox.op_calls(), 1);

    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&sandbox.socket)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let pid = std::fs::read_to_string(sandbox.pid_path()).unwrap();
    assert_eq!(
        sandbox.stdout(&["status"]),
        format!("daemon running (pid {})\n", pid.trim())
    );

    let stats = sandbox.stdout(&["stats"]);
    for line in [
        "  Entries:  1",
        "  Hits:     1",
        "  Misses:   1",
        "  Hit Rate: 50.0%",
    ] {
        assert!(stats.lines().any(|l| l == line), "{}", stats);
    }

    assert_eq!(sandbox.stdout(&["clear"]), "cache cleared\n");
    let stats = sandbox.stdout(&["stats"]);
    assert!(stats.lines().any(|l| l == "  Entries:  0"), "{}", stats);

    // A connection still open when the daemon stops is closed, not left
    // waiting.
    let idle = connect_idle(&sandbox.socket);

    assert_eq!(sandbox.stdout(&["stop"]), "daemon stopped\n");
    assert_closed(idle);
    sandbox.wait_for_cleanup();
}

#[test]
fn run_substitutes_references() {
    let sandbox = Sandbox::new();

    // With no reference in the environment, `run` starts no daemon.
    let output = sandbox
        .command(PRINT_PLAIN)
        .env("PLAIN", "hello")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(output.stdout, format!("hello{LINE_END}").as_bytes());
    assert!(!sandbox.daemon_files_exist());

    let output = sandbox
        .command(PRINT_BOTH)
        .env("SECRET", REFERENCE)
        .env("PLAIN", "hello")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(
        output.stdout,
        format!("{SECRET} hello{LINE_END}").as_bytes()
    );

    assert_eq!(sandbox.stdout(&["stop"]), "daemon stopped\n");
    sandbox.wait_for_cleanup();
}

#[test]
fn foreground_daemon_stops_cleanly() {
    let sandbox = Sandbox::new();
    let daemon = sandbox
        .command(&["daemon-foreground"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("the daemon to listen", || {
        sandbox.stdout(&["status"]).starts_with("daemon running")
    });

    let second = sandbox.run(&["daemon-foreground"]);
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("another daemon is already running"),
        "{}",
        stderr
    );

    let output = sandbox.run(&["read", REFERENCE]);
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(output.stdout, SECRET.as_bytes());

    // SIGTERM is how a service manager stops the daemon. Windows has no such
    // signal, so `stop` is used there.
    #[cfg(unix)]
    // SAFETY: kill takes only a pid and a signal number.
    assert_eq!(
        unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    #[cfg(windows)]
    assert_eq!(sandbox.stdout(&["stop"]), "daemon stopped\n");

    let output = daemon.wait_with_output().unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    sandbox.wait_for_cleanup();

    let log = String::from_utf8_lossy(&output.stderr);
    let stopped_by = if cfg!(unix) {
        "termination signal received"
    } else {
        "shutdown request received"
    };
    assert!(log.contains(stopped_by), "{}", log);
    // Requests are logged at debug level, including the one that stored the
    // secret, but the secret itself never is.
    assert!(log.contains("received request"), "{}", log);
    assert!(!log.contains(SECRET), "{}", log);
}

/// A daemon killed outright leaves its pid file behind.
#[cfg(windows)]
#[test]
fn read_starts_a_new_daemon_after_one_is_killed() {
    let sandbox = Sandbox::new();
    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);
    let killed = std::fs::read_to_string(sandbox.pid_path()).unwrap();

    let output = Command::new("taskkill")
        .args(["/F", "/PID", killed.trim()])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    wait_until("the killed daemon to be gone", || {
        sandbox.stdout(&["status"]) == "daemon not running\n"
    });
    assert!(sandbox.pid_path().exists());

    assert_eq!(sandbox.stdout(&["read", REFERENCE]), SECRET);
    assert_ne!(std::fs::read_to_string(sandbox.pid_path()).unwrap(), killed);
    // The new daemon's cache starts empty.
    assert_eq!(sandbox.op_calls(), 2);
}
