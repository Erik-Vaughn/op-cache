//! End-to-end tests that run the op-cache binary with a real daemon and a
//! fake `op`, all inside a temporary directory.

use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const REFERENCE: &str = "op://vault/item/field";
const SECRET: &str = "s3cret";

/// A temporary directory with a config that puts op-cache's socket and its
/// `op` inside it. Dropping it stops any daemon still listening there.
struct Sandbox {
    dir: tempfile::TempDir,
    socket: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("run").join("op-cache.sock");
        let op = dir.path().join("op");

        // The fake `op` prints SECRET and adds a line to `op-calls` each time
        // it runs. It is written by `sh` so that this process never holds it
        // open for writing: a process forked by another test at that moment
        // would keep the descriptor until it execs, and running the script
        // would then fail with ETXTBSY.
        let status = Command::new("sh")
            .arg("-c")
            .arg(r#"printf '#!/bin/sh\necho call >> "%s"\nprintf %%s %s\n' "$1" "$2" > "$3" && chmod 700 "$3""#)
            .arg("sh")
            .arg(dir.path().join("op-calls"))
            .arg(SECRET)
            .arg(&op)
            .status()
            .unwrap();
        assert!(status.success());

        let config_dir = dir.path().join("config").join("op-cache");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.yaml"),
            format!(
                "socket_path: \"{}\"\nop_path: \"{}\"\n",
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
        cmd.args(args)
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("NO_COLOR", "1");
        for (name, value) in std::env::vars_os() {
            if name.as_bytes().starts_with(b"OP_") || value.as_bytes().starts_with(b"op://") {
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
        self.socket.with_extension("pid")
    }

    /// How many times the fake `op` has run.
    fn op_calls(&self) -> usize {
        std::fs::read_to_string(self.dir.path().join("op-calls"))
            .map(|calls| calls.lines().count())
            .unwrap_or(0)
    }

    /// Wait for the daemon to remove its socket and pid file as it stops.
    fn wait_for_cleanup(&self) {
        wait_until("the socket and pid file to be removed", || {
            !self.socket.exists() && !self.pid_path().exists()
        });
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Stop a daemon that a failed test left running.
        let _ = self.command(&["stop"]).output();
    }
}

/// Poll `done` until it holds, failing the test after five seconds.
fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {}", what);
        std::thread::sleep(Duration::from_millis(20));
    }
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
    assert!(!sandbox.socket.exists());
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

    let mode = std::fs::metadata(&sandbox.socket)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let pid = std::fs::read_to_string(sandbox.pid_path()).unwrap();
    assert_eq!(
        sandbox.stdout(&["status"]),
        format!("daemon running (pid {})\n", pid.trim())
    );

    let stats = sandbox.stdout(&["stats"]);
    for line in ["  Entries: 1", "  Hits:    1", "  Misses:  1"] {
        assert!(stats.lines().any(|l| l == line), "{}", stats);
    }

    assert_eq!(sandbox.stdout(&["clear"]), "cache cleared\n");
    let stats = sandbox.stdout(&["stats"]);
    assert!(stats.lines().any(|l| l == "  Entries: 0"), "{}", stats);

    // A connection still open when the daemon stops is closed, not left
    // waiting.
    let mut idle = UnixStream::connect(&sandbox.socket).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    assert_eq!(sandbox.stdout(&["stop"]), "daemon stopped\n");
    assert_eq!(idle.read(&mut [0; 1]).unwrap(), 0);
    sandbox.wait_for_cleanup();
}

#[test]
fn run_substitutes_references() {
    let sandbox = Sandbox::new();

    // With no reference in the environment, `run` starts no daemon.
    let output = sandbox
        .command(&["run", "--", "sh", "-c", r#"printf %s "$PLAIN""#])
        .env("PLAIN", "hello")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(output.stdout, b"hello");
    assert!(!sandbox.socket.exists());

    let output = sandbox
        .command(&[
            "run",
            "--",
            "sh",
            "-c",
            r#"printf '%s %s' "$SECRET" "$PLAIN""#,
        ])
        .env("SECRET", REFERENCE)
        .env("PLAIN", "hello")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(output.stdout, format!("{} hello", SECRET).as_bytes());

    assert_eq!(sandbox.stdout(&["stop"]), "daemon stopped\n");
    sandbox.wait_for_cleanup();
}

#[test]
fn foreground_daemon_stops_cleanly_on_sigterm() {
    let sandbox = Sandbox::new();
    let daemon = sandbox
        .command(&["daemon-foreground"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("the daemon to listen", || {
        UnixStream::connect(&sandbox.socket).is_ok()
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

    // SAFETY: kill takes only a pid and a signal number.
    assert_eq!(
        unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    let output = daemon.wait_with_output().unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    sandbox.wait_for_cleanup();

    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("termination signal received"), "{}", log);
    // Requests are logged at debug level, including the one that stored the
    // secret, but the secret itself never is.
    assert!(log.contains("received request"), "{}", log);
    assert!(!log.contains(SECRET), "{}", log);
}
