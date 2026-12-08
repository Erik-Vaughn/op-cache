# Changelog

## Unreleased

### Changed
- The cache now holds at most 64 MiB of keys and values in total, besides the `max_entries` limit. When it's full, the entries closest to expiring are dropped to make room.

### Fixed
- Cache entries are now also partitioned by the names of any `OP_SESSION_*` variables and, on Linux, by the contents of `op`'s config file, which records the account you most recently signed in to. After you sign in to another account, a read without `--account` or `OP_ACCOUNT` no longer returns a value cached under the previous one. The token values are left out, so signing in to the same account again keeps using the cache. Because the cache key format changed, entries cached by an earlier version are not reused.
- The TTL now counts time the machine spends asleep. On Linux it was measured with a clock that stops during sleep, so a secret cached before the machine slept was still served after it woke, for whatever was left of its TTL. Entries now expire by the wall clock as well, whichever comes first, so setting the clock back doesn't extend them.
- A daemon left running by another version of op-cache is now replaced by the next `read` or `run` that uses the cache. Before, it kept running after an upgrade, with the old behavior, and if its messages had changed, every read bypassed the cache until you stopped it. The new daemon starts with an empty cache.
- A daemon starting while another is stopping can no longer end up running alongside a second daemon, or give up and leave none running. The pid file is now emptied instead of deleted when the daemon stops, and a new daemon waits up to a second for the lock while nothing is listening.
- On Windows, `%LOCALAPPDATA%\op-cache` is now refused if it grants access to anyone besides you, SYSTEM, and Administrators. Before, only its owner was checked, so another user with access to the folder could read or change the log, or lock the pid file so no daemon could start. Remove a refused folder, and op-cache creates it again.
- References with `?attribute=totp` or `?attr=totp` are no longer cached. `op` treats `totp` like `otp`, so a one-time password read that way could be served from the cache after it expired.
- On Linux, a `socket_path` ending in `.pid` or `.log` is now refused when the config loads. The daemon's pid or log file had the same path as its socket, so the daemon couldn't start.
- On Linux, an `XDG_RUNTIME_DIR` too long for a socket path is now ignored in favor of the `/tmp` default. Before, the daemon couldn't start without a config file, and with one, every command failed over a `socket_path` you hadn't set.

## 0.3.0

### Upgrading from 0.2.0
Run `op-cache stop` before upgrading. The default socket has moved from `/tmp/op-cache.sock`, so the new version can't reach a daemon started by 0.2.0, which would otherwise keep its cached secrets (24-hour default TTL) until it's killed or the machine restarts. If you've already upgraded, stop it with `pkill -f 'op-cache daemon$'`. This also stops a new daemon, which restarts on the next read.

### Added
- Windows support. The client and daemon talk over a named pipe that only the same user can use, and both check that the other end runs as that user at the same elevation. The pid and log files live in `%LOCALAPPDATA%\op-cache`, and the config file is `%APPDATA%\op-cache\config\config.yaml`. The entries below that mention sockets, UIDs, file modes, signals, or `fork` describe Linux. On Windows:
  - `run` waits for the command and exits with its exit code, and a secret it puts in the environment must be valid UTF-8;
  - `socket_path` names a pipe, such as `\\.\pipe\op-cache`;
  - `lock_memory` only logs a warning;
  - the daemon keeps its heap out of Windows error reports.

### Security
- The socket, pid file, and log file now live in a private per-user directory (`$XDG_RUNTIME_DIR/op-cache`, falling back to `/tmp/op-cache-<uid>`) instead of `/tmp`. The directory is created 0700 and a socket directory that is a symlink, owned by another user, or writable by others is refused. The pid and log files are opened 0600 with `O_NOFOLLOW`.
- The client and daemon verify the socket peer's UID before exchanging secrets.
- Cached values and wire buffers are zeroized. Cached values are wiped from memory as soon as they're cleared, evicted, or replaced, and within 30 seconds of expiring. The daemon disables core dumps, marks itself non-dumpable on Linux, and can `mlockall` with `lock_memory: true` when `RLIMIT_MEMLOCK` is unlimited (otherwise it logs a warning and runs unlocked).
- Secret values are redacted from `Debug` output (the foreground daemon logged them at debug level).
- The daemon is started without any `OP_` environment variables, so it no longer keeps a copy of the starting client's service-account, Connect, or session token.
- Update `bytes` to 1.11.1 (GHSA-434x-w66g-qw3r).
- Update `anyhow`, `tokio`, and `rustix` past unsoundness advisories RUSTSEC-2026-0190, RUSTSEC-2026-0386, and RUSTSEC-2026-0486, and replace the yanked `pin-project-lite` 0.2.16.

### Changed
- Default `ttl_seconds` is now 900 (was 86400).
- References with `?attribute=otp` (or the short form `?attr=otp`) are never cached.
- `op read` is called with `--no-newline` and its output is no longer trimmed, so multi-line secrets keep their exact bytes.
- A running daemon is detected by connecting to its socket instead of checking the pid, so a stale or recycled pid no longer blocks a restart.
- Requests to the daemon time out after 2 seconds instead of waiting indefinitely.
- `read` and `run` no longer fail when the cache daemon can't be started or reached, times out, or its socket directory isn't safe to use (for example, `/tmp/op-cache-<uid>` created by another user). They print a warning once per command and run `op read` directly. `status`, `stats`, `clear`, and `stop` report the error if the socket directory isn't safe to use or a running daemon can't be used.
- Errors after the client has connected to the daemon are reported as `daemon request failed` instead of `failed to connect to daemon`.
- When the cache reaches `max_entries`, the entry closest to expiring is evicted, so a new secret is always cached. Before, a new secret could be turned away while older ones were kept.
- These are rejected when the config is loaded:
  - an unknown key, so a misspelled setting is reported instead of silently left at its default;
  - a relative `socket_path`, which the background daemon couldn't use because it runs from `/`;
  - a `socket_path` that doesn't end in a file name, such as `/`;
  - a `socket_path` longer than a socket allows (107 bytes on Linux), which made every command wait 5 seconds for a daemon that couldn't start;
  - `op_timeout_seconds: 0`, which made every `op read` time out.
- Errors reading or parsing the config file name the file and fit on one line. A config file whose directory can't be read is reported instead of being treated as missing.
- The config file is parsed with `serde-saphyr` instead of the deprecated `serde_yaml`.
- Requires Rust 1.89 or later.
- `stats` and `clear` no longer start the daemon; if it isn't running they print `daemon not running`.

### Fixed
- Cache entries are now also partitioned by service-account token (`OP_SERVICE_ACCOUNT_TOKEN`), Connect server (`OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`), and config directory (`OP_CONFIG_DIR`), so a value read under one 1Password identity is never served under another. The daemon receives only a hash of these settings. Because the cache key format changed, entries cached by an earlier version are not reused.
- Identity settings that aren't valid UTF-8, such as an `OP_CONFIG_DIR` path, are no longer treated as unset, so they get their own cache entries instead of sharing those of the default identity.
- The daemon shuts down cleanly on SIGTERM, clearing the cache and removing its socket and pid file.
- The daemon only removes a leftover socket at `socket_path`. If a regular file, directory, or symlink is there, it refuses to start instead of deleting it.
- Two daemons can no longer be started at once; the pid file is locked, and a second daemon exits without replacing the first one's socket or clearing its log.
- Errors that stop the background daemon from starting are written to its log file, and the client's timeout error names that file.
- `read` and `run` no longer alter secret values that aren't valid UTF-8, such as binary file attachments. Invalid bytes were replaced with U+FFFD before the value was returned and cached.
- `run` passes command arguments, and environment variable names and values, that aren't valid UTF-8 to the command unchanged. Such arguments were refused and such variables were dropped. It stops with an error naming the variable if an `op://` reference isn't valid UTF-8 or a secret contains a NUL byte.
- When `op read` times out, the `op` process is killed instead of being left running.
- Starting the daemon no longer leaves a defunct `op-cache` process under the command `run` executes. A daemon launcher that fails at any step before the daemon process exists is reported at once instead of after 5 seconds, and a failed fork says why.
- If no home directory can be found, no config file is read; previously `./~/.config/op-cache/config.yaml` in the current directory was used.
- The daemon's log file no longer contains terminal color codes.

## 0.2.0

### Added
- `--account` flag on `read` and `run` subcommands to target a specific 1Password account.
- Ambient `OP_ACCOUNT` environment variable is now included in cache key computation, preventing cross-account cache collisions.

### Fixed
- Cache entries are now partitioned by effective account (explicit `--account` or `OP_ACCOUNT` env var), fixing a bug where the same reference on different accounts could return a stale secret from the wrong account.

## 0.1.0

- Initial release: daemon-based caching proxy for `op read`, with `read`, `run`, `status`, `stats`, `clear`, and `stop` subcommands.
