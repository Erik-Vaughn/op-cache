# op-cache

A fast caching proxy for 1Password CLI `op read` commands.

## Why?

`op read` is slow (~200-500ms) because it needs to communicate with the 1Password desktop app. If you're reading the same secret multiple times (e.g., in scripts), this adds up.

`op-cache` maintains a local daemon that caches secrets in memory, reducing repeated reads to ~1-2ms.

## Installation

```bash
cargo install --path .
```

Or build manually:

```bash
cargo build --release
# Binary at target/release/op-cache (op-cache.exe on Windows)
```

op-cache runs on Linux and Windows.

On Windows, run `op-cache stop` before you reinstall. Windows can't replace a running program, so `cargo install` fails with "Access is denied" while the daemon is running. A `read` or `run` that uses the cache starts the daemon again, so don't run either until the install finishes.

## Usage

```bash
# Read a secret (auto-starts daemon if needed)
op-cache read op://vault/item/field

# Check daemon status
op-cache status

# View cache statistics
op-cache stats

# Clear the cache
op-cache clear

# Stop the daemon
op-cache stop
```

After you upgrade or downgrade op-cache, the next `read` or `run` that uses the cache stops a daemon left running by the other version and starts a new one with an empty cache.

`read` prints the secret's exact bytes and nothing after them, like `op read --no-newline`. If you need a trailing newline, use `op-cache read op://vault/item/field && echo`.

### Running Commands with Secrets

`op-cache run` scans your environment for variables whose values start with `op://`, resolves them through the cache (up to 8 at a time), then runs your command. On Linux the command replaces the `op-cache` process (via `exec`). Windows can't replace a process, so `op-cache` waits for the command, leaves Ctrl+C to it, and exits with its exit code. Other variables, including ones whose names or values aren't valid Unicode, are passed through unchanged. The command isn't run if a reference fails to resolve, an `op://` value isn't valid UTF-8, or a secret contains a NUL byte, which an environment variable can't hold. On Windows, a secret used this way must also be valid UTF-8. The error names the reference or variable.

```bash
# Run a command with secrets in env vars (Linux shell)
export DATABASE_URL="op://Private/DB/url"
export API_KEY="op://Private/API/token"
op-cache run -- ./my-app

# Works with any command
op-cache run -- env | grep SECRET
op-cache run -- docker compose up
```

In PowerShell:

```powershell
$env:API_KEY = "op://Private/API/token"
op-cache run -- .\my-app.exe
```

### Example

```bash
$ op-cache read op://Private/API/token && echo
sk-abc123...

$ op-cache stats
Cache Statistics:
  Entries:  1
  Hits:     0
  Misses:   1
  Hit Rate: 0.0%

$ op-cache read op://Private/API/token && echo  # Cache hit - fast!
sk-abc123...

$ op-cache stats
Cache Statistics:
  Entries:  1
  Hits:     1
  Misses:   1
  Hit Rate: 50.0%
```

## How It Works

```
┌─────────────┐   Unix socket (Linux)  ┌─────────────┐
│  op-cache   │◄──────────────────────►│   Daemon    │
│  (client)   │  named pipe (Windows)  │  (cache)    │
└──────┬──────┘                        └─────────────┘
       │
       │ cache miss
       ▼
┌─────────────┐
│   op read   │
└─────────────┘
```

1. Client checks daemon cache for the secret
2. On cache hit: return immediately
3. On cache miss: client runs `op read`, stores result in cache, returns value
4. The first `read` or `run` that needs the daemon starts it
5. If the daemon can't be started, doesn't answer within 2 seconds, or the directory for its files isn't safe to use, the client prints a warning and runs `op read` directly, so a broken cache never breaks a read. A socket or pipe that fails the check on who is serving it (see Security Notes) is reported as an error instead

The client (not the daemon) executes `op read`. This ensures proper access to your desktop session and 1Password app integration.

## Configuration

Config file:

- Linux: `$XDG_CONFIG_HOME/op-cache/config.yaml` (usually `~/.config/op-cache/config.yaml`)
- Windows: `%APPDATA%\op-cache\config\config.yaml`

If no home directory can be found, no config file is read and the defaults are used.

```yaml
# socket_path: see below for the default and the rules on each system
ttl_seconds: 900        # Cache TTL (default: 15 minutes)
max_entries: 1000       # Max cached secrets
op_path: op             # Path to op CLI
op_timeout_seconds: 30  # Timeout for op commands, in seconds (at least 1)
lock_memory: false      # Linux only: mlockall the daemon so secrets never reach swap
```

All settings are optional - sensible defaults are used. A key not listed above is an error, so a misspelled setting isn't silently ignored.

### `socket_path` on Linux

The default is `$XDG_RUNTIME_DIR/op-cache/op-cache.sock`, or `/tmp/op-cache-<uid>/op-cache.sock` if `XDG_RUNTIME_DIR` is unset, relative, or too long for a socket path.

`socket_path` must be an absolute path ending in a file name, of at most 107 bytes (the limit for a socket on Linux); `~` is not expanded. It can't end in `.pid` or `.log`, because the pid and log files are named by replacing its extension with those. The socket, pid file, and log file live in the same directory, which must be a real directory (not a symlink), owned by you, and not writable by anyone else (a `/tmp/op-cache.sock` path from an older config is refused for that reason). If the directory doesn't exist, `op-cache` creates it, and any missing parent directories, with mode 0700.

### `socket_path` on Windows

`socket_path` names a pipe. The default is `\\.\pipe\op-cache-<your SID>`, with `-elevated` added in an elevated process, so elevated and non-elevated commands each use their own daemon.

A custom value must start with `\\.\pipe\`, be at most 256 UTF-16 units long (characters such as emoji count as two), and have a name after the prefix that works as a file name (none of `\ / : * ? " < > |` or control characters). In YAML, leave it unquoted or use single quotes, because double quotes treat backslashes as escapes.

The pid and log files are named after the pipe and live in `%LOCALAPPDATA%\op-cache`, which must be a real directory (not a link or junction), owned by you, that grants access to no one besides you, SYSTEM, and Administrators. If it doesn't exist, `op-cache` creates it with access for you only.

### `lock_memory`

On Windows, `lock_memory: true` only writes a warning to the log file, and memory isn't locked.

On Linux, `lock_memory: true` only takes effect when the `RLIMIT_MEMLOCK` hard limit is unlimited, because every secret the daemon later receives must be locked too. With a finite limit (8 MiB on many systems) the daemon writes a warning to its log file and runs unlocked. To use it, make the limit unlimited, for example with `LimitMEMLOCK=infinity` in a systemd unit or a `memlock unlimited` line in `/etc/security/limits.conf`.

## Performance

| Operation | Latency |
|-----------|---------|
| Cache hit | ~1-2ms |
| Cache miss | ~200-500ms (op read time) |
| Cold start | ~50ms (daemon spawn) |

Values larger than about 10 MiB aren't cached, so every read of one runs `op read`. The cache holds at most 64 MiB in total; when it's full, the entries closest to expiring are dropped to make room.

## Security Notes

- Secrets are kept in the daemon's memory, never in a file. Unless `lock_memory` takes effect, the system can swap that memory to disk
- On Linux, the socket, pid file, and log file are created 0600, in a directory only you can write to. On Windows, the pipe is open to you only, and the pid and log files take their access from their folder (see Configuration)
- Both sides check who is at the other end before exchanging any secret, so a client never sends a secret to another user's process. Linux compares the socket peer's UID (`SO_PEERCRED`). Windows checks the pipe's owner and the other process's identity, and also requires both processes to have the same elevation
- Cached values are kept separate for each 1Password identity: the account (`--account` or `OP_ACCOUNT`), service-account token (`OP_SERVICE_ACCOUNT_TOKEN`), Connect server (`OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`), config directory (`OP_CONFIG_DIR`), the names of any `OP_SESSION_*` variables, and on Linux the contents of `op`'s config file. These settings are hashed into the cache key; the daemon never receives the tokens.
- Without `--account` or `OP_ACCOUNT`, `op` uses the account you most recently signed in to, which it records in its config file. On Linux, signing in to another account changes that file, so op-cache stops serving values cached under the previous one. 1Password doesn't document where `op` keeps that file on Windows, so op-cache doesn't read it there: if you use more than one account on Windows, set `OP_ACCOUNT` or pass `--account`, or run `op-cache clear` after switching accounts.
- Secrets expire after the TTL (default 15 minutes), which counts time the machine spends asleep, so a secret whose TTL ran out during sleep is never served after waking. Cached values are wiped from memory within 30 seconds of expiring, or of waking if they expired during sleep, and at once when they're evicted or replaced or `op-cache clear` clears them
- On Linux, the daemon disables core dumps, marks itself non-dumpable, and (with `lock_memory`) locks its pages. On Windows, it keeps its heap, where the secrets are, out of Windows error reports
- References with `?attribute=otp` or `?attr=otp` are never cached, including when `totp` is written in place of `otp`
- Secret values are never written to the log, even at debug level
- The daemon stops cleanly on `op-cache stop`, and on Linux also at system shutdown. On Windows the background daemon has no console to notify it, so sign-out or shutdown simply ends the process

What this does not protect against: any process running as your user can still ask the daemon for a secret it can name, without a 1Password prompt, until the TTL expires or you run `op-cache clear` - the cache outlives your 1Password lock state. Such a process can also store a value of its own under a reference, and `read` and `run` then use it in place of the real secret until it expires or you run `op-cache clear`. Plaintext copies also exist briefly in the client process and in kernel socket and pipe buffers. The client doesn't wipe its copies: `read` exits as soon as it has written the value, and on Linux `run` replaces itself with your command, which hands its memory back to the kernel. On Windows, `run` keeps its copies in memory until your command exits. Some copies, such as those the standard library makes to start the command, are out of its reach anyway.

## License

MIT
