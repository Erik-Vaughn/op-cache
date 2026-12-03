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
# Binary at target/release/op-cache
```

op-cache is built and tested on Linux. The code has branches for macOS and the BSDs, but they haven't been tested.

## Usage

```bash
# Read a secret (auto-starts daemon if needed); the value is printed exactly, with no trailing newline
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

`read` prints the secret's exact bytes and nothing after them, like `op read --no-newline`. If you need a trailing newline, use `op-cache read op://vault/item/field && echo`.

### Running Commands with Secrets

`op-cache run` scans your environment for variables whose values start with `op://`, resolves them through the cache (up to 8 at a time), then replaces the current process with your command (via `exec`). Other variables, including ones whose names or values aren't valid UTF-8, are passed through unchanged. The command isn't run if a reference fails to resolve, an `op://` value isn't valid UTF-8, or a secret contains a NUL byte, which an environment variable can't hold. The error names the reference or variable.

```bash
# Run a command with secrets in env vars
export DATABASE_URL="op://Private/DB/url"
export API_KEY="op://Private/API/token"
op-cache run -- ./my-app

# Works with any command
op-cache run -- env | grep SECRET
op-cache run -- docker compose up
```

### Example

```bash
$ op-cache read op://Private/API/token && echo
sk-abc123...

$ op-cache stats
Cache Statistics:
  Entries: 1
  Hits:    0
  Misses:  1
  Hit Rate: 0.0%

$ op-cache read op://Private/API/token && echo  # Cache hit - fast!
sk-abc123...

$ op-cache stats
Cache Statistics:
  Entries: 1
  Hits:    1
  Misses:  1
  Hit Rate: 50.0%
```

## How It Works

```
┌─────────────┐                      ┌─────────────┐
│  op-cache   │◄─── Unix Socket ────►│   Daemon    │
│  (client)   │  (private directory) │  (cache)    │
└──────┬──────┘                      └─────────────┘
       │
       │ cache miss
       ▼
┌─────────────┐
│   op read   │
└─────────────┘
```

1. Client checks daemon cache for the secret
2. On cache hit: return immediately (~1-2ms)
3. On cache miss: client runs `op read`, stores result in cache, returns value
4. The first `read` or `run` that needs the daemon starts it
5. If the daemon can't be started, doesn't answer within 2 seconds, or its socket directory isn't safe to use, the client prints a warning and runs `op read` directly, so a broken cache never breaks a read. A socket served by another user's process is reported as an error instead

The client (not the daemon) executes `op read`. This ensures proper access to your desktop session and 1Password app integration.

## Configuration

Config file: `$XDG_CONFIG_HOME/op-cache/config.yaml` (usually `~/.config/op-cache/config.yaml`). If no home directory can be found, no config file is read and the defaults are used.

```yaml
socket_path: /run/user/1000/op-cache/op-cache.sock  # Default: $XDG_RUNTIME_DIR/op-cache/op-cache.sock,
                                                    # or /tmp/op-cache-<uid>/op-cache.sock
ttl_seconds: 900        # Cache TTL (default: 15 minutes)
max_entries: 1000       # Max cached secrets
op_path: op             # Path to op CLI
op_timeout_seconds: 30  # Timeout for op commands, in seconds (at least 1)
lock_memory: false      # mlockall the daemon so secrets never reach swap
```

All settings are optional - sensible defaults are used. A key not listed above is an error, so a misspelled setting isn't silently ignored.

`socket_path` must be an absolute path ending in a file name, of at most 107 bytes (the limit for a socket on Linux); `~` is not expanded. The socket, pid file, and log file live in the same directory. It must be owned by you and not writable by anyone else (a `/tmp/op-cache.sock` path from an older config is refused for that reason). If the directory doesn't exist, `op-cache` creates it, and any missing parent directories, with mode 0700.

`lock_memory: true` only takes effect when the `RLIMIT_MEMLOCK` hard limit is unlimited, because every secret the daemon later receives must be locked too. With a finite limit (8 MiB on many systems) the daemon writes a warning to its log file and runs unlocked. To use it, make the limit unlimited, for example with `LimitMEMLOCK=infinity` in a systemd unit or a `memlock unlimited` line in `/etc/security/limits.conf`.

## Performance

| Operation | Latency |
|-----------|---------|
| Cache hit | ~1-2ms |
| Cache miss | ~200-500ms (op read time) |
| Cold start | ~50ms (daemon spawn) |

Values larger than about 10 MiB aren't cached, so every read of one runs `op read`.

## Security Notes

- Secrets are cached in memory only (never written to disk)
- The socket, pid file, and log file are created 0600 inside a 0700 directory that only you can write to; the client refuses a directory that is a symlink, owned by someone else, or writable by others
- Both sides check the socket peer's UID (`SO_PEERCRED`) before exchanging any secret, so a client never sends a secret to another user's process
- Cached values are kept separate for each 1Password identity: the account (`--account` or `OP_ACCOUNT`), service-account token (`OP_SERVICE_ACCOUNT_TOKEN`), Connect server (`OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`), and config directory (`OP_CONFIG_DIR`). These settings are hashed into the cache key; the daemon never receives the tokens.
- Without any of those settings, `op` uses the account you most recently signed in to, which op-cache can't see. If you use more than one account, set `OP_ACCOUNT` or pass `--account`, or run `op-cache clear` after switching accounts.
- Cached values are wiped from memory as soon as they're cleared, evicted, or replaced, and within 30 seconds of expiring; the daemon disables core dumps, marks itself non-dumpable, and (with `lock_memory`) locks its pages
- TTL ensures secrets expire (default 15 minutes); expired entries are dropped every 30 seconds
- References with `?attribute=otp` or `?attr=otp` are never cached
- Secret values are never written to the log, even at debug level
- `op-cache clear` immediately wipes all cached secrets from the daemon's memory
- Daemon stops cleanly on `op-cache stop` or system shutdown

What this does not protect against: any process running as your user can still ask the daemon for a secret it can name, without a 1Password prompt, until the TTL expires or you run `op-cache clear` - the cache outlives your 1Password lock state. Plaintext copies also exist briefly in the client process and in kernel socket and pipe buffers. The client doesn't wipe its copies: `read` exits as soon as it has written the value and `run` replaces itself with your command, which hands its memory back to the kernel, and some copies, such as those the standard library makes to start the command, are out of its reach anyway.

## License

MIT
