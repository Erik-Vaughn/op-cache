# Changelog

## Unreleased

### Fixed
- `read` and `run` no longer alter secret values that aren't valid UTF-8, such as binary file attachments. Invalid bytes were replaced with U+FFFD before the value was returned and cached.
- `run` passes environment variables whose names or values aren't valid UTF-8 to the command unchanged instead of dropping them. It stops with an error naming the variable if an `op://` reference isn't valid UTF-8 or a secret contains a NUL byte.

## 0.2.0

### Added
- `--account` flag on `read` and `run` subcommands to target a specific 1Password account.
- Ambient `OP_ACCOUNT` environment variable is now included in cache key computation, preventing cross-account cache collisions.

### Fixed
- Cache entries are now partitioned by effective account (explicit `--account` or `OP_ACCOUNT` env var), fixing a bug where the same reference on different accounts could return a stale secret from the wrong account.

## 0.1.0

- Initial release: daemon-based caching proxy for `op read`, with `read`, `run`, `status`, `stats`, `clear`, and `stop` subcommands.
