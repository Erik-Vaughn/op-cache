# Changelog

## Unreleased

### Changed
- `read` and `run` no longer fail when the cache daemon can't be started or reached, or doesn't answer within 2 seconds. They print a warning once per command and run `op read` directly. `stats`, `clear`, and `stop` still report the error.
- Requests to the daemon time out after 2 seconds instead of waiting indefinitely.

## 0.2.0

### Added
- `--account` flag on `read` and `run` subcommands to target a specific 1Password account.
- Ambient `OP_ACCOUNT` environment variable is now included in cache key computation, preventing cross-account cache collisions.

### Fixed
- Cache entries are now partitioned by effective account (explicit `--account` or `OP_ACCOUNT` env var), fixing a bug where the same reference on different accounts could return a stale secret from the wrong account.

## 0.1.0

- Initial release: daemon-based caching proxy for `op read`, with `read`, `run`, `status`, `stats`, `clear`, and `stop` subcommands.
