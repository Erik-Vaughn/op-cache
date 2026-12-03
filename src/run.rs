use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::process::Command;

use anyhow::{bail, Result};
use futures::stream::{self, StreamExt};

use crate::client::Client;

const MAX_CONCURRENT_READS: usize = 8;

/// Returns the unique env var values that start with `op://`, which are
/// secret references. A value that starts with `op://` but isn't valid UTF-8
/// is an error: `Client::read` takes a `&str`, and running the command
/// without the secret would hide the problem.
pub fn collect_op_refs(env: &[(OsString, OsString)]) -> Result<Vec<&str>> {
    let mut seen = HashSet::new();
    let mut refs = Vec::new();
    for (name, value) in env {
        if !value.as_bytes().starts_with(b"op://") {
            continue;
        }
        let Some(reference) = value.to_str() else {
            bail!(
                "{}: secret reference is not valid UTF-8",
                name.to_string_lossy()
            );
        };
        if seen.insert(reference) {
            refs.push(reference);
        }
    }
    Ok(refs)
}

/// Resolves all op:// references concurrently (bounded) through the cache.
/// Returns a map from reference string to resolved value.
pub async fn resolve_refs(
    client: &Client,
    refs: &[&str],
    account: Option<&str>,
) -> Result<HashMap<String, Vec<u8>>> {
    let results: Vec<_> = stream::iter(refs.iter().copied())
        .map(|reference| async move {
            let result = client.read(reference, account).await;
            (reference, result)
        })
        .buffer_unordered(MAX_CONCURRENT_READS)
        .collect()
        .await;

    let mut resolved = HashMap::new();
    let mut errors = Vec::new();

    for (reference, result) in results {
        match result {
            Ok(value) => {
                resolved.insert(reference.to_string(), value);
            }
            Err(e) => {
                errors.push(format!("{}: {}", reference, e));
            }
        }
    }

    if !errors.is_empty() {
        bail!(
            "failed to resolve {} secret(s):\n  {}",
            errors.len(),
            errors.join("\n  ")
        );
    }

    Ok(resolved)
}

/// Build the final environment with resolved values substituted in. A secret
/// containing a NUL byte is an error, because an environment variable can't
/// hold one.
pub fn build_env(
    env: &[(OsString, OsString)],
    resolved: &HashMap<String, Vec<u8>>,
) -> Result<Vec<(OsString, OsString)>> {
    env.iter()
        .map(|(name, value)| {
            let secret = value.to_str().and_then(|reference| resolved.get(reference));
            match secret {
                Some(secret) if secret.contains(&0) => bail!(
                    "{}: secret contains a NUL byte, which an environment variable can't hold",
                    name.to_string_lossy()
                ),
                Some(secret) => Ok((name.clone(), OsString::from_vec(secret.clone()))),
                None => Ok((name.clone(), value.clone())),
            }
        })
        .collect()
}

/// Replace the current process with the given command and environment.
/// This function does not return on success.
pub fn exec_command(
    program: &OsStr,
    args: &[OsString],
    env: &[(OsString, OsString)],
) -> Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.env_clear();
    for (k, v) in env {
        cmd.env(k, v);
    }
    // exec replaces the process; if it returns, something went wrong
    let err = cmd.exec();
    bail!("exec failed: {}", err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_op_refs_finds_op_values() {
        let env = vec![
            ("SECRET".into(), "op://vault/item/field".into()),
            ("PLAIN".into(), "hello".into()),
            ("ANOTHER".into(), "op://vault/other/key".into()),
        ];
        let refs = collect_op_refs(&env).unwrap();
        assert_eq!(refs, vec!["op://vault/item/field", "op://vault/other/key"]);
    }

    #[test]
    fn collect_op_refs_empty_env() {
        let env: Vec<(OsString, OsString)> = vec![];
        let refs = collect_op_refs(&env).unwrap();
        assert!(refs.is_empty());
    }

    #[test]
    fn collect_op_refs_ignores_non_op() {
        let env = vec![
            ("URL".into(), "https://example.com".into()),
            ("PATH".into(), "/usr/bin".into()),
        ];
        let refs = collect_op_refs(&env).unwrap();
        assert!(refs.is_empty());
    }

    #[test]
    fn collect_op_refs_skips_partial_match() {
        let env = vec![
            ("URL".into(), "https://example.com/op://fake".into()),
            ("REAL".into(), "op://vault/item/field".into()),
        ];
        let refs = collect_op_refs(&env).unwrap();
        assert_eq!(refs, vec!["op://vault/item/field"]);
    }

    #[test]
    fn collect_op_refs_deduplicates() {
        let env = vec![
            ("SECRET_A".into(), "op://vault/item/field".into()),
            ("SECRET_B".into(), "op://vault/item/field".into()),
            ("OTHER".into(), "op://vault/other/key".into()),
        ];
        let refs = collect_op_refs(&env).unwrap();
        assert_eq!(refs, vec!["op://vault/item/field", "op://vault/other/key"]);
    }

    #[test]
    fn collect_op_refs_rejects_non_utf8_reference() {
        let env = vec![(
            OsString::from("SECRET"),
            OsString::from_vec(b"op://vault/\xff".to_vec()),
        )];
        let err = collect_op_refs(&env).unwrap_err();
        assert!(err.to_string().contains("SECRET"), "{}", err);
    }

    /// A client with no daemon in reach, so every read runs `op_path`.
    fn client_without_daemon(dir: &tempfile::TempDir, op_path: &str) -> Client {
        Client::new(crate::config::Config {
            socket_path: dir.path().join("op-cache.sock"),
            op_path: op_path.to_string(),
            ..crate::config::Config::default()
        })
    }

    #[tokio::test]
    async fn resolve_refs_reads_each_reference() {
        let dir = tempfile::tempdir().unwrap();
        let client = client_without_daemon(&dir, "echo");
        let refs = ["op://vault/item/a", "op://vault/item/b"];

        let resolved = resolve_refs(&client, &refs, None).await.unwrap();

        assert_eq!(resolved.len(), refs.len());
        for reference in refs {
            // `echo` prints its arguments, so each value names its reference.
            let expected = format!("read --no-newline {}", reference);
            assert!(
                resolved[reference].starts_with(expected.as_bytes()),
                "{}: {:?}",
                reference,
                String::from_utf8_lossy(&resolved[reference])
            );
        }
    }

    #[tokio::test]
    async fn resolve_refs_reports_every_failure() {
        let dir = tempfile::tempdir().unwrap();
        let client = client_without_daemon(&dir, "false");
        let refs = ["op://vault/item/a", "op://vault/item/b"];

        let err = resolve_refs(&client, &refs, None)
            .await
            .unwrap_err()
            .to_string();

        assert!(err.contains("failed to resolve 2 secret(s)"), "{}", err);
        for reference in refs {
            assert!(err.contains(reference), "{}", err);
        }
    }

    #[test]
    fn exec_command_reports_a_missing_program() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");

        let err = exec_command(missing.as_os_str(), &[], &[]).unwrap_err();
        assert!(err.to_string().contains("exec failed"), "{}", err);
    }

    #[test]
    fn build_env_substitutes_resolved_values() {
        let env = vec![
            ("SECRET".into(), "op://vault/item/field".into()),
            ("PLAIN".into(), "hello".into()),
            ("ANOTHER".into(), "op://vault/other/key".into()),
        ];
        let mut resolved = HashMap::new();
        resolved.insert("op://vault/item/field".into(), "s3cret".into());
        resolved.insert("op://vault/other/key".into(), "k3y".into());

        let result = build_env(&env, &resolved).unwrap();
        assert_eq!(result[0], ("SECRET".into(), "s3cret".into()));
        assert_eq!(result[1], ("PLAIN".into(), "hello".into()));
        assert_eq!(result[2], ("ANOTHER".into(), "k3y".into()));
    }

    #[test]
    fn build_env_substitutes_duplicate_refs() {
        let env = vec![
            ("SECRET_A".into(), "op://vault/item/field".into()),
            ("SECRET_B".into(), "op://vault/item/field".into()),
        ];
        let mut resolved = HashMap::new();
        resolved.insert("op://vault/item/field".into(), "s3cret".into());

        let result = build_env(&env, &resolved).unwrap();
        assert_eq!(result[0], ("SECRET_A".into(), "s3cret".into()));
        assert_eq!(result[1], ("SECRET_B".into(), "s3cret".into()));
    }

    #[test]
    fn build_env_preserves_order() {
        let env = vec![
            ("A".into(), "1".into()),
            ("B".into(), "op://vault/b".into()),
            ("C".into(), "3".into()),
        ];
        let mut resolved = HashMap::new();
        resolved.insert("op://vault/b".into(), "2".into());

        let result = build_env(&env, &resolved).unwrap();
        let keys: Vec<&str> = result.iter().map(|(k, _)| k.to_str().unwrap()).collect();
        assert_eq!(keys, vec!["A", "B", "C"]);
    }

    #[test]
    fn build_env_leaves_unresolved_unchanged() {
        let env = vec![("X".into(), "op://vault/x".into())];
        let resolved = HashMap::new();
        let result = build_env(&env, &resolved).unwrap();
        assert_eq!(result[0], ("X".into(), "op://vault/x".into()));
    }

    #[test]
    fn build_env_keeps_non_utf8_variables() {
        let name = OsString::from_vec(b"NAME_\xff".to_vec());
        let value = OsString::from_vec(b"value_\xfe".to_vec());
        let env = vec![(name.clone(), value.clone())];

        assert!(collect_op_refs(&env).unwrap().is_empty());
        let result = build_env(&env, &HashMap::new()).unwrap();
        assert_eq!(result, vec![(name, value)]);
    }

    #[test]
    fn build_env_substitutes_binary_secret_exactly() {
        let env = vec![("SECRET".into(), "op://vault/item/file".into())];
        let mut resolved = HashMap::new();
        resolved.insert("op://vault/item/file".into(), vec![0xff, 0xfe, b'a']);

        let result = build_env(&env, &resolved).unwrap();
        assert_eq!(result[0].1.as_bytes(), [0xff, 0xfe, b'a']);
    }

    #[test]
    fn build_env_rejects_secret_with_nul() {
        let env = vec![("SECRET".into(), "op://vault/item/file".into())];
        let mut resolved = HashMap::new();
        resolved.insert("op://vault/item/file".into(), b"a\0b".to_vec());

        let err = build_env(&env, &resolved).unwrap_err();
        assert!(
            err.to_string()
                .contains("SECRET: secret contains a NUL byte"),
            "{}",
            err
        );
    }
}
