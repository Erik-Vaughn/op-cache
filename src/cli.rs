use std::ffi::OsString;

use clap::builder::NonEmptyStringValueParser;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "op-cache")]
#[command(about = "A fast caching proxy for 1Password CLI op read commands")]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Read a secret (cached)
    Read {
        /// Secret reference (e.g., op://vault/item/field)
        reference: String,

        /// 1Password account to use (e.g., my.1password.com)
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        account: Option<String>,
    },

    /// Check if the daemon is running
    Status,

    /// Show cache statistics
    Stats,

    /// Clear the cache
    Clear,

    /// Stop the daemon
    Stop,

    /// Run a command with op:// env vars resolved through the cache
    #[command(trailing_var_arg = true)]
    Run {
        /// 1Password account to use (e.g., my.1password.com)
        #[arg(long, value_parser = NonEmptyStringValueParser::new())]
        account: Option<String>,

        /// Command and arguments to execute
        #[arg(required = true, num_args = 1..)]
        command: Vec<OsString>,
    },

    /// Start the daemon in the background
    #[command(hide = true)]
    Daemon,

    /// Run the daemon in the foreground (for debugging)
    #[command(hide = true)]
    DaemonForeground,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;

    #[cfg(unix)]
    #[test]
    fn run_keeps_arguments_that_are_not_utf8() {
        let arg = OsString::from_vec(b"a\xffb".to_vec());
        let cli = Cli::try_parse_from([
            OsString::from("op-cache"),
            "run".into(),
            "--".into(),
            "printf".into(),
            arg.clone(),
        ])
        .unwrap();

        match cli.command {
            Command::Run { account, command } => {
                assert_eq!(account, None);
                assert_eq!(command, [OsString::from("printf"), arg]);
            }
            _ => panic!("parsed as a different subcommand"),
        }
    }

    #[test]
    fn empty_account_is_rejected() {
        assert!(Cli::try_parse_from(["op-cache", "read", "--account", "", "op://v/i/f"]).is_err());
        assert!(Cli::try_parse_from(["op-cache", "run", "--account", "", "--", "true"]).is_err());
        assert!(Cli::try_parse_from(["op-cache", "read", "--account", "a", "op://v/i/f"]).is_ok());
    }
}
