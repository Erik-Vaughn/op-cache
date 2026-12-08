mod cli;
mod client;
mod config;
mod daemon;
mod error;
mod platform;
mod protocol;
mod run;
mod spawn;
#[cfg(test)]
mod test_support;

use std::ffi::OsString;
use std::io::Write;

use anyhow::Result;
use clap::Parser;

use cli::{Cli, Command};
use client::Client;
use config::Config;

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load()?;

    match cli.command {
        Command::Read { reference, account } => cmd_read(config, &reference, account.as_deref()),
        Command::Run { account, command } => cmd_run(config, command, account.as_deref()),
        Command::Status => cmd_status(config),
        Command::Stats => cmd_stats(config),
        Command::Clear => cmd_clear(config),
        Command::Stop => cmd_stop(config),
        Command::Daemon => cmd_daemon(config),
        Command::DaemonForeground => cmd_daemon_foreground(config),
    }
}

/// The single-threaded runtime that the daemon and the client run on.
pub(crate) fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Run `f` with a client. If no daemon is listening, print "daemon not
/// running" instead; these commands never start a daemon.
fn with_running_daemon(
    config: Config,
    f: impl AsyncFnOnce(&Client) -> Result<(), error::Error>,
) -> Result<()> {
    let client = Client::new(config);
    match runtime()?.block_on(f(&client)) {
        // Nothing is listening on the socket, or its directory doesn't exist.
        Err(error::Error::ConnectionFailed(_)) => {
            println!("daemon not running");
            Ok(())
        }
        result => Ok(result?),
    }
}

fn cmd_read(config: Config, reference: &str, account: Option<&str>) -> Result<()> {
    runtime()?.block_on(async {
        let client = Client::new(config);
        let value = client.read(reference, account).await?;
        // Written as raw bytes because a value need not be valid UTF-8.
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&value)?;
        stdout.flush()?;
        Ok(())
    })
}

fn cmd_run(config: Config, command: Vec<OsString>, account: Option<&str>) -> Result<()> {
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let refs = run::collect_op_refs(&env)?;

    if refs.is_empty() {
        // No op:// references — just run the command
        return run::run_command(&command[0], &command[1..], &env);
    }

    let resolved = runtime()?.block_on(async {
        let client = Client::new(config);
        run::resolve_refs(&client, &refs, account).await
    })?;

    env = run::build_env(&env, &resolved)?;
    run::run_command(&command[0], &command[1..], &env)
}

fn cmd_status(config: Config) -> Result<()> {
    let pid = daemon::get_pid(&config);
    with_running_daemon(config, async |client| {
        client.ping().await?;
        match pid {
            Some(pid) => println!("daemon running (pid {})", pid),
            None => println!("daemon running"),
        }
        Ok(())
    })
}

fn cmd_stats(config: Config) -> Result<()> {
    with_running_daemon(config, async |client| {
        let stats = client.stats().await?;

        println!("Cache Statistics:");
        println!("  Entries:  {}", stats.entries);
        println!("  Hits:     {}", stats.hits);
        println!("  Misses:   {}", stats.misses);
        println!("  Hit Rate: {:.1}%", stats.hit_rate * 100.0);

        Ok(())
    })
}

fn cmd_clear(config: Config) -> Result<()> {
    with_running_daemon(config, async |client| {
        client.clear().await?;
        println!("cache cleared");
        Ok(())
    })
}

fn cmd_stop(config: Config) -> Result<()> {
    with_running_daemon(config, async |client| {
        client.stop().await?;
        println!("daemon stopped");
        Ok(())
    })
}

fn cmd_daemon(config: Config) -> Result<()> {
    match daemon::daemonize(config) {
        // The client that started this process sees only its exit code, so
        // losing to another daemon needs one that doesn't read as a failure.
        #[cfg(windows)]
        Err(e @ error::Error::AlreadyRunning) => {
            eprintln!("Error: {}", e);
            std::process::exit(platform::process::ALREADY_RUNNING_EXIT_CODE);
        }
        result => Ok(result?),
    }
}

fn cmd_daemon_foreground(config: Config) -> Result<()> {
    daemon::run_foreground(config)?;
    Ok(())
}
