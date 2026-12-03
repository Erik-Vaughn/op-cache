mod cli;
mod client;
mod config;
mod daemon;
mod error;
mod fsutil;
mod protocol;
mod run;
mod spawn;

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

fn cmd_read(config: Config, reference: &str, account: Option<&str>) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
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
        // No op:// references — just exec directly
        return run::exec_command(&command[0], &command[1..], &env);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let resolved = rt.block_on(async {
        let client = Client::new(config);
        run::resolve_refs(&client, &refs, account).await
    })?;

    env = run::build_env(&env, &resolved)?;
    run::exec_command(&command[0], &command[1..], &env)
}

fn cmd_status(config: Config) -> Result<()> {
    if !daemon::is_running(&config) {
        println!("daemon not running");
        return Ok(());
    }

    let pid = daemon::get_pid(&config);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let client = Client::new(config);
        client.ping().await?;
        match pid {
            Some(pid) => println!("daemon running (pid {})", pid),
            None => println!("daemon running"),
        }
        Ok(())
    })
}

fn cmd_stats(config: Config) -> Result<()> {
    if !daemon::is_running(&config) {
        println!("daemon not running");
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let client = Client::new(config);
        let stats = client.stats().await?;

        println!("Cache Statistics:");
        println!("  Entries: {}", stats.entries);
        println!("  Hits:    {}", stats.hits);
        println!("  Misses:  {}", stats.misses);
        println!("  Hit Rate: {:.1}%", stats.hit_rate * 100.0);

        Ok(())
    })
}

fn cmd_clear(config: Config) -> Result<()> {
    if !daemon::is_running(&config) {
        println!("daemon not running");
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let client = Client::new(config);
        client.clear().await?;
        println!("cache cleared");
        Ok(())
    })
}

fn cmd_stop(config: Config) -> Result<()> {
    if !daemon::is_running(&config) {
        println!("daemon not running");
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let client = Client::new(config);
        client.stop().await?;
        println!("daemon stopped");
        Ok(())
    })
}

fn cmd_daemon(config: Config) -> Result<()> {
    daemon::daemonize(config)?;
    Ok(())
}

fn cmd_daemon_foreground(config: Config) -> Result<()> {
    daemon::run_foreground(config)?;
    Ok(())
}
