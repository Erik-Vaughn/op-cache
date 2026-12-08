use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::config::Config;
use crate::error::Error;
use crate::platform::{ipc, process};
use crate::protocol::{read_message, write_message, Request, Response, VERSION};

use super::cache::Cache;

const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(30);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

pub struct Server {
    config: Config,
    cache: Arc<Cache>,
}

impl Server {
    pub fn new(config: Config) -> Self {
        let cache = Arc::new(Cache::new(config.max_entries, config.ttl_seconds));

        Self { config, cache }
    }

    pub async fn run(&self) -> Result<(), Error> {
        // Register before binding, so the handler is in place by the time any
        // client can see the daemon.
        let mut sigterm = process::terminate_signal()?;

        let mut listener = ipc::Listener::bind(&self.config.socket_path)?;

        info!("daemon listening on {}", self.config.socket_path.display());

        // An expired entry stays in memory until something removes it, so
        // remove expired entries on a timer rather than waiting for a request.
        let maintenance_cache = Arc::clone(&self.cache);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(MAINTENANCE_INTERVAL);
            loop {
                interval.tick().await;
                maintenance_cache.remove_expired();
            }
        });

        // Setup shutdown signal
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let shutdown_tx = Arc::new(shutdown_tx);

        loop {
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok(stream) => {
                            // The socket or pipe is open only to this user, so
                            // this is a second check. On Windows it also
                            // rejects a client at a different elevation. Drop
                            // a connection that fails it.
                            if let Err(e) = ipc::verify_client(&stream) {
                                warn!("rejected connection: {}", e);
                                continue;
                            }

                            let cache = Arc::clone(&self.cache);
                            let mut conn_shutdown_rx = shutdown_rx.clone();
                            let conn_shutdown_tx = Arc::clone(&shutdown_tx);

                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(
                                    stream,
                                    cache,
                                    &mut conn_shutdown_rx,
                                    conn_shutdown_tx,
                                ).await {
                                    debug!("connection error: {}", e);
                                }
                            });
                        }
                        Err(e) => {
                            error!("accept error: {}", e);
                            // An error such as running out of file descriptors
                            // lasts a while, and retrying at once would spin
                            // the CPU and flood the log.
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("shutdown signal received");
                        break;
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    info!("ctrl-c received, shutting down");
                    let _ = shutdown_tx.send(true);
                    break;
                }
                _ = sigterm.recv() => {
                    info!("termination signal received, shutting down");
                    let _ = shutdown_tx.send(true);
                    break;
                }
            }
        }

        // Drop cached secrets explicitly rather than relying on teardown order.
        self.cache.clear();

        // Remove the socket and pid file.
        ipc::remove_endpoint(&self.config.socket_path);
        let _ = std::fs::remove_file(self.config.pid_path());

        Ok(())
    }
}

async fn handle_connection(
    mut stream: ipc::ServerStream,
    cache: Arc<Cache>,
    shutdown_rx: &mut watch::Receiver<bool>,
    shutdown_tx: Arc<watch::Sender<bool>>,
) -> std::io::Result<()> {
    loop {
        tokio::select! {
            result = read_message::<_, Request>(&mut stream) => {
                let request = match result {
                    Ok(req) => req,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(());
                    }
                    Err(e) => {
                        return Err(e);
                    }
                };

                debug!("received request: {:?}", request);

                let is_shutdown = matches!(request, Request::Shutdown);
                let response = handle_request(request, &cache);

                write_message(&mut stream, &response).await?;

                if is_shutdown {
                    info!("shutdown request received, signaling main loop");
                    let _ = shutdown_tx.send(true);
                    return Ok(());
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

fn handle_request(request: Request, cache: &Cache) -> Response {
    match request {
        Request::Get { key } => {
            if let Some(value) = cache.get(&key) {
                Response::Hit { value }
            } else {
                Response::Miss
            }
        }
        Request::Set { key, value } => {
            cache.insert(&key, value);
            Response::Stored
        }
        Request::Ping => Response::Pong,
        Request::ClearCache => {
            cache.clear();
            Response::CacheCleared
        }
        Request::GetStats => Response::Stats(cache.stats()),
        Request::Shutdown => Response::ShuttingDown,
        Request::Version => Response::Version(VERSION.to_string()),
    }
}
