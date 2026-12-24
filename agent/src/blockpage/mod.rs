pub(crate) mod server;
mod ca_store;
pub mod tls;

pub use server::run;

use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::{error, info};

const BIND_RETRY: Duration = Duration::from_secs(5);

/// Someone pressed "Check for updates" on the status page, and there is one to install.
pub static UPDATE_ASKED: Notify = Notify::const_new();

static SERVER_ANSWERED: Mutex<Option<DateTime<Utc>>> = Mutex::new(None);

/// Called when the dashboard's server answered, so the status page can say when that was.
pub fn server_answered() {
    *SERVER_ANSWERED.lock().unwrap() = Some(Utc::now());
}

/// Waits for as long as another program has the port, and says so once.
async fn listen(address: &str, retry: Duration) -> TcpListener {
    let mut told = false;
    loop {
        match TcpListener::bind(address).await {
            Ok(listener) => {
                info!("Block page listening on {address}");
                return listener;
            }
            Err(e) if !told => {
                error!("The block page cannot use {address} yet, will keep trying: {e}");
                told = true;
            }
            Err(_) => {}
        }
        tokio::time::sleep(retry).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_port_that_is_taken_is_used_once_it_is_free() {
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = other.local_addr().unwrap().to_string();
        let waiting = tokio::spawn(async move { listen(&address, Duration::from_millis(20)).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        drop(other);
        tokio::time::timeout(Duration::from_secs(5), waiting).await.expect("it stopped trying").unwrap();
    }
}
