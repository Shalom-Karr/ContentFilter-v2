use content_filter_watchdog::heartbeat::{Beat, INTERVAL};
use content_filter_watchdog::service_monitor::Peer;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tracing::{error, info};

/// Sends the signs of life from the runtime that does the filtering, so they end when it is stuck.
pub async fn run(beat: Beat, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("Heartbeat starting");
    let stopping = shutdown_rx.clone();
    // Its own thread, because starting a service can take longer than we may stay silent.
    std::thread::spawn(move || {
        let mut watchdog = Peer::watchdog();
        while !*stopping.borrow() {
            if let Err(e) = watchdog.check() {
                error!("Could not check the watchdog: {e}");
            }
            std::thread::sleep(INTERVAL);
        }
    });

    let mut interval = tokio::time::interval(INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Err(e) = beat.send() {
                    error!("Failed to send a heartbeat: {e}");
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Heartbeat shutting down");
                return;
            }
        }
    }
}
