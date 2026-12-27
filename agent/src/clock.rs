//! The time by which a site that was opened for a while closes again. The PC's own clock does not decide it, because
//! whoever sets that back would keep the site open. Our server gives the time, and from there it is counted here.

use std::path::Path;
use std::time::Instant;

use chrono::{DateTime, Utc};
use tracing::warn;

/// The last known time, for a start without internet. Only SYSTEM may open the folder.
pub const FILE: &str = r"C:\ProgramData\ContentFilter\last-time.dat";

pub struct Clock {
    time: DateTime<Utc>,
    /// Also counts while the PC sleeps, and no setting changes it.
    since: Instant,
}

impl Clock {
    pub fn at(time: DateTime<Utc>) -> Self {
        Self { time, since: Instant::now() }
    }

    /// Before the server answers: what the PC's clock says, but never earlier than the time that was kept. So a clock that
    /// was set back wins at most the time the PC was off and a little over a minute.
    pub fn start(file: &Path, pc_clock: DateTime<Utc>) -> Self {
        let kept = crate::secret::read(file).ok().and_then(|data| serde_json::from_slice::<DateTime<Utc>>(&data).ok());
        Self::at(kept.map_or(pc_clock, |kept| kept.max(pc_clock)))
    }

    pub fn now(&self) -> DateTime<Utc> {
        self.time + self.since.elapsed()
    }

    pub fn keep(&self, file: &Path) {
        let written = serde_json::to_vec(&self.now()).map_err(std::io::Error::from).and_then(|data| crate::secret::write(file, &data));
        if let Err(e) = written {
            warn!("The time could not be kept for the next start: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn a_clock_that_was_set_back_wins_no_time_over_a_restart() {
        let file = std::env::temp_dir().join(format!("clock-test-{}.dat", std::process::id()));
        let now = Utc::now();
        assert!((Clock::start(&file, now).now() - now).num_seconds() < 5, "nothing was kept yet");

        Clock::at(now).keep(&file);
        for back in [Duration::minutes(10), Duration::days(400)] {
            assert!(Clock::start(&file, now - back).now() >= now, "{back}");
        }
        assert!(Clock::start(&file, now + Duration::hours(3)).now() >= now + Duration::hours(3), "the PC was off for three hours");

        std::fs::write(&file, "damaged").unwrap();
        assert!((Clock::start(&file, now).now() - now).num_seconds() < 5);
        std::fs::remove_file(&file).unwrap();
    }
}
