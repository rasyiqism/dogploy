//! Lightweight in-process cron scheduler for `dogploy`.
//!
//! Zero Redis, zero Node.js: uses a `tokio::time::interval` ticker, a pure-Rust
//! 5-field (or 6-field) cron matcher with standard `@` aliases, an RAII overlap
//! guard so slow jobs never run concurrently with themselves, and graceful
//! shutdown via a `tokio::sync::watch` channel.
//!
//! No database transaction is ever held across job execution.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Datelike, Timelike, Utc};
use sqlx::Row;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::api::context::AppServices;
use crate::api::schedule::execute_schedule_by_id;

/// Guards scheduled jobs against overlapping executions.
#[derive(Clone, Default)]
pub struct OverlapGuard {
    in_flight: Arc<Mutex<HashSet<String>>>,
}

impl OverlapGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to claim `key`. Returns `Some(permit)` if the job is not
    /// currently running, or `None` if an execution is already in progress.
    pub fn try_acquire(&self, key: impl Into<String>) -> Option<OverlapPermit> {
        let key = key.into();
        let mut guard = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(key.clone()) {
            Some(OverlapPermit {
                in_flight: Arc::clone(&self.in_flight),
                key,
            })
        } else {
            None
        }
    }

    /// Returns `true` if `key` is currently marked running.
    pub fn is_running(&self, key: &str) -> bool {
        let guard = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        guard.contains(key)
    }
}

/// RAII token that releases a job key from [`OverlapGuard`] when dropped.
pub struct OverlapPermit {
    in_flight: Arc<Mutex<HashSet<String>>>,
    key: String,
}

impl Drop for OverlapPermit {
    fn drop(&mut self) {
        let mut guard = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.key);
    }
}

/// Handle to control and gracefully shut down the background scheduler task.
pub struct SchedulerHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl SchedulerHandle {
    /// Signals the scheduler loop to stop on its next poll point.
    pub fn cancel(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and awaits the scheduler task to finish cleanly.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Spawns the in-process cron scheduler loop.
///
/// The ticker evaluates enabled rows in `"schedule"` every minute (or custom
/// `tick_interval` for testing). Database queries complete before any job task
/// is spawned so no transaction or connection is held across job execution.
pub fn spawn_scheduler(services: Arc<AppServices>, tick_interval: Duration) -> SchedulerHandle {
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let overlap = OverlapGuard::new();

    let join_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(tick_interval);
        // Consume the immediate first tick so startup does not fire jobs twice
        // before the first interval completes.
        interval.tick().await;
        let mut last_minute: Option<(i32, u32, u32, u32, u32)> = None;

        info!("in-process cron scheduler started");
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("in-process cron scheduler shutting down");
                        break;
                    }
                }
                _ = interval.tick() => {
                    let now = Utc::now();
                    let minute_key = (
                        now.year(),
                        now.month(),
                        now.day(),
                        now.hour(),
                        now.minute(),
                    );
                    if last_minute == Some(minute_key) {
                        continue;
                    }
                    last_minute = Some(minute_key);

                    if let Err(err) = dispatch_due_schedules(&services, &overlap, now).await {
                        warn!(error = %err, "scheduler failed to query due schedules");
                    }
                }
            }
        }
    });

    SchedulerHandle {
        shutdown_tx,
        join_handle,
    }
}

async fn dispatch_due_schedules(
    services: &Arc<AppServices>,
    overlap: &OverlapGuard,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(
        r#"
        SELECT "scheduleId", "cronExpression"
        FROM "schedule"
        WHERE "enabled" = true
        "#,
    )
    .fetch_all(&services.pool)
    .await?;

    for row in rows {
        let schedule_id: String = row.get("scheduleId");
        let cron_expr: String = row.get("cronExpression");

        if !cron_matches(&cron_expr, now) {
            continue;
        }

        let job_key = format!("schedule:{schedule_id}");
        let Some(permit) = overlap.try_acquire(job_key) else {
            warn!(schedule_id = %schedule_id, "skipping overlapping schedule execution");
            continue;
        };

        let svc = Arc::clone(services);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = execute_schedule_by_id(&svc, &schedule_id).await {
                error!(schedule_id = %schedule_id, error = %err.message, "scheduled job failed");
            }
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-Rust 5/6-field cron expression evaluator
// ---------------------------------------------------------------------------

/// Evaluates whether a 5-field (minute hour dom month dow) or 6-field
/// (second minute hour dom month dow) cron expression, or standard `@` alias,
/// matches `dt` (in UTC).
///
/// For 6-field expressions, the seconds field is ignored during minute-level
/// scheduling so a job scheduled at e.g. `30 0 * * * *` still matches minute
/// `00`. Returns `false` for malformed expressions.
pub fn cron_matches(expr: &str, dt: DateTime<Utc>) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return false;
    }

    let expanded = match trimmed.to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        other if other.starts_with('@') => return false,
        _ => trimmed,
    };

    let fields: Vec<&str> = expanded.split_whitespace().collect();
    let (min_f, hour_f, dom_f, month_f, dow_f) = match fields.as_slice() {
        [m, h, dom, mon, dow] => (*m, *h, *dom, *mon, *dow),
        [_sec, m, h, dom, mon, dow] => (*m, *h, *dom, *mon, *dow),
        _ => return false,
    };

    let minute = dt.minute();
    let hour = dt.hour();
    let day = dt.day();
    let month = dt.month();
    let weekday = dt.weekday().num_days_from_sunday(); // 0 = Sun .. 6 = Sat

    if !field_matches(min_f, minute, 0, 59, false)
        || !field_matches(hour_f, hour, 0, 23, false)
        || !field_matches(month_f, month, 1, 12, false)
    {
        return false;
    }

    let dom_star = dom_f == "*";
    let dow_star = dow_f == "*";
    let dom_ok = field_matches(dom_f, day, 1, 31, false);
    let dow_ok = field_matches(dow_f, weekday, 0, 7, true);

    // Standard Vixie cron semantics: when both dom and dow are restricted
    // (neither is `*`), match if either matches.
    if !dom_star && !dow_star {
        dom_ok || dow_ok
    } else {
        dom_ok && dow_ok
    }
}

fn field_matches(field: &str, value: u32, min: u32, max: u32, is_dow: bool) -> bool {
    if field.is_empty() {
        return false;
    }

    for part in field.split(',') {
        if part.is_empty() {
            return false;
        }
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => {
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                let Ok(step_val) = s.parse::<u32>() else {
                    return false;
                };
                if step_val == 0 {
                    return false;
                }
                (r, step_val)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((s_str, e_str)) = range_part.split_once('-') {
            let (Ok(s), Ok(e)) = (s_str.parse::<u32>(), e_str.parse::<u32>()) else {
                return false;
            };
            if s < min || e > max || s > e {
                return false;
            }
            (s, e)
        } else {
            let Ok(v) = range_part.parse::<u32>() else {
                return false;
            };
            if v < min || v > max {
                return false;
            }
            (v, v)
        };

        // For day-of-week, normalize 7 -> 0 when comparing Sunday.
        let matches_part = if is_dow && value == 0 {
            (start..=end)
                .step_by(step as usize)
                .any(|cand| cand == 0 || cand == 7)
        } else {
            value >= start && value <= end && (value - start).is_multiple_of(step)
        };

        if matches_part {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, 0).unwrap()
    }

    #[test]
    fn cron_matches_wildcards_steps_ranges_lists() {
        // 2026-12-27 is a Sunday (weekday = 0)
        let sun = utc(2026, 12, 27, 14, 30);
        assert!(cron_matches("* * * * *", sun));
        assert!(cron_matches("30 14 27 12 0", sun));
        assert!(cron_matches("30 14 27 12 7", sun));
        assert!(cron_matches("*/15 10-18 * * *", sun));
        assert!(cron_matches("0,15,30,45 * * * *", sun));
        assert!(cron_matches("0 30 14 * * *", sun)); // 6-field

        assert!(!cron_matches("31 14 * * *", sun));
        assert!(!cron_matches("*/20 * * * *", sun));
        assert!(!cron_matches("30 15-18 * * *", sun));
        assert!(!cron_matches("30 14 * 11 *", sun));
        assert!(!cron_matches("30 14 * * 1", sun));
    }

    #[test]
    fn cron_matches_aliases_and_rejects_invalid() {
        let midnight_jan1 = utc(2026, 1, 1, 0, 0);
        assert!(cron_matches("@yearly", midnight_jan1));
        assert!(cron_matches("@annually", midnight_jan1));
        assert!(cron_matches("@monthly", midnight_jan1));
        assert!(cron_matches("@daily", midnight_jan1));
        assert!(cron_matches("@midnight", midnight_jan1));
        assert!(cron_matches("@hourly", midnight_jan1));
        assert!(!cron_matches("@weekly", midnight_jan1)); // 2026-01-01 is Thursday

        let sun_midnight = utc(2026, 12, 27, 0, 0);
        assert!(cron_matches("@weekly", sun_midnight));

        assert!(!cron_matches("", sun_midnight));
        assert!(!cron_matches("@bogus", sun_midnight));
        assert!(!cron_matches("60 * * * *", sun_midnight));
        assert!(!cron_matches("*/0 * * * *", sun_midnight));
        assert!(!cron_matches("* * * *", sun_midnight));
    }

    #[test]
    fn cron_vixie_dom_dow_or_semantics() {
        // 2026-12-27 is Sunday (dow=0), dom=27
        let sun_27 = utc(2026, 12, 27, 0, 0);
        // Matches because dow=0 even though dom!=1
        assert!(cron_matches("0 0 1 * 0", sun_27));
        // Matches because dom=27 even though dow!=1
        assert!(cron_matches("0 0 27 * 1", sun_27));
        // Neither matches
        assert!(!cron_matches("0 0 1 * 1", sun_27));
    }

    #[test]
    fn overlap_guard_prevents_concurrent_runs_and_releases_on_drop() {
        let guard = OverlapGuard::new();
        let p1 = guard.try_acquire("schedule:abc").expect("first acquire");
        assert!(guard.is_running("schedule:abc"));
        assert!(guard.try_acquire("schedule:abc").is_none());

        // Different key can still acquire.
        let p2 = guard.try_acquire("schedule:xyz").expect("other key");
        assert!(guard.is_running("schedule:xyz"));

        drop(p1);
        assert!(!guard.is_running("schedule:abc"));
        assert!(guard.is_running("schedule:xyz"));

        let _p3 = guard
            .try_acquire("schedule:abc")
            .expect("re-acquire after drop");
        drop(p2);
        assert!(!guard.is_running("schedule:xyz"));
    }
}
