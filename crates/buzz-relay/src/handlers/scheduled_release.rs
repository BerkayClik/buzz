//! NIP-SL release: sending the schedules whose time has come, and storing the
//! statuses of the schedules the relay cancelled.
//!
//! One relay process at a time holds the [`SCHEDULED_RELEASE_LOCK_KEY`] session
//! advisory lock via [`buzz_db::SessionLeader`], running horizon sleep
//! (`next_schedule_wake_at`) capped at [`BACKSTOP_POLL`] and waking early on
//! cross-pod Redis pub/sub nudges (`buzz:scheduled-send:wake`). Standby
//! processes check the session lock every [`FOLLOWER_POLL_EVERY`] and execute
//! zero queries against `scheduled_sends`.
//!
//! Leadership is purely a coordination optimization — never the correctness
//! boundary. Every schedule still ends by one conditional update of its row
//! inside the same transaction as the message insert, so even during a brief
//! leader handoff overlap no duplicate message can be stored or fanned out.

use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use buzz_auth::LimitType;
use buzz_core::{StoredEvent, TenantContext};
use buzz_db::scheduled_send::{
    CancelTarget, DueNipFi, DueSchedule, MarkSentOutcome, PendingSchedule,
};
use buzz_db::{DbError, SessionLeader};
use buzz_pubsub::ScheduledSendWake;
use futures_util::StreamExt;
use nostr::{Event, PublicKey};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use super::ingest::{BanRefusal, ChannelWrite, IngestError};
pub use super::scheduled_send::relay_can_run_send_later;
use super::scheduled_send::{
    deliver, is_enabled, open_and_verify_scheduled_message, parse_instruction, status_event, Form,
    Instruction, OpenScheduledMessageError, Outcome, MAX_CONTENT_LEN, MAX_PENDING, RELEASE_WINDOW,
    STATUS_RETENTION, TEXT_RETENTION,
};
use crate::api::media_access::MediaReadMode;
use crate::state::AppState;

/// Deployment-wide PostgreSQL session advisory lock electing the single
/// scheduled-send release leader (`"BUZZSCHD"` in ASCII hex).
pub(crate) const SCHEDULED_RELEASE_LOCK_KEY: i64 = 0x4255_5A5A_5343_4844;
/// Maximum startup jitter so pods booting together do not race the lock in step.
const STARTUP_JITTER_MAX: Duration = Duration::from_secs(1);
/// Maximum sleep for the active leader when no schedule is due sooner. Also
/// backstops any dropped Redis pub/sub wake nudge well inside `RELEASE_WINDOW`.
const BACKSTOP_POLL: Duration = Duration::from_secs(60);
/// Schedules accepted with `not_before` within this horizon of `now` emit a
/// wake nudge so a sleeping leader pulls its deadline forward immediately.
pub(crate) const WAKE_NOTIFY_HORIZON_SECS: i64 = BACKSTOP_POLL.as_secs() as i64 + 5;
/// How often standby pods attempt to acquire [`SCHEDULED_RELEASE_LOCK_KEY`].
const FOLLOWER_POLL_EVERY: Duration = Duration::from_secs(15);
/// Small cushion past an integer second boundary so `Utc::now().timestamp()`
/// reaches `wake_at` on the first wake without an early-wake double probe.
const WAKE_CUSHION: Duration = Duration::from_millis(50);
/// Initial pause after a failed pass or lock attempt; doubles on consecutive
/// failures up to [`FAILED_PASS_MAX_PAUSE`].
const FAILED_PASS_MIN_PAUSE: Duration = Duration::from_secs(2);
/// Maximum pause after consecutive failed passes.
const FAILED_PASS_MAX_PAUSE: Duration = Duration::from_secs(30);
/// Schedules read at a time.
const PAGE: i64 = 100;
/// Bounded in-flight releases / status publications per pod so bursts (e.g. top
/// of the hour) drain within `RELEASE_WINDOW` without saturating the writer pool.
const RELEASE_CONCURRENCY: usize = 8;
/// Short lease held while signing and storing a `missed` or `cancelled` status
/// so multiple pods do not sign duplicate statuses for the same row.
const STATUS_CLAIM_SECS: i64 = 15;
/// Wall-clock interval between retention sweeps.
const RETENTION_EVERY: Duration = Duration::from_secs(600);
/// Retry delay for a failed retention sweep, isolated from release cadence.
const RETENTION_RETRY_EVERY: Duration = Duration::from_secs(60);
/// A release that has to wait is tried again after as long as it has already
/// waited since its time, within these bounds, in seconds.
const RETRY_SECS: RangeInclusive<i64> = 5..=120;

/// The schedule a release ends when it stores the message.
pub(crate) struct Release<'a> {
    /// The pending generation being released.
    pub schedule: PendingSchedule<'a>,
    /// Stored NIP-FI admission metadata for release-time disconnect re-checking
    /// (protects communities that aborted deletion back to `active`).
    pub due_nip_fi: Option<DueNipFi<'a>>,
    /// Its `sent` status.
    pub status: &'a Event,
    /// The end time to record, seconds.
    pub now: i64,
}

/// Outcome of [`store`].
pub(crate) enum StoreOutcome {
    /// Message and `sent` status committed atomically.
    Stored(Box<StoredEvent>, bool, Vec<StoredEvent>),
    /// Schedule was no longer pending at the released generation.
    AlreadyEnded,
    /// Schedule's NIP-FI admission is fenced by a durable disconnect record.
    Disconnected,
}

fn db_err(error: DbError) -> String {
    format!("database error: {}", error.kind())
}

fn count(outcome: &'static str) {
    metrics::counter!("buzz_scheduled_sends_total", "outcome" => outcome).increment(1);
}

/// Store a released `message` and end its schedule as sent, in one
/// transaction. Returns [`StoreOutcome::AlreadyEnded`] or
/// [`StoreOutcome::Disconnected`] when the transaction rolls back and nothing
/// is stored.
pub(crate) async fn store(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    message: &Event,
    channel: Option<Uuid>,
    dm: Option<Uuid>,
    thread_meta: Option<buzz_db::event::ThreadMetadataParams<'_>>,
    release: &Release<'_>,
) -> Result<StoreOutcome, IngestError> {
    let internal =
        |error: DbError| IngestError::Internal(format!("error: database error: {}", error.kind()));
    let mut tx = state
        .db
        .begin_event_write_transaction(tenant.community())
        .await
        .map_err(internal)?;
    // The message goes first, so that a release takes the channel's rows
    // before the schedule's, as a channel deletion that cancels schedules does.
    let (stored, inserted, snapshots) = match dm {
        Some(dm) => super::side_effects::persist_dm_message_in_transaction(
            &mut tx,
            state,
            message,
            dm,
            thread_meta,
        )
        .await
        .map_err(|e| IngestError::Internal(format!("error: DM message write failed: {e}")))?,
        None => {
            let (stored, inserted) =
                buzz_db::event::insert_event_with_thread_metadata_in_transaction(
                    &mut tx,
                    message,
                    channel,
                    thread_meta,
                )
                .await
                .map_err(internal)?;
            (stored, inserted, Vec::new())
        }
    };
    match buzz_db::scheduled_send::mark_schedule_sent_in_transaction(
        &mut tx,
        &release.schedule,
        release.due_nip_fi,
        release.status,
        release.now,
    )
    .await
    .map_err(internal)?
    {
        MarkSentOutcome::Sent => {
            let media_mode = state.config.media_read_mode;
            let pub_hashes =
                super::media_access::publication_hashes_for_release(tenant, state, message);
            if media_mode == MediaReadMode::Enforce && !pub_hashes.is_empty() {
                if let Err(e) =
                    buzz_db::media::record_media_publications_in_transaction(&mut tx, &pub_hashes)
                        .await
                {
                    metrics::counter!(
                        "buzz_media_publication_access_total",
                        "mode" => media_mode.label(),
                        "reason" => "record_error"
                    )
                    .increment(1);
                    return Err(internal(e));
                }
            }
            tx.commit().await.map_err(internal)?;
            if media_mode == MediaReadMode::Shadow
                && !pub_hashes.is_empty()
                && state
                    .db
                    .record_media_publications(tenant.community(), pub_hashes)
                    .await
                    .is_err()
            {
                metrics::counter!(
                    "buzz_media_publication_access_total",
                    "mode" => media_mode.label(),
                    "reason" => "record_error"
                )
                .increment(1);
            }
            Ok(StoreOutcome::Stored(Box::new(stored), inserted, snapshots))
        }
        MarkSentOutcome::AlreadyEnded => Ok(StoreOutcome::AlreadyEnded),
        MarkSentOutcome::Disconnected => Ok(StoreOutcome::Disconnected),
    }
}

/// Scale `base` down by up to 20% using `jitter_unit` in `[0.0, 1.0]`.
fn jittered_duration(base: Duration, jitter_unit: f64) -> Duration {
    let jitter_scale = 1.0 - jitter_unit.clamp(0.0, 1.0) * 0.2;
    base.mul_f64(jitter_scale)
}

/// Capped exponential backoff after consecutive failed passes or lock attempts,
/// jittered down by up to 20% so pods recovering from a shared DB outage do not
/// retry in lockstep.
fn failed_pass_pause(consecutive_failures: u32, jitter_unit: f64) -> Duration {
    let n = consecutive_failures.max(1);
    let base = FAILED_PASS_MIN_PAUSE
        .saturating_mul(1u32 << (n - 1).min(16))
        .min(FAILED_PASS_MAX_PAUSE);
    jittered_duration(base, jitter_unit)
}

/// Pause between leader election attempts on standby pods.
fn follower_pause(base: Duration, consecutive_failures: u32, jitter_unit: f64) -> Duration {
    match consecutive_failures {
        0 => jittered_duration(base, jitter_unit),
        n => failed_pass_pause(n, jitter_unit),
    }
}

/// How long the active leader should sleep before its next pass given the
/// current wall clock in milliseconds (`now_millis`), the earliest actionable
/// Unix second (`next_wake_secs`), and the maximum backstop duration.
fn leader_wait_duration(
    now_millis: i64,
    next_wake_secs: Option<i64>,
    backstop: Duration,
) -> Duration {
    let Some(wake_secs) = next_wake_secs else {
        return backstop;
    };
    let now_secs = now_millis.div_euclid(1_000);
    if wake_secs <= now_secs {
        return Duration::ZERO;
    }
    let target_ms = wake_secs
        .saturating_mul(1_000)
        .saturating_add(WAKE_CUSHION.as_millis() as i64);
    let delta_ms = target_ms.saturating_sub(now_millis).max(1) as u64;
    Duration::from_millis(delta_ms).min(backstop)
}

/// Drain any wake hints already buffered before a pass begins so the leader
/// only wakes on hints published after the database read starts.
fn drain_wakes(wake_rx: &mut broadcast::Receiver<ScheduledSendWake>) {
    while let Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) = wake_rx.try_recv() {}
}

/// Sleep until `initial_wait` elapses, `cancel` fires, or a wake hint arrives
/// with an earlier deadline. A lagged broadcast wakes immediately; a closed
/// broadcast stops polling and waits out the remaining sleep cleanly without
/// spinning.
async fn wait_for_wake(
    initial_wait: Duration,
    wake_rx: &mut broadcast::Receiver<ScheduledSendWake>,
    cancel: &CancellationToken,
    now_millis: &(dyn Fn() -> i64 + Sync),
) {
    if initial_wait.is_zero() || cancel.is_cancelled() {
        return;
    }
    let mut deadline = tokio::time::Instant::now() + initial_wait;
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);
    let mut wake_open = true;
    loop {
        if !wake_open {
            tokio::select! {
                () = sleep.as_mut() => return,
                () = cancel.cancelled() => return,
            }
        }
        tokio::select! {
            () = cancel.cancelled() => return,
            () = &mut sleep => return,
            recv = wake_rx.recv() => match recv {
                Ok(ScheduledSendWake { wake_at }) => {
                    let now_inst = tokio::time::Instant::now();
                    let remaining = deadline.saturating_duration_since(now_inst);
                    let candidate = leader_wait_duration(now_millis(), Some(wake_at), remaining);
                    if candidate.is_zero() {
                        return;
                    }
                    if candidate < remaining {
                        deadline = now_inst + candidate;
                        sleep.as_mut().reset(deadline);
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => return,
                Err(broadcast::error::RecvError::Closed) => wake_open = false,
            },
        }
    }
}

async fn sleep_or_cancel(duration: Duration, cancel: &CancellationToken) -> bool {
    tokio::select! {
        () = cancel.cancelled() => true,
        () = tokio::time::sleep(duration) => false,
    }
}

fn record_leader_gauge(is_leader: bool) {
    metrics::gauge!("buzz_scheduled_release_is_leader").set(if is_leader { 1.0 } else { 0.0 });
}

fn min_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Release due schedules until graceful shutdown (`scheduled_release_cancel`).
/// Intended for `tokio::spawn`.
///
/// Operational note: [`SessionLeader`] relies on Postgres session-scoped
/// advisory locks; deployments should configure Postgres server-side
/// `tcp_keepalives_idle` well below `RELEASE_WINDOW` (e.g. `<= 30s`) so a
/// silent leader node crash releases the lock quickly.
pub async fn run(state: Arc<AppState>) {
    if !relay_can_run_send_later(&state) {
        return;
    }
    // Spread pods across the startup window on boot / rolling restart.
    let jitter = STARTUP_JITTER_MAX.mul_f64(rand::random::<f64>());
    if sleep_or_cancel(jitter, &state.scheduled_release_cancel).await {
        return;
    }
    run_leader_loop(
        state,
        SCHEDULED_RELEASE_LOCK_KEY,
        BACKSTOP_POLL,
        FOLLOWER_POLL_EVERY,
    )
    .await;
}

/// Leader-elected horizon-sleep release loop with injectable lock key and
/// intervals for Postgres integration tests. Exits cleanly on
/// `state.scheduled_release_cancel`, finishing any in-flight pass before
/// dropping its [`SessionLeader`] guard.
pub(crate) async fn run_leader_loop(
    state: Arc<AppState>,
    lock_key: i64,
    backstop: Duration,
    follower_poll: Duration,
) {
    let clock = || chrono::Utc::now().timestamp();
    let clock_millis = || chrono::Utc::now().timestamp_millis();
    let cancel = state.scheduled_release_cancel.clone();
    let mut wake_rx = state.pubsub.subscribe_scheduled_send_wake();
    let mut leader: Option<SessionLeader> = None;
    let mut wake_sub_handle: Option<tokio::task::JoinHandle<()>> = None;
    let mut next_retention: Option<Instant> = None;
    let mut consecutive_failures: u32 = 0;
    record_leader_gauge(false);

    while !cancel.is_cancelled() {
        if let Some(guard) = leader.as_mut() {
            if !guard.is_live().await {
                warn!("scheduled send leader lock session lost; re-electing");
                leader = None;
                if let Some(handle) = wake_sub_handle.take() {
                    handle.abort();
                }
                record_leader_gauge(false);
            }
        }
        if leader.is_none() {
            match state.db.try_lock_session_leader(lock_key).await {
                Ok(Some(acquired)) => {
                    info!("acquired scheduled send release leader lock");
                    leader = Some(acquired);
                    let pubsub_for_wake = Arc::clone(&state.pubsub);
                    wake_sub_handle = Some(tokio::spawn(async move {
                        pubsub_for_wake.run_scheduled_send_wake_subscriber().await
                    }));
                    consecutive_failures = 0;
                    record_leader_gauge(true);
                }
                Ok(None) => {
                    consecutive_failures = 0;
                    let pause = follower_pause(follower_poll, 0, rand::random::<f64>());
                    if sleep_or_cancel(pause, &cancel).await {
                        break;
                    }
                    continue;
                }
                Err(e) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    error!(
                        consecutive_failures,
                        "scheduled send leader lock attempt failed: {e}"
                    );
                    let pause =
                        follower_pause(follower_poll, consecutive_failures, rand::random::<f64>());
                    if sleep_or_cancel(pause, &cancel).await {
                        break;
                    }
                    continue;
                }
            }
        }
        if cancel.is_cancelled() {
            break;
        }

        // Drain stale wake hints before reading the DB so any write committed
        // after this pass begins stays buffered for `wait_for_wake`.
        drain_wakes(&mut wake_rx);

        let retention = next_retention.is_none_or(|at| Instant::now() >= at);
        match run_pass(&state, &clock, retention).await {
            Ok(outcome) => {
                if let Some(succeeded) = outcome.retention_succeeded {
                    let delay = if succeeded {
                        RETENTION_EVERY
                    } else {
                        RETENTION_RETRY_EVERY
                    };
                    next_retention = Some(Instant::now() + delay);
                }
                if cancel.is_cancelled() {
                    break;
                }
                let next_wake = match state.db.next_schedule_wake_at(clock()).await {
                    Ok(db_next) => {
                        if outcome.had_unclaimed_error {
                            consecutive_failures = consecutive_failures.saturating_add(1);
                        } else {
                            consecutive_failures = 0;
                        }
                        min_opt(db_next, outcome.earliest_disabled_expiry)
                    }
                    Err(e) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        error!(
                            consecutive_failures,
                            "scheduled send next-wake lookup failed: {e}"
                        );
                        let pause = failed_pass_pause(consecutive_failures, rand::random::<f64>());
                        wait_for_wake(pause, &mut wake_rx, &cancel, &clock_millis).await;
                        continue;
                    }
                };
                let mut wait = leader_wait_duration(clock_millis(), next_wake, backstop);
                if outcome.had_unclaimed_error {
                    // An unclaimed due row is excluded from `next_schedule_wake_at`
                    // (to avoid disabled-community hot spins). Clamp `wait` to
                    // `failed_pass_pause` so transient DB errors retry in 2s..30s
                    // instead of stalling for the full 60s backstop.
                    let backoff = failed_pass_pause(consecutive_failures, rand::random::<f64>());
                    wait = if wait.is_zero() {
                        backoff
                    } else {
                        wait.min(backoff)
                    };
                }
                wait_for_wake(wait, &mut wake_rx, &cancel, &clock_millis).await;
            }
            Err(e) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                error!(consecutive_failures, "scheduled send pass failed: {e}");
                let pause = failed_pass_pause(consecutive_failures, rand::random::<f64>());
                if sleep_or_cancel(pause, &cancel).await {
                    break;
                }
            }
        }
    }

    if let Some(handle) = wake_sub_handle.take() {
        handle.abort();
    }
    if leader.take().is_some() {
        record_leader_gauge(false);
        info!("resigned scheduled send release leader lock for shutdown");
    }
}

pub(crate) struct PassOutcome {
    /// Earliest `not_before + RELEASE_WINDOW + 1` among overdue rows skipped
    /// because their community's Send Later flag is currently off.
    earliest_disabled_expiry: Option<i64>,
    /// Whether a transient error left an unclaimed row behind on this pass.
    had_unclaimed_error: bool,
    /// `Some(true)` if retention ran and succeeded, `Some(false)` if it failed
    /// (isolated from release backoff), or `None` if retention did not run.
    retention_succeeded: Option<bool>,
}

pub(crate) async fn run_pass(
    state: &Arc<AppState>,
    clock: &(dyn Fn() -> i64 + Sync),
    retention: bool,
) -> Result<PassOutcome, DbError> {
    // Publish pre-existing cancellation statuses ahead of due releases so
    // cancellations do not wait behind a large burst of releases. If any
    // releases ran, sweep once more so newly discovered cancellations (e.g.
    // ban or channel deletion found at release) publish on the same tick.
    let cancel_before_err = publish_cancellations_pass(state, clock()).await?;
    let release_pass = if state.scheduled_release_cancel.is_cancelled() {
        ReleasePassResult {
            had_work: false,
            earliest_disabled_expiry: None,
            had_unclaimed_error: false,
        }
    } else {
        release_due_pass(state, clock).await?
    };
    let mut had_unclaimed_error = cancel_before_err || release_pass.had_unclaimed_error;
    if release_pass.had_work && !state.scheduled_release_cancel.is_cancelled() {
        match publish_cancellations_pass(state, clock()).await {
            Ok(cancel_after_err) => had_unclaimed_error |= cancel_after_err,
            Err(_) => had_unclaimed_error = true,
        }
    }
    let retention_succeeded = if retention && !state.scheduled_release_cancel.is_cancelled() {
        let now = clock();
        match state
            .db
            .expire_schedules(now - TEXT_RETENTION, now - STATUS_RETENTION)
            .await
        {
            Ok(_) => Some(true),
            Err(e) => {
                warn!("scheduled send retention sweep failed (isolated from release cadence): {e}");
                Some(false)
            }
        }
    } else {
        None
    };
    Ok(PassOutcome {
        earliest_disabled_expiry: release_pass.earliest_disabled_expiry,
        had_unclaimed_error,
        retention_succeeded,
    })
}

struct ReleasePassResult {
    had_work: bool,
    earliest_disabled_expiry: Option<i64>,
    had_unclaimed_error: bool,
}

/// Outcome of attempting one due schedule release.
enum ReleaseOutcome {
    /// Completed (sent, failed, missed, cancelled, or skipped as already ended).
    Done,
    /// Deferred with a `claimed_until` lease written to Postgres (e.g. rate
    /// limit or transient ingest failure). Does not count as an unclaimed error.
    DeferredClaimed,
    /// Hit a transient error without setting `claimed_until`; leader backs off.
    UnclaimedError,
}

async fn release_due_pass(
    state: &Arc<AppState>,
    clock: &(dyn Fn() -> i64 + Sync),
) -> Result<ReleasePassResult, DbError> {
    let mut after = None;
    let mut had_work = false;
    let earliest_disabled = AtomicI64::new(i64::MAX);
    let had_unclaimed_error = AtomicBool::new(false);
    loop {
        if state.scheduled_release_cancel.is_cancelled() {
            let expiry = earliest_disabled.load(Ordering::Relaxed);
            return Ok(ReleasePassResult {
                had_work,
                earliest_disabled_expiry: (expiry != i64::MAX).then_some(expiry),
                had_unclaimed_error: had_unclaimed_error.load(Ordering::Relaxed),
            });
        }
        let page = state
            .db
            .due_schedules(clock(), after.as_ref(), PAGE)
            .await?;
        if !page.is_empty() {
            had_work = true;
        }
        let earliest_ref = &earliest_disabled;
        let unclaimed_err_ref = &had_unclaimed_error;
        futures_util::stream::iter(&page)
            .for_each_concurrent(RELEASE_CONCURRENCY, |due| async move {
                if state.scheduled_release_cancel.is_cancelled() {
                    return;
                }
                let now = clock();
                if now <= due.not_before.saturating_add(RELEASE_WINDOW)
                    && !is_enabled(state, due.community_id)
                {
                    let expiry = due
                        .not_before
                        .saturating_add(RELEASE_WINDOW)
                        .saturating_add(1);
                    earliest_ref.fetch_min(expiry, Ordering::Relaxed);
                    return;
                }
                match release_one(state, due, now).await {
                    ReleaseOutcome::Done | ReleaseOutcome::DeferredClaimed => {}
                    ReleaseOutcome::UnclaimedError => {
                        unclaimed_err_ref.store(true, Ordering::Relaxed);
                    }
                }
            })
            .await;
        if (page.len() as i64) < PAGE {
            let expiry = earliest_disabled.load(Ordering::Relaxed);
            return Ok(ReleasePassResult {
                had_work,
                earliest_disabled_expiry: (expiry != i64::MAX).then_some(expiry),
                had_unclaimed_error: had_unclaimed_error.load(Ordering::Relaxed),
            });
        }
        after = page.into_iter().last();
    }
}

/// Store the status of each schedule the relay cancelled, up to one page.
/// Uses direct single-tx CAS under the single leader and writes `claimed_until`
/// only on failure/deferral. Returns whether any backoff claim failed.
async fn publish_cancellations_pass(state: &Arc<AppState>, now: i64) -> Result<bool, DbError> {
    if state.config.relay_private_key.is_none() || state.scheduled_release_cancel.is_cancelled() {
        return Ok(false);
    }
    let rows = state.db.schedules_awaiting_status(now, PAGE).await?;
    let had_claim_error = AtomicBool::new(false);
    let claim_err_ref = &had_claim_error;
    futures_util::stream::iter(rows)
        .for_each_concurrent(RELEASE_CONCURRENCY, |cancelled| async move {
            if state.scheduled_release_cancel.is_cancelled() {
                return;
            }
            let schedule = PendingSchedule {
                author: &cancelled.author,
                schedule_id: &cancelled.schedule_id,
                generation: cancelled.generation,
            };
            // NIP-SL §Status: status `created_at` must never be earlier than
            // the end of the send (`ended_at`), even under cross-pod / DB skew.
            let signed_at = now.max(cancelled.ended_at);
            let defer_err = match status(
                state,
                &schedule,
                Outcome::Cancelled(&cancelled.reason),
                signed_at,
            ) {
                Ok(status) => match state
                    .db
                    .store_cancellation_status(
                        cancelled.community_id,
                        schedule.author,
                        schedule.schedule_id,
                        &status,
                    )
                    .await
                {
                    Ok(true) => {
                        let tenant =
                            TenantContext::resolved(cancelled.community_id, cancelled.host.clone());
                        deliver(&tenant, state, &status).await;
                        count("cancelled");
                        return;
                    }
                    Ok(false) => return,
                    Err(error) => db_err(error),
                },
                Err(reason) => reason,
            };
            if let Err(claim_err) = state
                .db
                .claim_cancellation_status(
                    cancelled.community_id,
                    &cancelled.author,
                    &cancelled.schedule_id,
                    now,
                    now + STATUS_CLAIM_SECS,
                )
                .await
            {
                claim_err_ref.store(true, Ordering::Relaxed);
                warn!(
                    community = %cancelled.community_id,
                    "schedule status deferred ({defer_err}); backoff claim failed: {}",
                    db_err(claim_err)
                );
            } else {
                warn!(
                    community = %cancelled.community_id,
                    "schedule status deferred: {defer_err}"
                );
            }
        })
        .await;
    Ok(had_claim_error.load(Ordering::Relaxed))
}

/// Sign the status of `schedule`.
fn status(
    state: &AppState,
    schedule: &PendingSchedule<'_>,
    outcome: Outcome<'_>,
    now: i64,
) -> Result<Event, String> {
    let author = PublicKey::from_slice(schedule.author).map_err(|e| e.to_string())?;
    status_event(
        &state.relay_keypair,
        &author,
        schedule.schedule_id,
        schedule.generation,
        outcome,
        now.max(0) as u64,
        STATUS_RETENTION,
    )
    .map_err(|e| format!("status signing failed: {e}"))
}

/// End `schedule` without sending its message: as `failed` for `reason`, or
/// as `missed` when there is none.
async fn end_unsent(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    schedule: &PendingSchedule<'_>,
    reason: Option<&str>,
    now: i64,
) -> Result<(), String> {
    let (label, outcome) = match reason {
        Some(reason) => ("failed", Outcome::Failed(reason)),
        None => ("missed", Outcome::Missed),
    };
    let status = status(state, schedule, outcome, now)?;
    let applied = state
        .db
        .end_schedule(
            tenant.community(),
            schedule,
            reason,
            &status,
            MAX_PENDING,
            now,
        )
        .await
        .map_err(db_err)?;
    if applied {
        deliver(tenant, state, &status).await;
        count(label);
    }
    Ok(())
}

/// Return the transient error reason if `error` represents a retryable runtime
/// or storage failure rather than a permanent policy/validity refusal.
///
/// `check_channel_membership` and several ingest helpers return database errors
/// as `"error: ..."` strings wrapped in `IngestError::Rejected` or
/// `IngestError::AuthFailed`; treating those as transient prevents a recovered
/// database blip from turning into a permanent `failed: rejected` status.
fn transient_ingest_error(error: &IngestError) -> Option<&str> {
    match error {
        IngestError::Internal(reason) => Some(reason.as_str()),
        IngestError::Rejected(reason) | IngestError::AuthFailed(reason)
            if reason.starts_with("error:") =>
        {
            Some(reason.as_str())
        }
        IngestError::Ban {
            refusal: BanRefusal::Unavailable,
            ..
        } => Some("restriction state unavailable"),
        _ => None,
    }
}

/// Why one release attempt was deferred for a later pass (typed so expected
/// rate-limit backpressure is separated from outages without string matching).
#[derive(Debug)]
pub(super) enum ReleaseDeferral {
    /// Author hit their per-minute message rate limit (`reset_in_secs`).
    RateLimited(u64),
    /// Transient storage, Redis, or runtime error.
    Other(String),
}

impl From<String> for ReleaseDeferral {
    fn from(reason: String) -> Self {
        Self::Other(reason)
    }
}

/// Attempt to release `due` and classify the outcome so rate-limit / claimed
/// deferrals do not pollute leader backoff while unclaimed DB errors retry
/// promptly via `failed_pass_pause`.
async fn release_one(state: &Arc<AppState>, due: &DueSchedule, now: i64) -> ReleaseOutcome {
    match release(state, due, now).await {
        Ok(()) => ReleaseOutcome::Done,
        Err(deferral) => {
            count("deferred");
            // Only write `claimed_until` on actual deferral (rate limit or
            // transient failure) rather than adding an extra write tx to every
            // happy-path release under the single leader.
            let schedule = PendingSchedule {
                author: &due.author,
                schedule_id: &due.schedule_id,
                generation: due.generation,
            };
            let retry_in = (now - due.not_before).clamp(*RETRY_SECS.start(), *RETRY_SECS.end());
            let held_until = (now + retry_in).min(due.not_before + RELEASE_WINDOW + 1);
            match state
                .db
                .claim_schedule(due.community_id, &schedule, now, held_until)
                .await
            {
                Ok(_) => {
                    match deferral {
                        ReleaseDeferral::RateLimited(reset_in_secs) => {
                            debug!(
                                community = %due.community_id,
                                reset_in_secs,
                                "scheduled send rate-limited; deferred until {held_until}"
                            );
                        }
                        ReleaseDeferral::Other(reason) => {
                            warn!(
                                community = %due.community_id,
                                "scheduled send deferred until {held_until}: {reason}"
                            );
                        }
                    }
                    ReleaseOutcome::DeferredClaimed
                }
                Err(claim_err) => {
                    warn!(
                        community = %due.community_id,
                        "scheduled send deferred ({deferral:?}); backoff claim failed: {}",
                        db_err(claim_err)
                    );
                    ReleaseOutcome::UnclaimedError
                }
            }
        }
    }
}

/// Take up one due schedule: send its message, end it unsent, or return `Err`
/// to defer for a later pass.
pub(super) async fn release(
    state: &Arc<AppState>,
    due: &DueSchedule,
    now: i64,
) -> Result<(), ReleaseDeferral> {
    if state.config.relay_private_key.is_none() {
        return Ok(());
    }
    let community = due.community_id;
    let tenant = TenantContext::resolved(community, due.host.clone());
    let schedule = PendingSchedule {
        author: &due.author,
        schedule_id: &due.schedule_id,
        generation: due.generation,
    };
    // The window closes whether or not the community is enabled; `end_unsent`
    // is a conditional CAS (`state = 'pending' AND generation = $4`), so no
    // pre-claim write is needed on the happy path (`release_one` claims on error).
    if now > due.not_before + RELEASE_WINDOW {
        return Ok(end_unsent(state, &tenant, &schedule, None, now).await?);
    }
    if !is_enabled(state, community) {
        return Ok(());
    }

    // Partition-pruned lookup on `(community_id, created_at, id)` avoids
    // probing every historical monthly `events` partition.
    let instruction = state
        .db
        .get_event_by_id_and_created_at_for_event_write(
            community,
            &due.instruction_id,
            due.instruction_created_at,
        )
        .await
        .map_err(db_err)?
        .ok_or_else(|| ReleaseDeferral::Other("the instruction is not stored".into()))?;
    let Ok(Instruction {
        form: Form::Active { not_before },
        ..
    }) = parse_instruction(&instruction.event, MAX_CONTENT_LEN)
    else {
        return Err(ReleaseDeferral::Other(
            "the stored instruction is not an active one".into(),
        ));
    };

    // NIP-SL §Acceptance checks: use the owner stored with the send for
    // release-time ban/timeout checks and inner message `auth` tag checks.
    let due_owner: Option<[u8; 32]> = due
        .owner
        .as_deref()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    let due_owner_pk = due_owner
        .as_ref()
        .and_then(|bytes| PublicKey::from_slice(bytes).ok());
    let (message, channel) =
        match open_and_verify_scheduled_message(instruction.event, not_before, due_owner_pk, None)
            .await
        {
            Ok(opened) => opened,
            Err(OpenScheduledMessageError::OwnerAuth(_)) => {
                return Ok(end_unsent(state, &tenant, &schedule, Some("rejected"), now).await?);
            }
            Err(OpenScheduledMessageError::Invalid(reason)) => {
                return Err(ReleaseDeferral::Other(format!(
                    "the instruction does not open: {reason}"
                )));
            }
            Err(OpenScheduledMessageError::Internal(internal_err)) => {
                return Err(ReleaseDeferral::Other(internal_err));
            }
        };
    let now_dt = chrono::Utc::now();
    for key in [
        Some(due.author.as_slice()),
        due_owner.as_ref().map(<[u8; 32]>::as_slice),
    ]
    .into_iter()
    .flatten()
    {
        let restriction = state
            .restriction_state_cached(community, key)
            .await
            .map_err(db_err)?;
        if restriction.banned {
            return Ok(cancel(state, community, CancelTarget::Pubkey(key), "banned", now).await?);
        }
        if restriction.muted_until.is_some_and(|until| until > now_dt) {
            return Ok(end_unsent(state, &tenant, &schedule, Some("restricted"), now).await?);
        }
    }

    // NIP-SL §Release: recheck community-level membership (`relay_members`) and
    // `pubkey_allowlist` at release time so a removed/departed member or agent
    // whose owner lost community membership cannot post to a private community.
    if state.config.pubkey_allowlist_enabled {
        let allowed = state
            .db
            .is_pubkey_allowed(community, &due.author)
            .await
            .map_err(db_err)?;
        if !allowed {
            return Ok(end_unsent(state, &tenant, &schedule, Some("not_permitted"), now).await?);
        }
    }
    if state.config.require_relay_membership {
        let decision = crate::api::relay_members::check_relay_membership_authoritative(
            state,
            community,
            &due.author,
            None,
            None,
            due_owner_pk,
        )
        .await?;
        if decision == crate::api::relay_members::MembershipDecision::Denied {
            return Ok(end_unsent(state, &tenant, &schedule, Some("not_permitted"), now).await?);
        }
    }

    // The author's message rate limit, as a live session meets it.
    // `scheduled_send::accept` persists any agent owner in `scheduled_sends.owner`,
    // so `due_owner.is_some()` avoids querying `users` on every human release.
    let rates = &state.auth.config().rate_limits;
    let per_minute = if due_owner.is_some() {
        rates.agent_standard_messages_per_min
    } else {
        rates.human_messages_per_min
    };
    crate::admission::check_principal(
        state.admission_rate_limiter.as_ref(),
        &tenant,
        &message.pubkey,
        LimitType::Messages,
        60,
        per_minute,
    )
    .await
    .map_err(|e| match e {
        crate::admission::AdmissionError::Exceeded { reset_in_secs } => {
            ReleaseDeferral::RateLimited(reset_in_secs)
        }
        crate::admission::AdmissionError::Unavailable => {
            ReleaseDeferral::Other("rate limiter unavailable".to_string())
        }
    })?;

    let due_nip_fi = match (
        due.issuer.as_deref(),
        due.iat_secs,
        due.iat_nanos,
        due.admitted_at_secs,
        due.admitted_at_nanos,
    ) {
        (
            Some(issuer),
            Some(iat_secs),
            Some(iat_nanos),
            Some(admitted_at_secs),
            Some(admitted_at_nanos),
        ) => Some(DueNipFi {
            issuer,
            iat_secs,
            iat_nanos,
            admitted_at_secs,
            admitted_at_nanos,
            owner: due_owner,
        }),
        _ => None,
    };

    let sent = status(state, &schedule, Outcome::Sent(&message.id), now)?;
    let release = Release {
        schedule,
        due_nip_fi,
        status: &sent,
        now,
    };
    match super::ingest::release_scheduled_message(state, &tenant, message.clone(), &release).await
    {
        Ok(result) if result.accepted => {
            deliver(&tenant, state, &sent).await;
            count("sent");
            Ok(())
        }
        Ok(result) if result.message == "disconnected" => Ok(cancel(
            state,
            community,
            CancelTarget::Schedule {
                author: &due.author,
                schedule_id: &due.schedule_id,
                generation: due.generation,
            },
            "disconnected",
            now,
        )
        .await?),
        // A cancel or a replacement landed first.
        Ok(_) => Ok(()),
        Err(ref err) if transient_ingest_error(err).is_some() => Err(ReleaseDeferral::Other(
            transient_ingest_error(err)
                .unwrap_or("transient error")
                .to_string(),
        )),
        Err(IngestError::Ban {
            refusal: BanRefusal::Banned(_),
            ..
        }) => Ok(cancel(
            state,
            community,
            CancelTarget::Pubkey(&due.author),
            "banned",
            now,
        )
        .await?),
        Err(_) => match refusal(state, &tenant, &message, channel, due_owner).await? {
            Refusal::ChannelDeleted => Ok(cancel(
                state,
                community,
                CancelTarget::Channel(channel),
                "channel_deleted",
                now,
            )
            .await?),
            Refusal::Failed(reason) => {
                Ok(end_unsent(state, &tenant, &schedule, Some(reason), now).await?)
            }
        },
    }
}

/// Cancel the schedules a cause that is already in force covers. Their
/// statuses follow from [`publish_cancellations_pass`].
async fn cancel(
    state: &AppState,
    community: buzz_core::CommunityId,
    target: CancelTarget<'_>,
    reason: &str,
    now: i64,
) -> Result<(), String> {
    state
        .db
        .cancel_schedules(community, target, reason, now)
        .await
        .map(drop)
        .map_err(db_err)
}

/// Why the checks of a live send refuse a scheduled message for good.
enum Refusal {
    /// Its channel is gone, which cancels every schedule for the channel.
    ChannelDeleted,
    /// The schedule fails with this reason code.
    Failed(&'static str),
}

/// Find why ingest refused `message`, by asking its checks in the order
/// NIP-SL lists their outcomes. A check that no longer refuses leaves the
/// general reason.
async fn refusal(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    message: &Event,
    channel: Uuid,
    due_owner: Option<[u8; 32]>,
) -> Result<Refusal, String> {
    let community = tenant.community();
    let author = message.pubkey.to_bytes();
    let now_dt = chrono::Utc::now();
    for key in [
        Some(author.as_slice()),
        due_owner.as_ref().map(<[u8; 32]>::as_slice),
    ]
    .into_iter()
    .flatten()
    {
        let restriction = state
            .restriction_state_cached(community, key)
            .await
            .map_err(db_err)?;
        if restriction.muted_until.is_some_and(|until| until > now_dt) {
            return Ok(Refusal::Failed("restricted"));
        }
    }
    let row = match state
        .db
        .get_channel_for_event_write(community, channel)
        .await
    {
        Ok(row) => row,
        Err(DbError::ChannelNotFound(_)) => return Ok(Refusal::ChannelDeleted),
        Err(e) => return Err(db_err(e)),
    };
    if row.archived_at.is_some() {
        return Ok(Refusal::Failed("archived"));
    }
    let write = ChannelWrite::for_kind(u32::from(message.kind.as_u16()));
    match super::ingest::check_channel_membership(
        community,
        state,
        channel,
        &author,
        Some(&row),
        write,
    )
    .await
    {
        Ok(()) => {}
        Err(reason) if reason.starts_with("error:") => return Err(reason),
        Err(_) => return Ok(Refusal::Failed("not_permitted")),
    }
    let media_base =
        crate::api::media::media_base_url_for_tenant(&state.config.relay_url, tenant.host());
    let references =
        super::media_access::check_media_references_readonly(tenant, state, message).await;
    let imeta = super::ingest::validate_event_imeta(tenant, state, message, &media_base).await;
    match (references, imeta) {
        (Ok(()), Ok(())) => Ok(Refusal::Failed("rejected")),
        (Err(ref err), _) | (_, Err(ref err)) if transient_ingest_error(err).is_some() => {
            Err(transient_ingest_error(err)
                .unwrap_or("transient error")
                .to_string())
        }
        _ => Ok(Refusal::Failed("attachment")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_and_follower_pause_scale_with_cap_and_jitter() {
        assert_eq!(
            follower_pause(FOLLOWER_POLL_EVERY, 0, 0.0),
            FOLLOWER_POLL_EVERY
        );
        assert_eq!(
            follower_pause(FOLLOWER_POLL_EVERY, 0, 1.0),
            Duration::from_secs(12)
        );
        assert_eq!(failed_pass_pause(1, 0.0), Duration::from_secs(2));
        assert_eq!(failed_pass_pause(1, 1.0), Duration::from_millis(1_600));
        assert_eq!(failed_pass_pause(2, 0.0), Duration::from_secs(4));
        assert_eq!(failed_pass_pause(3, 0.0), Duration::from_secs(8));
        assert_eq!(failed_pass_pause(4, 0.0), Duration::from_secs(16));
        assert_eq!(failed_pass_pause(5, 0.0), FAILED_PASS_MAX_PAUSE);
        assert_eq!(failed_pass_pause(u32::MAX, 0.0), FAILED_PASS_MAX_PAUSE);
        assert_eq!(failed_pass_pause(u32::MAX, 1.0), Duration::from_secs(24));
    }

    #[test]
    fn leader_wait_duration_respects_horizon_cushion_and_backstop() {
        let backstop = Duration::from_secs(60);
        // No pending work -> full backstop sleep.
        assert_eq!(leader_wait_duration(1_000_000, None, backstop), backstop);
        // Already due or immediate wake (0) -> zero wait.
        assert_eq!(
            leader_wait_duration(1_000_500, Some(0), backstop),
            Duration::ZERO
        );
        assert_eq!(
            leader_wait_duration(1_000_500, Some(1_000), backstop),
            Duration::ZERO
        );
        // Sub-second precision: 1000.900s waiting for 1001s -> 100ms + 50ms cushion.
        assert_eq!(
            leader_wait_duration(1_000_900, Some(1_001), backstop),
            Duration::from_millis(150)
        );
        // 12 hours away -> capped at backstop.
        assert_eq!(
            leader_wait_duration(1_000_000, Some(1_000 + 12 * 3600), backstop),
            backstop
        );
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_wake_handles_pull_forward_immediate_lagged_and_closed() {
        let (tx, mut rx) = broadcast::channel(2);
        let cancel = CancellationToken::new();
        let origin_ms: i64 = 1_900_000_000_000;
        let started = tokio::time::Instant::now();
        let now_ms = move || origin_ms + started.elapsed().as_millis() as i64;

        // Far-future wake (12h away) ignored; near-term wake (10s away) pulls deadline forward.
        tx.send(ScheduledSendWake {
            wake_at: 1_900_000_000 + 12 * 3600,
        })
        .expect("far wake");
        tx.send(ScheduledSendWake {
            wake_at: 1_900_000_010,
        })
        .expect("near wake");
        wait_for_wake(Duration::from_secs(60), &mut rx, &cancel, &now_ms).await;
        assert_eq!(started.elapsed(), Duration::from_millis(10_050));

        // Immediate cancellation wake (0) breaks out immediately.
        let t1 = tokio::time::Instant::now();
        tx.send(ScheduledSendWake { wake_at: 0 }).expect("now wake");
        wait_for_wake(Duration::from_secs(60), &mut rx, &cancel, &now_ms).await;
        assert_eq!(t1.elapsed(), Duration::ZERO);

        // Lagged broadcast receiver wakes immediately rather than dropping a hint.
        for _ in 0..3 {
            tx.send(ScheduledSendWake {
                wake_at: 9_999_999_999,
            })
            .expect("overflow capacity=2");
        }
        let t2 = tokio::time::Instant::now();
        wait_for_wake(Duration::from_secs(60), &mut rx, &cancel, &now_ms).await;
        assert_eq!(t2.elapsed(), Duration::ZERO);

        // Closed channel waits out the remaining sleep cleanly without spinning.
        drop(tx);
        let t3 = tokio::time::Instant::now();
        wait_for_wake(Duration::from_secs(5), &mut rx, &cancel, &now_ms).await;
        assert_eq!(t3.elapsed(), Duration::from_secs(5));

        // Shutdown cancellation wakes immediately even with a closed broadcast.
        cancel.cancel();
        let t4 = tokio::time::Instant::now();
        wait_for_wake(Duration::from_secs(60), &mut rx, &cancel, &now_ms).await;
        assert_eq!(t4.elapsed(), Duration::ZERO);
    }

    #[test]
    fn transient_ingest_error_catches_error_prefixed_rejections() {
        assert_eq!(
            transient_ingest_error(&IngestError::Rejected(
                "error: database error: pool timed out".into()
            )),
            Some("error: database error: pool timed out")
        );
        assert_eq!(
            transient_ingest_error(&IngestError::AuthFailed(
                "error: database error: connection closed".into()
            )),
            Some("error: database error: connection closed")
        );
        assert_eq!(
            transient_ingest_error(&IngestError::Internal("error: storage busy".into())),
            Some("error: storage busy")
        );
        assert_eq!(
            transient_ingest_error(&IngestError::ban(
                BanRefusal::Unavailable,
                IngestError::Internal("unavailable".into()),
            )),
            Some("restriction state unavailable")
        );
        assert_eq!(
            transient_ingest_error(&IngestError::Rejected(
                "restricted: not a channel member".into()
            )),
            None
        );
        assert_eq!(
            transient_ingest_error(&IngestError::Rejected("invalid: bad imeta".into())),
            None
        );
    }
}
