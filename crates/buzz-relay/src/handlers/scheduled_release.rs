//! NIP-SL release: sending the schedules whose time has come, and storing the
//! statuses of the schedules the relay cancelled.
//!
//! Every relay process runs [`run`], and the processes do not coordinate. A
//! schedule ends by one conditional update of its row, so the process that
//! lands the update sends the message and the others find nothing to change.
//! The claim a process takes first only keeps the others from repeating its
//! work, and spaces the attempts at a release that has to wait.

use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::{Duration, Instant};

use buzz_auth::LimitType;
use buzz_core::{StoredEvent, TenantContext};
use buzz_db::scheduled_send::{CancelTarget, DueSchedule, PendingSchedule};
use buzz_db::DbError;
use futures_util::StreamExt;
use nostr::{Event, PublicKey};
use tracing::{error, warn};
use uuid::Uuid;

use super::ingest::{BanRefusal, ChannelWrite, IngestError};
pub use super::scheduled_send::relay_can_run_send_later;
use super::scheduled_send::{
    deliver, is_enabled, open_scheduled_message, parse_instruction, status_event,
    verify_scheduled_message_owner, Form, Instruction, Outcome, MAX_CONTENT_LEN, MAX_PENDING,
    RELEASE_WINDOW, STATUS_RETENTION, TEXT_RETENTION,
};
use crate::state::AppState;

/// Time between passes over the due schedules when Send Later is active.
const PASS_EVERY: Duration = Duration::from_secs(1);
/// Time between passes when no active community has Send Later enabled and the
/// last pass found no work.
const IDLE_POLL_EVERY: Duration = Duration::from_secs(30);
/// Initial pause after a failed pass; doubles on consecutive failures up to
/// [`FAILED_PASS_MAX_PAUSE`].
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
/// Passes between retention sweeps.
const RETENTION_EVERY: u32 = 600;
/// A release that has to wait is tried again after as long as it has already
/// waited since its time, within these bounds, in seconds.
const RETRY_SECS: RangeInclusive<i64> = 5..=120;

/// The schedule a release ends when it stores the message.
pub(crate) struct Release<'a> {
    /// The pending generation being released.
    pub schedule: PendingSchedule<'a>,
    /// Its `sent` status.
    pub status: &'a Event,
    /// The end time to record, seconds.
    pub now: i64,
}

fn db_err(error: DbError) -> String {
    format!("database error: {}", error.kind())
}

fn count(outcome: &'static str) {
    metrics::counter!("buzz_scheduled_sends_total", "outcome" => outcome).increment(1);
}

/// Store a released `message` and end its schedule as sent, in one
/// transaction. Returns the stored message, whether it was new, and the DM
/// snapshots to dispatch, or `None` when the schedule is no longer pending at
/// the released generation; nothing is stored then.
pub(crate) async fn store(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    message: &Event,
    channel: Option<Uuid>,
    dm: Option<Uuid>,
    thread_meta: Option<buzz_db::event::ThreadMetadataParams<'_>>,
    release: &Release<'_>,
) -> Result<Option<(StoredEvent, bool, Vec<StoredEvent>)>, IngestError> {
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
    let sent = buzz_db::scheduled_send::mark_schedule_sent_in_transaction(
        &mut tx,
        &release.schedule,
        release.status,
        release.now,
    )
    .await
    .map_err(internal)?;
    if !sent {
        return Ok(None);
    }
    tx.commit().await.map_err(internal)?;
    Ok(Some((stored, inserted, snapshots)))
}

/// Pause before the next pass: [`PASS_EVERY`] after a healthy active pass,
/// jittered [`IDLE_POLL_EVERY`] when no active community has Send Later enabled
/// and the last pass found no work, or capped exponential backoff jittered down
/// by up to 20% after consecutive failures so pods recovering from a shared DB
/// outage do not retry in lockstep.
fn next_pass_pause(consecutive_failures: u32, active: bool, jitter_unit: f64) -> Duration {
    let jitter_scale = 1.0 - jitter_unit.clamp(0.0, 1.0) * 0.2;
    let base = match consecutive_failures {
        0 if active => return PASS_EVERY,
        0 => IDLE_POLL_EVERY,
        n => FAILED_PASS_MIN_PAUSE
            .saturating_mul(1u32 << (n - 1).min(16))
            .min(FAILED_PASS_MAX_PAUSE),
    };
    base.mul_f64(jitter_scale)
}

async fn any_community_enabled(state: &AppState) -> Result<bool, DbError> {
    if !relay_can_run_send_later(state) {
        return Ok(false);
    }
    let communities = state.db.active_community_ids().await?;
    Ok(communities
        .into_iter()
        .any(|community| is_enabled(state, community)))
}

/// Release due schedules until the process stops. Intended for `tokio::spawn`.
pub async fn run(state: Arc<AppState>) {
    if !relay_can_run_send_later(&state) {
        return;
    }
    // Spread pods across the poll interval on startup / rolling restart.
    tokio::time::sleep(PASS_EVERY.mul_f64(rand::random::<f64>())).await;
    let clock = || chrono::Utc::now().timestamp();
    let mut pass: u32 = 0;
    let mut consecutive_failures: u32 = 0;
    let mut any_enabled = false;
    let mut last_enabled_check: Option<Instant> = None;
    loop {
        let should_refresh_enabled =
            last_enabled_check.is_none_or(|t| t.elapsed() >= IDLE_POLL_EVERY);
        let enabled_now = if should_refresh_enabled {
            match any_community_enabled(&state).await {
                Ok(enabled) => {
                    any_enabled = enabled;
                    last_enabled_check = Some(Instant::now());
                    Ok(enabled)
                }
                Err(e) => Err(e),
            }
        } else {
            Ok(any_enabled)
        };
        let retention = pass.is_multiple_of(RETENTION_EVERY);
        pass = pass.wrapping_add(1);
        let active = match enabled_now {
            Ok(enabled) => match run_pass(&state, &clock, retention).await {
                Ok(had_work) => {
                    consecutive_failures = 0;
                    enabled || had_work
                }
                Err(e) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    error!(consecutive_failures, "scheduled send pass failed: {e}");
                    false
                }
            },
            Err(e) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                error!(
                    consecutive_failures,
                    "scheduled send community flag check failed: {e}"
                );
                false
            }
        };
        let pause = next_pass_pause(consecutive_failures, active, rand::random::<f64>());
        tokio::time::sleep(pause).await;
    }
}

async fn run_pass(
    state: &Arc<AppState>,
    clock: &(dyn Fn() -> i64 + Sync),
    retention: bool,
) -> Result<bool, DbError> {
    // Publish pre-existing cancellation statuses ahead of due releases so
    // cancellations do not wait behind a large burst of releases. If any
    // releases ran, sweep once more so newly discovered cancellations (e.g.
    // ban or channel deletion found at release) publish on the same tick.
    let cancelled_work = publish_cancellations(state, clock()).await?;
    let release_work = release_due(state, clock).await?;
    if release_work {
        let _ = publish_cancellations(state, clock()).await?;
    }
    if retention {
        let now = clock();
        state
            .db
            .expire_schedules(now - TEXT_RETENTION, now - STATUS_RETENTION)
            .await?;
    }
    Ok(cancelled_work || release_work)
}

/// One pass over the schedules that are due at `clock()`.
/// Returns whether any due schedules were found.
pub(crate) async fn release_due(
    state: &Arc<AppState>,
    clock: &(dyn Fn() -> i64 + Sync),
) -> Result<bool, DbError> {
    let mut after = None;
    let mut had_work = false;
    loop {
        let page = state
            .db
            .due_schedules(clock(), after.as_ref(), PAGE)
            .await?;
        if !page.is_empty() {
            had_work = true;
        }
        futures_util::stream::iter(&page)
            .for_each_concurrent(RELEASE_CONCURRENCY, |due| async move {
                if let Err(reason) = release(state, due, clock()).await {
                    count("deferred");
                    warn!(community = %due.community_id, "scheduled send deferred: {reason}");
                }
            })
            .await;
        if (page.len() as i64) < PAGE {
            return Ok(had_work);
        }
        after = page.into_iter().last();
    }
}

/// Store the status of each schedule the relay cancelled, up to one page.
/// Returns whether any unpublished cancellations were found.
pub(crate) async fn publish_cancellations(
    state: &Arc<AppState>,
    now: i64,
) -> Result<bool, DbError> {
    if state.config.relay_private_key.is_none() {
        return Ok(false);
    }
    let rows = state.db.schedules_awaiting_status(now, PAGE).await?;
    let had_work = !rows.is_empty();
    futures_util::stream::iter(rows)
        .for_each_concurrent(RELEASE_CONCURRENCY, |cancelled| async move {
            match state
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
                Ok(true) => {}
                Ok(false) => return,
                Err(error) => {
                    warn!(
                        community = %cancelled.community_id,
                        "schedule status claim deferred: {}",
                        db_err(error)
                    );
                    return;
                }
            }
            let schedule = PendingSchedule {
                author: &cancelled.author,
                schedule_id: &cancelled.schedule_id,
                generation: cancelled.generation,
            };
            let status = match status(state, &schedule, Outcome::Cancelled(&cancelled.reason), now)
            {
                Ok(status) => status,
                Err(reason) => {
                    warn!(community = %cancelled.community_id, "schedule status deferred: {reason}");
                    return;
                }
            };
            match state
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
                }
                Ok(false) => {}
                Err(error) => {
                    warn!(
                        community = %cancelled.community_id,
                        "schedule status deferred: {}",
                        db_err(error)
                    );
                }
            }
        })
        .await;
    Ok(had_work)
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

/// Take up one due schedule: send its message, end it unsent, or leave it for
/// a later pass.
pub(super) async fn release(
    state: &Arc<AppState>,
    due: &DueSchedule,
    now: i64,
) -> Result<(), String> {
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
    // The window closes whether or not the community is enabled; claim first so
    // multiple pods do not sign duplicate `missed` statuses for the same row.
    if now > due.not_before + RELEASE_WINDOW {
        if !state
            .db
            .claim_schedule(community, &schedule, now, now + STATUS_CLAIM_SECS)
            .await
            .map_err(db_err)?
        {
            return Ok(());
        }
        return end_unsent(state, &tenant, &schedule, None, now).await;
    }
    if !is_enabled(state, community) {
        return Ok(());
    }
    // No hold outlasts the window, so a schedule is missed when it closes.
    let retry_in = (now - due.not_before).clamp(*RETRY_SECS.start(), *RETRY_SECS.end());
    let held_until = (now + retry_in).min(due.not_before + RELEASE_WINDOW + 1);
    if !state
        .db
        .claim_schedule(community, &schedule, now, held_until)
        .await
        .map_err(db_err)?
    {
        return Ok(());
    }

    let instruction = state
        .db
        .get_event_by_id_for_event_write(community, &due.instruction_id)
        .await
        .map_err(db_err)?
        .ok_or("the instruction is not stored")?;
    let Ok(Instruction {
        form: Form::Active { not_before },
        ..
    }) = parse_instruction(&instruction.event, MAX_CONTENT_LEN)
    else {
        return Err("the stored instruction is not an active one".into());
    };
    let (message, channel) = open_scheduled_message(&instruction.event, not_before)
        .map_err(|reason| format!("the instruction does not open: {reason}"))?;

    // NIP-SL §Acceptance checks: use the owner stored with the send for
    // release-time ban/timeout checks and inner message `auth` tag checks.
    let due_owner: Option<[u8; 32]> = due
        .owner
        .as_deref()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    let due_owner_pk = due_owner
        .as_ref()
        .and_then(|bytes| PublicKey::from_slice(bytes).ok());
    if verify_scheduled_message_owner(&message, due_owner_pk, None, not_before as u64).is_err() {
        return end_unsent(state, &tenant, &schedule, Some("rejected"), now).await;
    }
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
            return cancel(state, community, CancelTarget::Pubkey(key), "banned", now).await;
        }
        if restriction
            .muted_until
            .is_some_and(|until| until > chrono::Utc::now())
        {
            return end_unsent(state, &tenant, &schedule, Some("restricted"), now).await;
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
            return end_unsent(state, &tenant, &schedule, Some("not_permitted"), now).await;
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
            return end_unsent(state, &tenant, &schedule, Some("not_permitted"), now).await;
        }
    }

    // The author's message rate limit, as a live session meets it.
    let rates = &state.auth.config().rate_limits;
    let is_agent = due_owner.is_some()
        || state
            .db
            .get_agent_channel_policy(community, &due.author)
            .await
            .map_err(db_err)?
            .is_some_and(|(_, owner)| owner.is_some());
    let per_minute = if is_agent {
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
    .map_err(|e| format!("message rate limit: {e:?}"))?;

    let sent = status(state, &schedule, Outcome::Sent(&message.id), now)?;
    let release = Release {
        schedule,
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
        // A cancel or a replacement landed first.
        Ok(_) => Ok(()),
        Err(ref err) if transient_ingest_error(err).is_some() => Err(transient_ingest_error(err)
            .unwrap_or("transient error")
            .to_string()),
        Err(IngestError::Ban {
            refusal: BanRefusal::Banned(_),
            ..
        }) => {
            cancel(
                state,
                community,
                CancelTarget::Pubkey(&due.author),
                "banned",
                now,
            )
            .await
        }
        Err(_) => match refusal(state, &tenant, &message, channel).await? {
            Refusal::ChannelDeleted => {
                cancel(
                    state,
                    community,
                    CancelTarget::Channel(channel),
                    "channel_deleted",
                    now,
                )
                .await
            }
            Refusal::Failed(reason) => {
                end_unsent(state, &tenant, &schedule, Some(reason), now).await
            }
        },
    }
}

/// Cancel the schedules a cause that is already in force covers. Their
/// statuses follow from [`publish_cancellations`].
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
) -> Result<Refusal, String> {
    let community = tenant.community();
    let author = message.pubkey.to_bytes();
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
    fn next_pass_pause_backs_off_with_cap_and_jitter() {
        assert_eq!(next_pass_pause(0, true, 0.0), PASS_EVERY);
        assert_eq!(next_pass_pause(0, true, 1.0), PASS_EVERY);
        assert_eq!(next_pass_pause(0, false, 0.0), IDLE_POLL_EVERY);
        assert_eq!(next_pass_pause(0, false, 1.0), Duration::from_secs(24));
        assert_eq!(next_pass_pause(1, true, 0.0), Duration::from_secs(2));
        assert_eq!(next_pass_pause(1, true, 1.0), Duration::from_millis(1_600));
        assert_eq!(next_pass_pause(2, true, 0.0), Duration::from_secs(4));
        assert_eq!(next_pass_pause(3, true, 0.0), Duration::from_secs(8));
        assert_eq!(next_pass_pause(4, true, 0.0), Duration::from_secs(16));
        assert_eq!(next_pass_pause(5, true, 0.0), FAILED_PASS_MAX_PAUSE);
        assert_eq!(next_pass_pause(u32::MAX, false, 0.0), FAILED_PASS_MAX_PAUSE);
        assert_eq!(
            next_pass_pause(u32::MAX, false, 1.0),
            Duration::from_secs(24)
        );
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
