//! NIP-SL schedule state: one `scheduled_sends` row per schedule address.
//!
//! Every writer goes through community admission, and every state change is a
//! conditional update of one row. Per-author writes serialize on a transaction
//! advisory lock for pending quota and ended-instruction retention. The
//! instruction and status events live in `events`; an instruction that is
//! replaced or erased is deleted, never soft-deleted, so its copy of the
//! message does not stay in storage.

use buzz_core::kind::{KIND_SCHEDULE_INSTRUCTION, KIND_SCHEDULE_STATUS};
use buzz_core::CommunityId;
use buzz_datastore_tracing::datastore_span;
use chrono::DateTime;
use nostr::Event;
use sqlx::Row;
use uuid::Uuid;

use crate::error::{DbError, Result};
use crate::observability::WriterOperation;
use crate::{AdmittedTx, Db};

/// The stored head of one schedule address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleHead {
    /// Generation of the stored instruction.
    pub generation: i64,
    /// Current state (`pending`, `sent`, `failed`, `missed`, `cancelled`, or `author_cancelled`).
    pub state: String,
    /// ID of the instruction that set this generation.
    pub instruction_id: Vec<u8>,
    /// That instruction's `created_at`.
    pub instruction_created_at: i64,
}

/// NIP-FI admission metadata carried by a deferred-action instruction.
///
/// Checked inside the acceptance transaction against durable disconnect records
/// and stored on `scheduled_sends` so later disconnect commands cancel matching
/// pending sends atomically across all communities (NIP-FI §Deferred actions).
#[derive(Clone, Copy, Debug)]
pub struct NipFiAdmissionContext<'a> {
    /// Issuer (`iss`) that admitted the session or HTTP request.
    pub issuer: &'a str,
    /// Verified assertion `iat` (seconds since epoch).
    pub iat_secs: i64,
    /// Verified assertion `iat` sub-second nanoseconds (`0..1_000_000_000`).
    pub iat_nanos: i32,
    /// Admission time sampled from the durable storage clock (seconds).
    pub admission_secs: i64,
    /// Admission time sub-second nanoseconds (`0..1_000_000_000`).
    pub admission_nanos: i32,
    /// Recorded owner of the admitting session/request, if any (checked on
    /// both active instructions and cancels).
    pub admission_owner: Option<[u8; 32]>,
}

/// A validated instruction to store at its address.
#[derive(Clone, Copy, Debug)]
pub struct ScheduleInstruction<'a> {
    /// The signed kind:30360 event.
    pub event: &'a Event,
    /// Its `d` tag.
    pub schedule_id: &'a str,
    /// Its `generation` tag.
    pub generation: i64,
    /// What the active form adds; `None` for the cancel form.
    pub active: Option<ActiveSchedule>,
    /// NIP-FI admission context, if the session/request was admitted under NIP-FI.
    pub nip_fi: Option<NipFiAdmissionContext<'a>>,
    /// Pending schedules one author may hold in a community, and ended
    /// instructions the relay keeps for that author.
    pub max_pending: i32,
}

/// What an active instruction records beside its event.
#[derive(Clone, Copy, Debug)]
pub struct ActiveSchedule {
    /// Release time, seconds.
    pub not_before: i64,
    /// Channel the message is addressed to.
    pub channel_id: Uuid,
    /// The owner verified for an agent author at acceptance, if any.
    pub owner: Option<[u8; 32]>,
}

/// What became of an instruction offered to [`Db::store_schedule_instruction`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstructionOutcome {
    /// Stored as the new head of its address.
    Stored,
    /// It already is the head of its address.
    Duplicate,
    /// The schedule at this address has ended.
    Ended,
    /// Its generation is not the stored generation plus one.
    StaleGeneration,
    /// It does not sort after the stored instruction.
    StaleReplacement,
    /// A cancel names an address that holds no schedule.
    NoSuchSchedule,
    /// The author already holds the maximum of pending schedules.
    QuotaExceeded,
    /// A durable NIP-FI disconnect record fences the admitting session/request.
    Disconnected,
}

/// Outcome of [`Db::record_nip_fi_disconnect_and_cancel`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisconnectRecordOutcome {
    /// Record committed and all matching pending sends across all communities
    /// cancelled in the same atomic transaction.
    Recorded {
        /// Number of pending scheduled sends cancelled.
        cancelled: u64,
    },
    /// Recording would exceed the per-issuer disconnect record bound; nothing
    /// was committed or cancelled.
    AtCapacity,
}

/// Summary of [`Db::withdraw_all_pending_schedules`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WithdrawPendingReport {
    /// Pending sends cancelled as `cancelled`/`withdrawn`.
    pub cancelled: u64,
    /// Communities in which at least one pending send was cancelled.
    pub communities: u64,
    /// Pending sends still present in non-tombstoned communities (for example,
    /// a community currently quiescing or fenced for deletion). Must be `0`
    /// before rolling back to a relay release that does not enforce NIP-FI
    /// §Deferred actions.
    pub remaining_pending: u64,
    /// Cancelled sends in active communities still waiting for a relay process
    /// to publish their `kind:30361` status.
    pub awaiting_status: u64,
}

impl InstructionOutcome {
    /// What the stored `head` of an address already decides about an
    /// instruction, or `None` when the instruction may be written over it.
    ///
    /// [`Db::store_schedule_instruction`] applies this to the head it reads in
    /// its transaction. A caller may apply it to [`Db::schedule_head`] first,
    /// to refuse an instruction before it does more expensive work.
    pub fn decided_by_head(
        head: Option<&ScheduleHead>,
        event: &Event,
        generation: i64,
        active: bool,
    ) -> Option<Self> {
        let Some(head) = head else {
            return match (active, generation) {
                (false, _) => Some(Self::NoSuchSchedule),
                (true, 1) => None,
                (true, _) => Some(Self::StaleGeneration),
            };
        };
        if head.instruction_id == event.id.as_bytes() {
            Some(Self::Duplicate)
        } else if head.state != "pending" {
            Some(Self::Ended)
        } else if generation != head.generation + 1 {
            Some(Self::StaleGeneration)
        } else if !replaces(event, head) {
            Some(Self::StaleReplacement)
        } else {
            None
        }
    }
}

/// A pending schedule whose release time has come.
#[derive(Clone, Debug)]
pub struct DueSchedule {
    /// Community that owns the schedule.
    pub community_id: CommunityId,
    /// Normalized host mapped to that community.
    pub host: String,
    /// Author key.
    pub author: Vec<u8>,
    /// Schedule address.
    pub schedule_id: String,
    /// Generation to release.
    pub generation: i64,
    /// Release time, seconds.
    pub not_before: i64,
    /// ID of the stored instruction.
    pub instruction_id: Vec<u8>,
    /// Verified owner recorded at acceptance for an agent author, if any.
    pub owner: Option<Vec<u8>>,
}

/// A schedule the relay cancelled whose status is not stored yet.
#[derive(Clone, Debug)]
pub struct UnpublishedCancellation {
    /// Community that owns the schedule.
    pub community_id: CommunityId,
    /// Normalized host mapped to that community.
    pub host: String,
    /// Author key.
    pub author: Vec<u8>,
    /// Schedule address.
    pub schedule_id: String,
    /// Generation that was cancelled.
    pub generation: i64,
    /// Why the relay cancelled it.
    pub reason: String,
}

/// One pending generation of one schedule, as a release addresses it.
#[derive(Clone, Copy, Debug)]
pub struct PendingSchedule<'a> {
    /// Author key.
    pub author: &'a [u8],
    /// Schedule address.
    pub schedule_id: &'a str,
    /// Generation the release read.
    pub generation: i64,
}

fn timestamp(secs: i64) -> Result<DateTime<chrono::Utc>> {
    DateTime::from_timestamp(secs, 0).ok_or(DbError::InvalidTimestamp(secs))
}

fn head_from_row(row: &sqlx::postgres::PgRow) -> Result<ScheduleHead> {
    Ok(ScheduleHead {
        generation: row.try_get("generation")?,
        state: row.try_get("state")?,
        instruction_id: row.try_get("instruction_id")?,
        instruction_created_at: row.try_get("instruction_created_at")?,
    })
}

/// Sorts before every author key in the due-schedule cursor.
const NO_AUTHOR: &[u8] = &[];

/// Delete one stored schedule event by its primary key.
async fn delete_schedule_event(
    tx: &mut AdmittedTx,
    kind: u32,
    id: &[u8],
    created_at: i64,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM events WHERE community_id = $1 AND created_at = $2 AND id = $3 AND kind = $4",
    )
    .bind(tx.community().as_uuid())
    .bind(timestamp(created_at)?)
    .bind(id)
    .bind(kind as i32)
    .execute(tx.conn())
    .await?;
    if kind == KIND_SCHEDULE_STATUS {
        sqlx::query("DELETE FROM event_mentions WHERE community_id = $1 AND event_id = $2")
            .bind(tx.community().as_uuid())
            .bind(id)
            .execute(tx.conn())
            .await?;
    }
    Ok(())
}

/// Delete the stored `kind:30360` instruction event for each returned row.
async fn delete_instruction_rows(
    tx: &mut AdmittedTx,
    rows: &[sqlx::postgres::PgRow],
) -> Result<()> {
    for row in rows {
        let id: Vec<u8> = row.try_get("instruction_id")?;
        delete_schedule_event(
            tx,
            KIND_SCHEDULE_INSTRUCTION,
            &id,
            row.try_get("instruction_created_at")?,
        )
        .await?;
    }
    Ok(())
}

/// Read the current time from the durable storage clock (`clock_timestamp()`).
async fn storage_clock_now_on(conn: &mut sqlx::PgConnection) -> Result<(i64, i32)> {
    let row = sqlx::query(
        "SELECT FLOOR(EXTRACT(EPOCH FROM ts))::bigint AS secs, \
                FLOOR((EXTRACT(EPOCH FROM ts) - FLOOR(EXTRACT(EPOCH FROM ts))) * 1000000000)::int AS nanos \
         FROM (SELECT clock_timestamp() AS ts) t",
    )
    .fetch_one(conn)
    .await?;
    Ok((row.try_get("secs")?, row.try_get("nanos")?))
}

/// Store a schedule event, which no other writer stores.
async fn insert_schedule_event(tx: &mut AdmittedTx, event: &Event) -> Result<()> {
    let (_, inserted) = crate::event::insert_event_in_transaction(tx, event, None).await?;
    if inserted {
        // Status events (`kind:30361`) carry `["p", "<author>"]` and are read
        // via `#p` (`INNER JOIN event_mentions`). Index mentions atomically
        // inside the same transaction so `#p` queries always see them.
        if u32::from(event.kind.as_u16()) == KIND_SCHEDULE_STATUS {
            crate::insert_mentions_in_transaction(tx, event, None).await?;
        }
        Ok(())
    } else {
        Err(DbError::InvalidData(
            "schedule event is already stored".to_string(),
        ))
    }
}

/// Whether `event` sorts after the stored instruction under NIP-01: a later
/// `created_at`, or the same second and a lexically lower id.
fn replaces(event: &Event, head: &ScheduleHead) -> bool {
    let created_at = event.created_at.as_secs() as i64;
    created_at > head.instruction_created_at
        || (created_at == head.instruction_created_at
            && event.id.as_bytes().as_slice() < head.instruction_id.as_slice())
}

/// Keep at most `max` ended instructions of `author`: erase those of the
/// schedules that ended earliest. Their addresses stay closed.
///
/// Callers MUST hold [`lock_author_schedules`] so concurrent ends cannot exceed
/// `max`.
async fn trim_ended_instructions(tx: &mut AdmittedTx, author: &[u8], max: i32) -> Result<()> {
    let erased = sqlx::query(
        "UPDATE scheduled_sends SET instruction_stored = false \
         WHERE community_id = $1 AND author = $2 AND schedule_id IN ( \
             SELECT schedule_id FROM scheduled_sends \
             WHERE community_id = $1 AND author = $2 AND instruction_stored \
               AND state <> 'pending' \
             ORDER BY ended_at DESC, schedule_id OFFSET $3) \
         RETURNING instruction_id, instruction_created_at",
    )
    .bind(tx.community().as_uuid())
    .bind(author)
    .bind(i64::from(max))
    .fetch_all(tx.conn())
    .await?;
    delete_instruction_rows(tx, &erased).await
}

/// Global lock order across all transactions (strictly acyclic):
///   1. `lock_nip_fi_issuer(issuer)` — shared on accept, exclusive on disconnect
///   2. community admission lock via `AdmittedTx` (ascending by community on disconnect)
///   3. `lock_author_schedules(community, author)` — exclusive on accept and unsent end
///   4. row locks on `scheduled_sends`
async fn lock_nip_fi_issuer(
    conn: &mut sqlx::PgConnection,
    issuer: &str,
    exclusive: bool,
) -> Result<()> {
    let sql = if exclusive {
        "SELECT pg_advisory_xact_lock(hashtextextended('buzz_nip_fi_deferred:' || $1, 0))"
    } else {
        "SELECT pg_advisory_xact_lock_shared(hashtextextended('buzz_nip_fi_deferred:' || $1, 0))"
    };
    sqlx::query(sql).bind(issuer).execute(conn).await?;
    Ok(())
}

async fn lock_author_schedules(tx: &mut AdmittedTx, author: &[u8]) -> Result<()> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(\
             hashtextextended('buzz_scheduled_sends:' || $1::text || ':' || encode($2, 'hex'), 0))",
    )
    .bind(tx.community().as_uuid())
    .bind(author)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Whether any durable NIP-FI disconnect record fences the admission `fi` for
/// `author` or `owner`.
async fn is_admission_fenced(
    conn: &mut sqlx::PgConnection,
    fi: NipFiAdmissionContext<'_>,
    author: &[u8; 32],
    owner: Option<[u8; 32]>,
) -> Result<bool> {
    let mut targets: Vec<&[u8]> = Vec::with_capacity(2);
    targets.push(author.as_slice());
    if let Some(ref owner) = owner {
        if owner != author {
            targets.push(owner.as_slice());
        }
    }
    let fenced: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 FROM nip_fi_disconnects \
             WHERE issuer = $1 \
               AND target_pubkey = ANY($2) \
               AND (revoke_through IS NULL OR ($3, $4) <= (revoke_through, 0)) \
               AND (($5, $6) <= (recorded_at_secs, recorded_at_nanos) \
                    OR ($5, $6) < (until_secs, until_nanos)) \
         )",
    )
    .bind(fi.issuer)
    .bind(&targets)
    .bind(fi.iat_secs)
    .bind(fi.iat_nanos)
    .bind(fi.admission_secs)
    .bind(fi.admission_nanos)
    .fetch_one(conn)
    .await?;
    Ok(fenced)
}

/// Write `instruction` over the locked head of its address.
async fn write_instruction(
    tx: &mut AdmittedTx,
    instruction: &ScheduleInstruction<'_>,
    now: i64,
) -> Result<InstructionOutcome> {
    let community = tx.community();
    let event = instruction.event;
    let author = event.pubkey.to_bytes();
    let id = event.id.as_bytes().as_slice();
    let created_at = event.created_at.as_secs() as i64;
    lock_author_schedules(tx, &author).await?;

    let head = sqlx::query(
        "SELECT generation, state, instruction_id, instruction_created_at \
         FROM scheduled_sends \
         WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
         FOR UPDATE",
    )
    .bind(community.as_uuid())
    .bind(author.as_slice())
    .bind(instruction.schedule_id)
    .fetch_optional(tx.conn())
    .await?
    .as_ref()
    .map(head_from_row)
    .transpose()?;

    if let Some(refusal) = InstructionOutcome::decided_by_head(
        head.as_ref(),
        event,
        instruction.generation,
        instruction.active.is_some(),
    ) {
        return Ok(refusal);
    }

    // NIP-SL check 12 (applies to both active instructions and cancels):
    // caller (`store_schedule_instruction`) holds the shared issuer lock
    // BEFORE community admission. Refuse if any disconnect record fences it.
    if let Some(fi) = instruction.nip_fi {
        let owner = fi
            .admission_owner
            .or_else(|| instruction.active.and_then(|a| a.owner));
        if is_admission_fenced(tx.conn(), fi, &author, owner).await? {
            return Ok(InstructionOutcome::Disconnected);
        }
    }

    let (issuer, iat_secs, iat_nanos) = match instruction.nip_fi {
        Some(fi) => (Some(fi.issuer), Some(fi.iat_secs), Some(fi.iat_nanos)),
        None => (None, None, None),
    };

    let Some(head) = head else {
        let Some(active) = instruction.active else {
            return Ok(InstructionOutcome::NoSuchSchedule);
        };
        let pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scheduled_sends \
             WHERE community_id = $1 AND author = $2 AND state = 'pending'",
        )
        .bind(community.as_uuid())
        .bind(author.as_slice())
        .fetch_one(tx.conn())
        .await?;
        if pending >= i64::from(instruction.max_pending) {
            return Ok(InstructionOutcome::QuotaExceeded);
        }
        sqlx::query(
            "INSERT INTO scheduled_sends (community_id, author, schedule_id, generation, state, \
                 not_before, instruction_id, instruction_created_at, instruction_stored, \
                 channel_id, issuer, iat_secs, iat_nanos, owner) \
             VALUES ($1, $2, $3, 1, 'pending', $4, $5, $6, true, $7, $8, $9, $10, $11)",
        )
        .bind(community.as_uuid())
        .bind(author.as_slice())
        .bind(instruction.schedule_id)
        .bind(active.not_before)
        .bind(id)
        .bind(created_at)
        .bind(active.channel_id)
        .bind(issuer)
        .bind(iat_secs)
        .bind(iat_nanos)
        .bind(active.owner.as_ref().map(<[u8; 32]>::as_slice))
        .execute(tx.conn())
        .await?;
        insert_schedule_event(tx, event).await?;
        return Ok(InstructionOutcome::Stored);
    };

    // Row is locked FOR UPDATE and verified pending at `head.generation`.
    let replaced = match instruction.active {
        Some(active) => sqlx::query(
            "UPDATE scheduled_sends SET generation = $5, not_before = $6, instruction_id = $7, \
                 instruction_created_at = $8, channel_id = $9, issuer = $10, iat_secs = $11, \
                 iat_nanos = $12, owner = $13, claimed_until = NULL \
             WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
               AND state = 'pending' AND generation = $4",
        )
        .bind(community.as_uuid())
        .bind(author.as_slice())
        .bind(instruction.schedule_id)
        .bind(head.generation)
        .bind(instruction.generation)
        .bind(active.not_before)
        .bind(id)
        .bind(created_at)
        .bind(active.channel_id)
        .bind(issuer)
        .bind(iat_secs)
        .bind(iat_nanos)
        .bind(active.owner.as_ref().map(<[u8; 32]>::as_slice)),
        None => sqlx::query(
            "UPDATE scheduled_sends SET generation = $5, state = 'author_cancelled', \
                 instruction_id = $6, instruction_created_at = $7, channel_id = NULL, \
                 ended_at = $8 \
             WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
               AND state = 'pending' AND generation = $4",
        )
        .bind(community.as_uuid())
        .bind(author.as_slice())
        .bind(instruction.schedule_id)
        .bind(head.generation)
        .bind(instruction.generation)
        .bind(id)
        .bind(created_at)
        .bind(now),
    }
    .execute(tx.conn())
    .await?
    .rows_affected();
    if replaced != 1 {
        return Err(DbError::InvalidData(
            "locked schedule row did not update".to_string(),
        ));
    }
    delete_schedule_event(
        tx,
        KIND_SCHEDULE_INSTRUCTION,
        &head.instruction_id,
        head.instruction_created_at,
    )
    .await?;
    insert_schedule_event(tx, event).await?;
    if instruction.active.is_none() {
        trim_ended_instructions(tx, &author, instruction.max_pending).await?;
    }
    Ok(InstructionOutcome::Stored)
}

/// End a pending generation and store its status, returning `false` when the
/// schedule is no longer pending at that generation.
async fn end_pending(
    tx: &mut AdmittedTx,
    schedule: &PendingSchedule<'_>,
    state: &str,
    reason: Option<&str>,
    status: &Event,
    keep_instruction: bool,
    now: i64,
) -> Result<bool> {
    let ended = sqlx::query(
        "UPDATE scheduled_sends SET state = $5, reason = $6, channel_id = NULL, \
             ended_at = $7, status_id = $8, status_created_at = $9, \
             instruction_stored = $10 \
         WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
           AND state = 'pending' AND generation = $4 \
         RETURNING instruction_id, instruction_created_at",
    )
    .bind(tx.community().as_uuid())
    .bind(schedule.author)
    .bind(schedule.schedule_id)
    .bind(schedule.generation)
    .bind(state)
    .bind(reason)
    .bind(now)
    .bind(status.id.as_bytes().as_slice())
    .bind(status.created_at.as_secs() as i64)
    .bind(keep_instruction)
    .fetch_optional(tx.conn())
    .await?;
    let Some(ended) = ended else {
        return Ok(false);
    };
    if !keep_instruction {
        let id: Vec<u8> = ended.try_get("instruction_id")?;
        delete_schedule_event(
            tx,
            KIND_SCHEDULE_INSTRUCTION,
            &id,
            ended.try_get("instruction_created_at")?,
        )
        .await?;
    }
    insert_schedule_event(tx, status).await?;
    Ok(true)
}

/// Which pending schedules of a community the relay cancels.
#[derive(Clone, Copy, Debug)]
pub enum CancelTarget<'a> {
    /// Those a key authored and those of the agents it owns.
    Pubkey(&'a [u8]),
    /// Those addressed to this channel.
    Channel(Uuid),
    /// Those admitted under `issuer` for `target` (or its agents) within `revoke_through`.
    NipFiDisconnect {
        /// Issuer that issued the disconnect command.
        issuer: &'a str,
        /// Target key (author or owner).
        target: &'a [u8; 32],
        /// Optional `iat` cutoff in seconds (`None` = whole key).
        revoke_through: Option<i64>,
    },
    /// Every pending schedule in the community (operator rollback withdrawal).
    All,
}

/// Cancel the pending schedules `target` selects, in the caller's transaction,
/// and erase their instructions. Returns how many were cancelled. Their
/// statuses are stored later ([`Db::schedules_awaiting_status`]).
///
/// Call it in the transaction that records the ban, disconnect, or channel
/// deletion, so that the cancellation and its cause are one change.
pub async fn cancel_schedules_in_transaction(
    tx: &mut AdmittedTx,
    target: CancelTarget<'_>,
    reason: &str,
    now: i64,
) -> Result<u64> {
    let community = *tx.community().as_uuid();
    let cancelled = match target {
        CancelTarget::Pubkey(pubkey) => {
            sqlx::query(
                "UPDATE scheduled_sends \
             SET state = 'cancelled', reason = $3, channel_id = NULL, \
                 claimed_until = NULL, ended_at = $4, instruction_stored = false \
             WHERE community_id = $1 AND state = 'pending' AND (author = $2 OR owner = $2) \
             RETURNING instruction_id, instruction_created_at",
            )
            .bind(community)
            .bind(pubkey)
            .bind(reason)
            .bind(now)
            .fetch_all(tx.conn())
            .await?
        }
        CancelTarget::Channel(channel_id) => {
            sqlx::query(
                "UPDATE scheduled_sends \
             SET state = 'cancelled', reason = $3, channel_id = NULL, \
                 claimed_until = NULL, ended_at = $4, instruction_stored = false \
             WHERE community_id = $1 AND state = 'pending' AND channel_id = $2 \
             RETURNING instruction_id, instruction_created_at",
            )
            .bind(community)
            .bind(channel_id)
            .bind(reason)
            .bind(now)
            .fetch_all(tx.conn())
            .await?
        }
        CancelTarget::NipFiDisconnect {
            issuer,
            target,
            revoke_through,
        } => {
            sqlx::query(
                "UPDATE scheduled_sends \
             SET state = 'cancelled', reason = $5, channel_id = NULL, \
                 claimed_until = NULL, ended_at = $6, instruction_stored = false \
             WHERE community_id = $1 AND state = 'pending' AND issuer = $2 \
               AND (author = $3 OR owner = $3) \
               AND ($4::bigint IS NULL OR (iat_secs, iat_nanos) <= ($4, 0)) \
             RETURNING instruction_id, instruction_created_at",
            )
            .bind(community)
            .bind(issuer)
            .bind(target.as_slice())
            .bind(revoke_through)
            .bind(reason)
            .bind(now)
            .fetch_all(tx.conn())
            .await?
        }
        CancelTarget::All => {
            sqlx::query(
                "UPDATE scheduled_sends \
             SET state = 'cancelled', reason = $2, channel_id = NULL, \
                 claimed_until = NULL, ended_at = $3, instruction_stored = false \
             WHERE community_id = $1 AND state = 'pending' \
             RETURNING instruction_id, instruction_created_at",
            )
            .bind(community)
            .bind(reason)
            .bind(now)
            .fetch_all(tx.conn())
            .await?
        }
    };
    delete_instruction_rows(tx, &cancelled).await?;
    Ok(cancelled.len() as u64)
}

/// End a pending generation as sent, in the transaction that stores its
/// message: store `status` and erase the instruction.
///
/// Returns `false` when the schedule is no longer pending at that generation
/// (it was cancelled, replaced or already released). The caller must then roll
/// back and store nothing.
pub async fn mark_schedule_sent_in_transaction(
    tx: &mut AdmittedTx,
    schedule: &PendingSchedule<'_>,
    status: &Event,
    now: i64,
) -> Result<bool> {
    end_pending(tx, schedule, "sent", None, status, false, now).await
}

/// Remove what the retention periods no longer keep in one community: the
/// instruction of a failed or missed schedule that ended at or before
/// `text_cutoff`, and every event and the row of a schedule that ended, and
/// whose status was signed, at or before `status_cutoff`, which reopens its
/// address.
async fn expire_in_transaction(
    tx: &mut AdmittedTx,
    text_cutoff: i64,
    status_cutoff: i64,
) -> Result<u64> {
    let community = tx.community();
    let erased = sqlx::query(
        "UPDATE scheduled_sends SET instruction_stored = false \
         WHERE community_id = $1 AND instruction_stored AND state IN ('failed', 'missed') \
           AND ended_at <= $2 \
         RETURNING instruction_id, instruction_created_at",
    )
    .bind(community.as_uuid())
    .bind(text_cutoff)
    .fetch_all(tx.conn())
    .await?;
    let removed = sqlx::query(
        "DELETE FROM scheduled_sends WHERE community_id = $1 AND ended_at <= $2 \
           AND (status_created_at IS NULL OR status_created_at <= $2) \
           AND NOT (state = 'cancelled' AND status_id IS NULL) \
         RETURNING instruction_id, instruction_created_at, instruction_stored, \
                   status_id, status_created_at",
    )
    .bind(community.as_uuid())
    .bind(status_cutoff)
    .fetch_all(tx.conn())
    .await?;
    delete_instruction_rows(tx, &erased).await?;
    for row in &removed {
        if row.try_get::<bool, _>("instruction_stored")? {
            let id: Vec<u8> = row.try_get("instruction_id")?;
            let created_at: i64 = row.try_get("instruction_created_at")?;
            delete_schedule_event(tx, KIND_SCHEDULE_INSTRUCTION, &id, created_at).await?;
        }
        let status: Option<Vec<u8>> = row.try_get("status_id")?;
        let created_at: Option<i64> = row.try_get("status_created_at")?;
        if let (Some(id), Some(created_at)) = (status, created_at) {
            delete_schedule_event(tx, KIND_SCHEDULE_STATUS, &id, created_at).await?;
        }
    }
    Ok((erased.len() + removed.len()) as u64)
}

impl Db {
    /// The stored head of a schedule address, if the address holds a schedule.
    #[datastore_span(name = "schedule_head", system = "postgresql")]
    pub async fn schedule_head(
        &self,
        community: CommunityId,
        author: &[u8],
        schedule_id: &str,
    ) -> Result<Option<ScheduleHead>> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Authorization)
                .await?;
        sqlx::query(
            "SELECT generation, state, instruction_id, instruction_created_at \
             FROM scheduled_sends \
             WHERE community_id = $1 AND author = $2 AND schedule_id = $3",
        )
        .bind(community.as_uuid())
        .bind(author)
        .bind(schedule_id)
        .fetch_optional(&mut *conn)
        .await?
        .as_ref()
        .map(head_from_row)
        .transpose()
    }

    /// Store a validated instruction at its address, in one transaction with
    /// the ended, generation, ordering and quota checks.
    ///
    /// The active form opens an address at generation 1 or replaces a pending
    /// head at the next generation. The cancel form replaces a pending head
    /// and ends the schedule as cancelled by its author. Either way the replaced instruction
    /// is deleted. `now` is the end time a cancel records.
    #[datastore_span(name = "store_schedule_instruction", system = "postgresql")]
    pub async fn store_schedule_instruction(
        &self,
        community: CommunityId,
        instruction: &ScheduleInstruction<'_>,
        now: i64,
    ) -> Result<InstructionOutcome> {
        let mut tx = if let Some(fi) = instruction.nip_fi {
            // Global lock order: shared issuer lock BEFORE community admission.
            let connection =
                crate::observability::acquire_writer(&self.pool, WriterOperation::EventWrite)
                    .await?;
            let mut raw_tx = sqlx::Transaction::begin(connection, None).await?;
            lock_nip_fi_issuer(&mut raw_tx, fi.issuer, false).await?;
            let deletion_store = crate::store::deletion::DeletionStore::new(self.pool.clone());
            AdmittedTx::admit(raw_tx, &deletion_store, community).await?
        } else {
            crate::begin_community_event_write_transaction(
                &self.pool,
                community,
                WriterOperation::EventWrite,
            )
            .await?
        };
        let outcome = write_instruction(&mut tx, instruction, now).await?;
        if outcome == InstructionOutcome::Stored {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    /// Pending schedules whose release time is at or before `now` and that
    /// no process holds, oldest first, after the schedule `after` names when
    /// given.
    #[datastore_span(name = "due_schedules", system = "postgresql")]
    pub async fn due_schedules(
        &self,
        now: i64,
        after: Option<&DueSchedule>,
        limit: i64,
    ) -> Result<Vec<DueSchedule>> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let (not_before, community, author, schedule_id) = match after {
            Some(due) => (
                due.not_before,
                *due.community_id.as_uuid(),
                due.author.as_slice(),
                due.schedule_id.as_str(),
            ),
            None => (i64::MIN, Uuid::nil(), NO_AUTHOR, ""),
        };
        let rows = sqlx::query(
            "SELECT s.community_id, c.host, s.author, s.schedule_id, s.generation, \
                    s.not_before, s.instruction_id, s.owner \
             FROM scheduled_sends s JOIN communities c ON c.id = s.community_id \
             WHERE c.deleted_at IS NULL AND c.deletion_state = 'active' \
               AND s.state = 'pending' AND s.status_id IS NULL AND s.not_before <= $1 \
               AND (s.claimed_until IS NULL OR s.claimed_until <= $1) \
               AND (s.not_before, s.community_id, s.author, s.schedule_id) > ($2, $3, $4, $5) \
             ORDER BY s.not_before, s.community_id, s.author, s.schedule_id LIMIT $6",
        )
        .bind(now)
        .bind(not_before)
        .bind(community)
        .bind(author)
        .bind(schedule_id)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(DueSchedule {
                    community_id: CommunityId::from_uuid(row.try_get("community_id")?),
                    host: row.try_get("host")?,
                    author: row.try_get("author")?,
                    schedule_id: row.try_get("schedule_id")?,
                    generation: row.try_get("generation")?,
                    not_before: row.try_get("not_before")?,
                    instruction_id: row.try_get("instruction_id")?,
                    owner: row.try_get("owner")?,
                })
            })
            .collect()
    }

    /// Take up a due schedule until `until`. Returns `false` when another
    /// process holds it or it is no longer pending at that generation.
    ///
    /// The claim keeps several processes from running one release at once
    /// and spaces the attempts at it. It decides nothing: whether a release
    /// applies is decided by the change that ends the schedule.
    #[datastore_span(name = "claim_schedule", system = "postgresql")]
    pub async fn claim_schedule(
        &self,
        community: CommunityId,
        schedule: &PendingSchedule<'_>,
        now: i64,
        until: i64,
    ) -> Result<bool> {
        let mut tx = crate::begin_community_event_write_transaction(
            &self.pool,
            community,
            WriterOperation::Maintenance,
        )
        .await?;
        let claimed = sqlx::query(
            "UPDATE scheduled_sends SET claimed_until = $6 \
             WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
               AND state = 'pending' AND generation = $4 \
               AND (claimed_until IS NULL OR claimed_until <= $5)",
        )
        .bind(community.as_uuid())
        .bind(schedule.author)
        .bind(schedule.schedule_id)
        .bind(schedule.generation)
        .bind(now)
        .bind(until)
        .execute(tx.conn())
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(claimed == 1)
    }

    /// Cancel the pending schedules `target` selects in one transaction: see
    /// [`cancel_schedules_in_transaction`]. For a cause that a release finds
    /// already in force.
    #[datastore_span(name = "cancel_schedules", system = "postgresql")]
    pub async fn cancel_schedules(
        &self,
        community: CommunityId,
        target: CancelTarget<'_>,
        reason: &str,
        now: i64,
    ) -> Result<u64> {
        let mut tx = crate::begin_community_event_write_transaction(
            &self.pool,
            community,
            WriterOperation::EventWrite,
        )
        .await?;
        let cancelled = cancel_schedules_in_transaction(&mut tx, target, reason, now).await?;
        tx.commit().await?;
        Ok(cancelled)
    }

    /// End a pending generation as `failed` (when `reason` is `Some`) or
    /// `missed` (when `None`) and store `status`, in one transaction. The
    /// instruction stays readable until text retention passes or the author
    /// holds more than `max_pending` ended instructions. Returns `false` when
    /// the schedule is no longer pending at that generation.
    #[datastore_span(name = "end_schedule", system = "postgresql")]
    pub async fn end_schedule(
        &self,
        community: CommunityId,
        schedule: &PendingSchedule<'_>,
        reason: Option<&str>,
        status: &Event,
        max_pending: i32,
        now: i64,
    ) -> Result<bool> {
        let state = if reason.is_some() { "failed" } else { "missed" };
        let mut tx = crate::begin_community_event_write_transaction(
            &self.pool,
            community,
            WriterOperation::EventWrite,
        )
        .await?;
        lock_author_schedules(&mut tx, schedule.author).await?;
        let ended = end_pending(&mut tx, schedule, state, reason, status, true, now).await?;
        if ended {
            trim_ended_instructions(&mut tx, schedule.author, max_pending).await?;
            tx.commit().await?;
        }
        Ok(ended)
    }

    /// Schedules the relay cancelled whose status is not stored yet and that
    /// no process currently holds a claim on.
    #[datastore_span(name = "schedules_awaiting_status", system = "postgresql")]
    pub async fn schedules_awaiting_status(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<UnpublishedCancellation>> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let rows = sqlx::query(
            "SELECT s.community_id, c.host, s.author, s.schedule_id, s.generation, s.reason \
             FROM scheduled_sends s JOIN communities c ON c.id = s.community_id \
             WHERE c.deleted_at IS NULL AND c.deletion_state = 'active' \
               AND s.state = 'cancelled' AND s.status_id IS NULL \
               AND (s.claimed_until IS NULL OR s.claimed_until <= $1) \
             ORDER BY s.not_before LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(UnpublishedCancellation {
                    community_id: CommunityId::from_uuid(row.try_get("community_id")?),
                    host: row.try_get("host")?,
                    author: row.try_get("author")?,
                    schedule_id: row.try_get("schedule_id")?,
                    generation: row.try_get("generation")?,
                    reason: row
                        .try_get::<Option<String>, _>("reason")?
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    /// Earliest Unix timestamp (seconds) after which scheduled-send work may
    /// become actionable, or `None` when no active community has future pending
    /// sends, overdue claimed retries, or unpublished cancellations.
    ///
    /// Uses `idx_scheduled_sends_work (state, status_id, not_before)` for
    /// single-seek future lookup (`ORDER BY s.not_before ASC LIMIT 1`) rather
    /// than scanning all pending rows. Overdue unclaimed pending rows
    /// (`not_before <= now` with no active claim) are deliberately excluded:
    /// the release leader calls this immediately after `release_due`, so any
    /// row still unclaimed belongs to a community whose Send Later flag is off
    /// and is bounded by the leader's backstop sleep instead of hot-spinning.
    #[datastore_span(name = "next_schedule_wake_at", system = "postgresql")]
    pub async fn next_schedule_wake_at(&self, now: i64) -> Result<Option<i64>> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let next: Option<i64> = sqlx::query_scalar(
            "SELECT MIN(wake_at) FROM ( \
                (SELECT CASE \
                    WHEN s.claimed_until IS NULL OR s.claimed_until <= $1 THEN $1 \
                    ELSE s.claimed_until \
                 END AS wake_at \
                 FROM scheduled_sends s JOIN communities c ON c.id = s.community_id \
                 WHERE c.deleted_at IS NULL AND c.deletion_state = 'active' \
                   AND s.state = 'cancelled' AND s.status_id IS NULL \
                 ORDER BY 1 ASC LIMIT 1) \
                UNION ALL \
                (SELECT s.not_before AS wake_at \
                 FROM scheduled_sends s JOIN communities c ON c.id = s.community_id \
                 WHERE c.deleted_at IS NULL AND c.deletion_state = 'active' \
                   AND s.state = 'pending' AND s.status_id IS NULL \
                   AND s.not_before > $1 \
                 ORDER BY s.not_before ASC LIMIT 1) \
                UNION ALL \
                (SELECT MIN(s.claimed_until) AS wake_at \
                 FROM scheduled_sends s JOIN communities c ON c.id = s.community_id \
                 WHERE c.deleted_at IS NULL AND c.deletion_state = 'active' \
                   AND s.state = 'pending' AND s.status_id IS NULL \
                   AND s.not_before <= $1 \
                   AND s.claimed_until > $1) \
             ) AS candidates",
        )
        .bind(now)
        .fetch_one(&mut *conn)
        .await?;
        Ok(next)
    }

    /// Claim an unpublished cancellation row until `until` so only one relay
    /// process signs and stores its `kind:30361` status at a time.
    #[datastore_span(name = "claim_cancellation_status", system = "postgresql")]
    pub async fn claim_cancellation_status(
        &self,
        community: CommunityId,
        author: &[u8],
        schedule_id: &str,
        now: i64,
        until: i64,
    ) -> Result<bool> {
        let mut tx = crate::begin_community_event_write_transaction(
            &self.pool,
            community,
            WriterOperation::Maintenance,
        )
        .await?;
        let claimed = sqlx::query(
            "UPDATE scheduled_sends SET claimed_until = $5 \
             WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
               AND state = 'cancelled' AND status_id IS NULL \
               AND (claimed_until IS NULL OR claimed_until <= $4)",
        )
        .bind(community.as_uuid())
        .bind(author)
        .bind(schedule_id)
        .bind(now)
        .bind(until)
        .execute(tx.conn())
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(claimed == 1)
    }

    /// Store the status of a schedule the relay cancelled. Returns `false`
    /// when another process stored one first.
    #[datastore_span(name = "store_cancellation_status", system = "postgresql")]
    pub async fn store_cancellation_status(
        &self,
        community: CommunityId,
        author: &[u8],
        schedule_id: &str,
        status: &Event,
    ) -> Result<bool> {
        let mut tx = crate::begin_community_event_write_transaction(
            &self.pool,
            community,
            WriterOperation::EventWrite,
        )
        .await?;
        let recorded = sqlx::query(
            "UPDATE scheduled_sends SET status_id = $4, status_created_at = $5 \
             WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
               AND state = 'cancelled' AND status_id IS NULL",
        )
        .bind(community.as_uuid())
        .bind(author)
        .bind(schedule_id)
        .bind(status.id.as_bytes().as_slice())
        .bind(status.created_at.as_secs() as i64)
        .execute(tx.conn())
        .await?
        .rows_affected();
        if recorded == 0 {
            return Ok(false);
        }
        insert_schedule_event(&mut tx, status).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Read the current time from the durable storage clock (`clock_timestamp()`),
    /// returning `(secs, nanos)` with `nanos` in `0..1_000_000_000`.
    ///
    /// NIP-FI §Deferred actions requires reading every admission's time and
    /// `recorded_at` from one clock — that of the durable storage — so skew
    /// between relay processes cannot leave an admission unfenced.
    #[datastore_span(name = "storage_clock_now", system = "postgresql")]
    pub async fn storage_clock_now(&self) -> Result<(i64, i32)> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Authorization)
                .await?;
        storage_clock_now_on(&mut conn).await
    }

    /// Atomically commit a NIP-FI disconnect record and cancel every pending
    /// scheduled send across all communities whose admission the record fences
    /// (NIP-FI §Deferred actions).
    ///
    /// Returns [`DisconnectRecordOutcome::AtCapacity`] without committing or
    /// cancelling anything if inserting the record would exceed
    /// `max_records_per_issuer`.
    #[allow(clippy::too_many_arguments)]
    #[datastore_span(name = "record_nip_fi_disconnect_and_cancel", system = "postgresql")]
    pub async fn record_nip_fi_disconnect_and_cancel(
        &self,
        issuer: &str,
        target_pubkey: &[u8; 32],
        revoke_through: Option<i64>,
        until_secs: i64,
        until_nanos: i32,
        max_connection_lifetime_secs: i64,
        max_records_per_issuer: i64,
    ) -> Result<DisconnectRecordOutcome> {
        let connection =
            crate::observability::acquire_writer(&self.pool, WriterOperation::EventWrite).await?;
        let mut tx = sqlx::Transaction::begin(connection, None).await?;

        // Global lock order: exclusive issuer lock -> sorted community locks.
        // Serializes per-issuer capacity enforcement and concurrent accepts
        // for this issuer without lock cycles.
        lock_nip_fi_issuer(&mut tx, issuer, true).await?;

        // Sample `recorded_at` from the durable storage clock inside the tx.
        let (recorded_at_secs, recorded_at_nanos) = storage_clock_now_on(&mut tx).await?;

        // Prune expired records for this issuer.
        sqlx::query("DELETE FROM nip_fi_disconnects WHERE issuer = $1 AND retain_until_secs <= $2")
            .bind(issuer)
            .bind(recorded_at_secs)
            .execute(&mut *tx)
            .await?;

        // Retain until `max(recorded_at, until) + L` (+1s ceiling for sub-second nanos).
        let retain_until_secs = recorded_at_secs
            .max(until_secs)
            .saturating_add(max_connection_lifetime_secs.max(0))
            .saturating_add(1);

        // Check whether an existing kept record for `(issuer, target_pubkey)`
        // already fences every admission this new record fences and stays
        // retained at least as long.
        let already_dominated: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM nip_fi_disconnects \
                 WHERE issuer = $1 AND target_pubkey = $2 \
                   AND (revoke_through IS NULL \
                        OR ($3::bigint IS NOT NULL AND revoke_through >= $3)) \
                   AND (($4, $5) <= (recorded_at_secs, recorded_at_nanos) \
                        OR ($4, $5) < (until_secs, until_nanos)) \
                   AND (($6, $7) <= (recorded_at_secs, recorded_at_nanos) \
                        OR ($6, $7) <= (until_secs, until_nanos)) \
                   AND retain_until_secs >= $8 \
             )",
        )
        .bind(issuer)
        .bind(target_pubkey.as_slice())
        .bind(revoke_through)
        .bind(recorded_at_secs)
        .bind(recorded_at_nanos)
        .bind(until_secs)
        .bind(until_nanos)
        .bind(retain_until_secs)
        .fetch_one(&mut *tx)
        .await?;

        if !already_dominated {
            // Remove existing records for `(issuer, target_pubkey)` strictly
            // dominated by the new record so repeated disconnects do not
            // exhaust per-issuer capacity.
            sqlx::query(
                "DELETE FROM nip_fi_disconnects \
                 WHERE issuer = $1 AND target_pubkey = $2 \
                   AND ($3::bigint IS NULL \
                        OR (revoke_through IS NOT NULL AND revoke_through <= $3)) \
                   AND ((recorded_at_secs, recorded_at_nanos) <= ($4, $5) \
                        OR (recorded_at_secs, recorded_at_nanos) < ($6, $7)) \
                   AND ((until_secs, until_nanos) <= ($4, $5) \
                        OR (until_secs, until_nanos) <= ($6, $7)) \
                   AND retain_until_secs <= $8",
            )
            .bind(issuer)
            .bind(target_pubkey.as_slice())
            .bind(revoke_through)
            .bind(recorded_at_secs)
            .bind(recorded_at_nanos)
            .bind(until_secs)
            .bind(until_nanos)
            .bind(retain_until_secs)
            .execute(&mut *tx)
            .await?;

            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM nip_fi_disconnects WHERE issuer = $1")
                    .bind(issuer)
                    .fetch_one(&mut *tx)
                    .await?;
            if count >= max_records_per_issuer {
                tx.rollback().await?;
                return Ok(DisconnectRecordOutcome::AtCapacity);
            }

            sqlx::query(
                "INSERT INTO nip_fi_disconnects ( \
                     issuer, target_pubkey, revoke_through, \
                     recorded_at_secs, recorded_at_nanos, \
                     until_secs, until_nanos, retain_until_secs \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(issuer)
            .bind(target_pubkey.as_slice())
            .bind(revoke_through)
            .bind(recorded_at_secs)
            .bind(recorded_at_nanos)
            .bind(until_secs)
            .bind(until_nanos)
            .bind(retain_until_secs)
            .execute(&mut *tx)
            .await?;
        }

        // Cancel every pending deferred action across all communities whose
        // admission this record fences, admitting each affected community in
        // sorted order inside the same transaction.
        let communities: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT community_id FROM scheduled_sends \
             WHERE state = 'pending' AND issuer = $1 \
               AND (author = $2 OR owner = $2) \
               AND ($3::bigint IS NULL OR (iat_secs, iat_nanos) <= ($3, 0)) \
             ORDER BY community_id ASC",
        )
        .bind(issuer)
        .bind(target_pubkey.as_slice())
        .bind(revoke_through)
        .fetch_all(&mut *tx)
        .await?;

        let deletion_store = crate::store::deletion::DeletionStore::new(self.pool.clone());
        let mut total_cancelled = 0u64;
        for community_uuid in communities {
            let community = CommunityId::from_uuid(community_uuid);
            let mut admitted = match AdmittedTx::try_admit(tx, &deletion_store, community).await? {
                crate::runtime::AdmitAttempt::Admitted(admitted) => admitted,
                crate::runtime::AdmitAttempt::MissingOrTombstoned(returned_tx) => {
                    // Tombstoned or deleted communities can never transition back
                    // to `active`, so their pending sends can never be released.
                    tx = returned_tx;
                    continue;
                }
                crate::runtime::AdmitAttempt::Fenced(returned_tx, err) => {
                    // A quiescing or fenced community may still abort deletion and
                    // return to `active`. NIP-FI requires cancelling in every
                    // community before answering 200, so roll back and fail closed.
                    returned_tx.rollback().await?;
                    return Err(err);
                }
            };
            let cancelled = cancel_schedules_in_transaction(
                &mut admitted,
                CancelTarget::NipFiDisconnect {
                    issuer,
                    target: target_pubkey,
                    revoke_through,
                },
                "disconnected",
                recorded_at_secs,
            )
            .await?;
            total_cancelled += cancelled;
            tx = admitted.into_transaction();
        }

        tx.commit().await?;
        Ok(DisconnectRecordOutcome::Recorded {
            cancelled: total_cancelled,
        })
    }

    /// Operator rollback primitive (NIP-FI §Deferred actions, NIP-SL §Status):
    /// cancel every pending scheduled send across all active communities with
    /// reason `withdrawn` and erase their stored instructions.
    ///
    /// Permanently tombstoned or missing communities are skipped. Reversibly
    /// fenced/quiescing communities cannot be written; any pending rows left in
    /// them are counted in [`WithdrawPendingReport::remaining_pending`] so the
    /// operator refuses to roll back while deferred actions remain pending.
    #[datastore_span(name = "withdraw_all_pending_schedules", system = "postgresql")]
    pub async fn withdraw_all_pending_schedules(&self, now: i64) -> Result<WithdrawPendingReport> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let community_uuids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT community_id FROM scheduled_sends \
             WHERE state = 'pending' \
             ORDER BY community_id ASC",
        )
        .fetch_all(&mut *conn)
        .await?;
        drop(conn);

        let deletion_store = crate::store::deletion::DeletionStore::new(self.pool.clone());
        let mut cancelled = 0u64;
        let mut communities = 0u64;
        for community_uuid in community_uuids {
            let community = CommunityId::from_uuid(community_uuid);
            let connection =
                crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance)
                    .await?;
            let tx = sqlx::Transaction::begin(connection, None).await?;
            match AdmittedTx::try_admit(tx, &deletion_store, community).await? {
                crate::runtime::AdmitAttempt::Admitted(mut admitted) => {
                    let n = cancel_schedules_in_transaction(
                        &mut admitted,
                        CancelTarget::All,
                        "withdrawn",
                        now,
                    )
                    .await?;
                    admitted.commit().await?;
                    if n > 0 {
                        cancelled += n;
                        communities += 1;
                    }
                }
                crate::runtime::AdmitAttempt::MissingOrTombstoned(returned_tx)
                | crate::runtime::AdmitAttempt::Fenced(returned_tx, _) => {
                    returned_tx.rollback().await?;
                }
            }
        }

        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let remaining_pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scheduled_sends s \
             JOIN communities c ON c.id = s.community_id \
             WHERE c.deleted_at IS NULL AND s.state = 'pending'",
        )
        .fetch_one(&mut *conn)
        .await?;
        let awaiting_status: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scheduled_sends s \
             JOIN communities c ON c.id = s.community_id \
             WHERE c.deleted_at IS NULL AND c.deletion_state = 'active' \
               AND s.state = 'cancelled' AND s.status_id IS NULL",
        )
        .fetch_one(&mut *conn)
        .await?;

        Ok(WithdrawPendingReport {
            cancelled,
            communities,
            remaining_pending: remaining_pending.max(0) as u64,
            awaiting_status: awaiting_status.max(0) as u64,
        })
    }

    /// Return the IDs of all currently active, non-deleted communities.
    #[datastore_span(name = "active_community_ids", system = "postgresql")]
    pub async fn active_community_ids(&self) -> Result<Vec<CommunityId>> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM communities WHERE deleted_at IS NULL AND deletion_state = 'active'",
        )
        .fetch_all(&mut *conn)
        .await?;
        Ok(ids.into_iter().map(CommunityId::from_uuid).collect())
    }

    /// Apply the retention periods in every community that has something past
    /// them: see `expire_in_transaction`. Returns how many schedules changed.
    #[datastore_span(name = "expire_schedules", system = "postgresql")]
    pub async fn expire_schedules(&self, text_cutoff: i64, status_cutoff: i64) -> Result<u64> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let communities: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT community_id FROM scheduled_sends \
             WHERE (ended_at <= $1 AND NOT (state = 'cancelled' AND status_id IS NULL)) \
                OR (ended_at <= $2 AND instruction_stored AND state IN ('failed', 'missed'))",
        )
        .bind(status_cutoff)
        .bind(text_cutoff)
        .fetch_all(&mut *conn)
        .await?;
        drop(conn);
        let changed = crate::sweep_admitted_communities(
            &self.pool,
            communities,
            WriterOperation::Maintenance,
            "scheduled_send_retention",
            |_, mut tx| async move {
                let changed = expire_in_transaction(&mut tx, text_cutoff, status_cutoff).await?;
                tx.commit().await?;
                Ok(changed)
            },
        )
        .await;
        Ok(changed.into_iter().sum())
    }
}

#[cfg(test)]
mod postgres_tests;
