//! NIP-SL schedule state: one `scheduled_sends` row per schedule address.
//!
//! Every state change is a conditional update of that row inside a
//! community-admitted transaction, so relay processes sharing the database
//! need no lock and no in-memory state: whichever change lands first wins and
//! the others find nothing to change. The instruction and status events live
//! in `events`; an instruction that is replaced or erased is deleted, never
//! soft-deleted, so its copy of the message does not stay in storage.

use buzz_core::kind::{KIND_SCHEDULE_INSTRUCTION, KIND_SCHEDULE_STATUS};
use buzz_core::CommunityId;
use chrono::DateTime;
use nostr::Event;
use sha2::{Digest as _, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::error::{DbError, Result};
use crate::observability::WriterOperation;
use crate::{AdmittedTx, Db};

/// Racing writers of one address retry this many times before the write fails.
const WRITE_ATTEMPTS: usize = 8;

/// The state of a schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScheduleState {
    /// Waiting for its release time.
    Pending,
    /// Released: the message is stored.
    Sent,
    /// A release check refused it for good.
    Failed,
    /// The release window passed.
    Missed,
    /// The relay cancelled it.
    Cancelled,
    /// Its author cancelled it.
    AuthorCancelled,
}

impl ScheduleState {
    /// The stored and wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sent => "sent",
            Self::Failed => "failed",
            Self::Missed => "missed",
            Self::Cancelled => "cancelled",
            Self::AuthorCancelled => "author_cancelled",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        [
            Self::Pending,
            Self::Sent,
            Self::Failed,
            Self::Missed,
            Self::Cancelled,
            Self::AuthorCancelled,
        ]
        .into_iter()
        .find(|state| state.as_str() == value)
        .ok_or_else(|| DbError::InvalidData(format!("unknown schedule state {value}")))
    }
}

/// The stored head of one schedule address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleHead {
    /// Generation of the stored instruction.
    pub generation: i64,
    /// Current state.
    pub state: ScheduleState,
    /// ID of the instruction that set this generation.
    pub instruction_id: Vec<u8>,
    /// That instruction's `created_at`.
    pub instruction_created_at: i64,
    /// Whether that instruction is still stored in `events`.
    pub instruction_stored: bool,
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
    /// Keyed hash of the channel the message is addressed to.
    pub channel_tag: [u8; 32],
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
        } else if head.state != ScheduleState::Pending {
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
        state: ScheduleState::parse(row.try_get("state")?)?,
        instruction_id: row.try_get("instruction_id")?,
        instruction_created_at: row.try_get("instruction_created_at")?,
        instruction_stored: row.try_get("instruction_stored")?,
    })
}

/// Sorts before every author key in the due-schedule cursor.
const NO_AUTHOR: &[u8] = &[];

const HEAD_SQL: &str = "SELECT generation, state, instruction_id, instruction_created_at, \
     instruction_stored FROM scheduled_sends \
     WHERE community_id = $1 AND author = $2 AND schedule_id = $3";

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
    Ok(())
}

/// Store a schedule event, which no other writer stores.
async fn insert_schedule_event(tx: &mut AdmittedTx, event: &Event) -> Result<()> {
    let (_, inserted) = crate::event::insert_event_in_transaction(tx, event, None).await?;
    if inserted {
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

/// The lowest free pending slot of `author`, or `None` when all are taken.
async fn free_slot(tx: &mut AdmittedTx, author: &[u8], max_pending: i32) -> Result<Option<i32>> {
    let used: Vec<i32> = sqlx::query_scalar(
        "SELECT slot FROM scheduled_sends \
         WHERE community_id = $1 AND author = $2 AND slot IS NOT NULL",
    )
    .bind(tx.community().as_uuid())
    .bind(author)
    .fetch_all(tx.conn())
    .await?;
    Ok((1..=max_pending).find(|slot| !used.contains(slot)))
}

/// Keep at most `max` ended instructions of `author`: erase those of the
/// schedules that ended earliest. Their addresses stay closed.
///
/// Ends that commit in separate transactions at the same moment do not see
/// each other, so the count can pass `max` by their number until the next
/// schedule of the author ends.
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
    for row in &erased {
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

/// Transaction-scoped advisory lock key for serializing per-issuer disconnect
/// record capacity enforcement in `record_nip_fi_disconnect_and_cancel`.
///
/// Global lock order across all transactions (strictly acyclic):
///   1. `nip_fi_issuer_lock_key(issuer)` (disconnect only)
///   2. `nip_fi_lock_key(issuer, pubkey)` (sorted ascending when two pubkeys)
///   3. community deletion lock via `AdmittedTx` (sorted ascending by community)
fn nip_fi_issuer_lock_key(issuer: &str) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"buzz_nip_fi_deferred_issuer\0");
    hasher.update(issuer.as_bytes());
    let digest = hasher.finalize();
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Transaction-scoped advisory lock key for serializing NIP-FI deferred-action
/// acceptance against disconnect commands for `(issuer, pubkey)`.
fn nip_fi_lock_key(issuer: &str, pubkey: &[u8; 32]) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"buzz_nip_fi_deferred_action\0");
    hasher.update(issuer.as_bytes());
    hasher.update(b"\0");
    hasher.update(pubkey);
    let digest = hasher.finalize();
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

async fn acquire_nip_fi_locks(
    conn: &mut sqlx::PgConnection,
    issuer: &str,
    author: &[u8; 32],
    owner: Option<[u8; 32]>,
) -> Result<()> {
    let mut keys = Vec::with_capacity(2);
    keys.push(nip_fi_lock_key(issuer, author));
    if let Some(owner) = owner {
        let owner_key = nip_fi_lock_key(issuer, &owner);
        if owner_key != keys[0] {
            keys.push(owner_key);
        }
    }
    keys.sort_unstable();
    for key in keys {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(key)
            .execute(&mut *conn)
            .await?;
    }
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
               AND (revoke_through IS NULL \
                    OR $3 < revoke_through \
                    OR ($3 = revoke_through AND $4 = 0)) \
               AND ( \
                    ($5 < recorded_at_secs OR ($5 = recorded_at_secs AND $6 <= recorded_at_nanos)) \
                    OR ($5 < until_secs OR ($5 = until_secs AND $6 < until_nanos)) \
               ) \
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

/// One attempt to write `instruction` over the head it read. `None` means a
/// racing writer changed the address first and the caller reads it again.
async fn write_instruction(
    tx: &mut AdmittedTx,
    instruction: &ScheduleInstruction<'_>,
    now: i64,
) -> Result<Option<InstructionOutcome>> {
    let community = tx.community();
    let event = instruction.event;
    let author = event.pubkey.to_bytes();
    let id = event.id.as_bytes().as_slice();
    let created_at = event.created_at.as_secs() as i64;
    let head = sqlx::query(HEAD_SQL)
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
        return Ok(Some(refusal));
    }

    // NIP-SL check 12 (applies to both active instructions and cancels):
    // caller (`store_schedule_instruction`) already took the sorted target
    // advisory locks BEFORE community admission (matching the global lock
    // order `issuer < target < community`). Refuse if any durable disconnect
    // record fences the admitting session/request.
    if let Some(fi) = instruction.nip_fi {
        let owner = fi
            .admission_owner
            .or_else(|| instruction.active.and_then(|a| a.owner));
        if is_admission_fenced(tx.conn(), fi, &author, owner).await? {
            return Ok(Some(InstructionOutcome::Disconnected));
        }
    }

    let (issuer, iat_secs, iat_nanos) = match instruction.nip_fi {
        Some(fi) => (Some(fi.issuer), Some(fi.iat_secs), Some(fi.iat_nanos)),
        None => (None, None, None),
    };

    let Some(head) = head else {
        let Some(active) = instruction.active else {
            return Ok(Some(InstructionOutcome::NoSuchSchedule));
        };
        let Some(slot) = free_slot(tx, &author, instruction.max_pending).await? else {
            return Ok(Some(InstructionOutcome::QuotaExceeded));
        };
        // A conflict on the address or on the slot inserts nothing: another
        // instruction for this author landed first.
        let inserted = sqlx::query(
            "INSERT INTO scheduled_sends (community_id, author, schedule_id, generation, state, \
                 not_before, instruction_id, instruction_created_at, instruction_stored, \
                 channel_tag, issuer, iat_secs, iat_nanos, owner, slot) \
             VALUES ($1, $2, $3, 1, 'pending', $4, $5, $6, true, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT DO NOTHING",
        )
        .bind(community.as_uuid())
        .bind(author.as_slice())
        .bind(instruction.schedule_id)
        .bind(active.not_before)
        .bind(id)
        .bind(created_at)
        .bind(active.channel_tag.as_slice())
        .bind(issuer)
        .bind(iat_secs)
        .bind(iat_nanos)
        .bind(active.owner.as_ref().map(<[u8; 32]>::as_slice))
        .bind(slot)
        .execute(tx.conn())
        .await?
        .rows_affected();
        if inserted == 0 {
            return Ok(None);
        }
        insert_schedule_event(tx, event).await?;
        return Ok(Some(InstructionOutcome::Stored));
    };

    // The update applies only to the head this attempt read, still pending.
    let replaced = match instruction.active {
        Some(active) => sqlx::query(
            "UPDATE scheduled_sends SET generation = $5, not_before = $6, instruction_id = $7, \
                 instruction_created_at = $8, channel_tag = $9, issuer = $10, iat_secs = $11, \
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
        .bind(active.channel_tag.as_slice())
        .bind(issuer)
        .bind(iat_secs)
        .bind(iat_nanos)
        .bind(active.owner.as_ref().map(<[u8; 32]>::as_slice)),
        None => sqlx::query(
            "UPDATE scheduled_sends SET generation = $5, state = 'author_cancelled', \
                 instruction_id = $6, instruction_created_at = $7, channel_tag = NULL, \
                 slot = NULL, ended_at = $8 \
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
    if replaced == 0 {
        return Ok(None);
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
    Ok(Some(InstructionOutcome::Stored))
}

/// End a pending generation and return its instruction's key, or `None` when
/// the schedule is no longer pending at that generation.
#[allow(clippy::too_many_arguments)]
async fn end_pending(
    tx: &mut AdmittedTx,
    schedule: &PendingSchedule<'_>,
    state: ScheduleState,
    reason: Option<&str>,
    message_id: Option<&[u8]>,
    status: &Event,
    keep_instruction: bool,
    now: i64,
) -> Result<bool> {
    let ended = sqlx::query(
        "UPDATE scheduled_sends SET state = $5, reason = $6, message_id = $7, slot = NULL, \
             channel_tag = NULL, ended_at = $8, status_id = $9, status_created_at = $10, \
             instruction_stored = $11 \
         WHERE community_id = $1 AND author = $2 AND schedule_id = $3 \
           AND state = 'pending' AND generation = $4 \
         RETURNING instruction_id, instruction_created_at",
    )
    .bind(tx.community().as_uuid())
    .bind(schedule.author)
    .bind(schedule.schedule_id)
    .bind(schedule.generation)
    .bind(state.as_str())
    .bind(reason)
    .bind(message_id)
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

/// The relay cancellation of a community's pending schedules, up to the
/// predicate that selects them (`$2`).
macro_rules! cancel_pending_sql {
    () => {
        "UPDATE scheduled_sends SET state = 'cancelled', reason = $3, slot = NULL, \
             channel_tag = NULL, ended_at = $4, instruction_stored = false \
         WHERE community_id = $1 AND state = 'pending' AND "
    };
}

/// The instruction keys a cancellation returns for erasure.
macro_rules! cancelled_instruction_sql {
    () => {
        " RETURNING instruction_id, instruction_created_at"
    };
}

/// Which pending schedules of a community the relay cancels.
#[derive(Clone, Copy, Debug)]
pub enum CancelTarget<'a> {
    /// Those a key authored and those of the agents it owns.
    Pubkey(&'a [u8]),
    /// Those addressed to the channel with this keyed hash.
    Channel(&'a [u8; 32]),
}

/// Cancel the pending schedules `target` selects, in the caller's transaction,
/// and erase their instructions. Returns how many were cancelled. Their
/// statuses are stored later ([`Db::schedules_awaiting_status`]).
///
/// Call it in the transaction that records the ban or the deletion, so that
/// the cancellation and its cause are one change.
pub async fn cancel_schedules_in_transaction(
    tx: &mut AdmittedTx,
    target: CancelTarget<'_>,
    reason: &str,
    now: i64,
) -> Result<u64> {
    let (statement, key): (&'static str, &[u8]) = match target {
        CancelTarget::Pubkey(pubkey) => (
            concat!(
                cancel_pending_sql!(),
                "(author = $2 OR owner = $2)",
                cancelled_instruction_sql!()
            ),
            pubkey,
        ),
        CancelTarget::Channel(tag) => (
            concat!(
                cancel_pending_sql!(),
                "channel_tag = $2",
                cancelled_instruction_sql!()
            ),
            tag.as_slice(),
        ),
    };
    let cancelled = sqlx::query(statement)
        .bind(tx.community().as_uuid())
        .bind(key)
        .bind(reason)
        .bind(now)
        .fetch_all(tx.conn())
        .await?;
    for row in &cancelled {
        let id: Vec<u8> = row.try_get("instruction_id")?;
        delete_schedule_event(
            tx,
            KIND_SCHEDULE_INSTRUCTION,
            &id,
            row.try_get("instruction_created_at")?,
        )
        .await?;
    }
    Ok(cancelled.len() as u64)
}

/// End a pending generation as sent, in the transaction that stores its
/// message: record the message, store `status` and erase the instruction.
///
/// Returns `false` when the schedule is no longer pending at that generation
/// (it was cancelled, replaced or already released). The caller must then roll
/// back and store nothing.
pub async fn mark_schedule_sent_in_transaction(
    tx: &mut AdmittedTx,
    schedule: &PendingSchedule<'_>,
    message_id: &[u8],
    status: &Event,
    now: i64,
) -> Result<bool> {
    end_pending(
        tx,
        schedule,
        ScheduleState::Sent,
        None,
        Some(message_id),
        status,
        false,
        now,
    )
    .await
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
         RETURNING instruction_id, instruction_created_at, status_id, status_created_at",
    )
    .bind(community.as_uuid())
    .bind(status_cutoff)
    .fetch_all(tx.conn())
    .await?;
    for row in erased.iter().chain(&removed) {
        let id: Vec<u8> = row.try_get("instruction_id")?;
        delete_schedule_event(
            tx,
            KIND_SCHEDULE_INSTRUCTION,
            &id,
            row.try_get("instruction_created_at")?,
        )
        .await?;
    }
    for row in &removed {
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
    pub async fn schedule_head(
        &self,
        community: CommunityId,
        author: &[u8],
        schedule_id: &str,
    ) -> Result<Option<ScheduleHead>> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Authorization)
                .await?;
        sqlx::query(HEAD_SQL)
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
    pub async fn store_schedule_instruction(
        &self,
        community: CommunityId,
        instruction: &ScheduleInstruction<'_>,
        now: i64,
    ) -> Result<InstructionOutcome> {
        let author = instruction.event.pubkey.to_bytes();
        let deletion_store = crate::store::deletion::DeletionStore::new(self.pool.clone());
        for _ in 0..WRITE_ATTEMPTS {
            let mut tx = if let Some(fi) = instruction.nip_fi {
                // Global lock order: target advisory lock(s) BEFORE community
                // admission lock, preventing any cycle with concurrent
                // disconnect + queued exclusive community deletion.
                let connection =
                    crate::observability::acquire_writer(&self.pool, WriterOperation::EventWrite)
                        .await?;
                let mut raw_tx = sqlx::Transaction::begin(connection, None).await?;
                let owner = fi
                    .admission_owner
                    .or_else(|| instruction.active.and_then(|a| a.owner));
                acquire_nip_fi_locks(&mut raw_tx, fi.issuer, &author, owner).await?;
                AdmittedTx::admit(raw_tx, &deletion_store, community).await?
            } else {
                crate::begin_community_event_write_transaction(
                    &self.pool,
                    community,
                    WriterOperation::EventWrite,
                )
                .await?
            };
            match write_instruction(&mut tx, instruction, now).await? {
                Some(InstructionOutcome::Stored) => {
                    tx.commit().await?;
                    return Ok(InstructionOutcome::Stored);
                }
                Some(outcome) => return Ok(outcome),
                None => {}
            }
        }
        Err(DbError::InvalidData(
            "schedule address kept changing under the write".to_string(),
        ))
    }

    /// Pending schedules whose release time is at or before `now` and that
    /// no process holds, oldest first, after the schedule `after` names when
    /// given.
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

    /// End a pending generation as failed or missed and store `status`, in one
    /// transaction. The instruction stays readable until the text retention
    /// passes or the author holds more than `max_pending` ended
    /// instructions. Returns `false` when the schedule is no longer pending
    /// at that generation.
    #[allow(clippy::too_many_arguments)]
    pub async fn end_schedule(
        &self,
        community: CommunityId,
        schedule: &PendingSchedule<'_>,
        state: ScheduleState,
        reason: Option<&str>,
        status: &Event,
        max_pending: i32,
        now: i64,
    ) -> Result<bool> {
        if !matches!(state, ScheduleState::Failed | ScheduleState::Missed) {
            return Err(DbError::InvalidData(format!(
                "a release cannot end a schedule as {}",
                state.as_str()
            )));
        }
        let mut tx = crate::begin_community_event_write_transaction(
            &self.pool,
            community,
            WriterOperation::EventWrite,
        )
        .await?;
        let ended = end_pending(&mut tx, schedule, state, reason, None, status, true, now).await?;
        if ended {
            trim_ended_instructions(&mut tx, schedule.author, max_pending).await?;
            tx.commit().await?;
        }
        Ok(ended)
    }

    /// Schedules the relay cancelled whose status is not stored yet.
    pub async fn schedules_awaiting_status(
        &self,
        limit: i64,
    ) -> Result<Vec<UnpublishedCancellation>> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Maintenance).await?;
        let rows = sqlx::query(
            "SELECT s.community_id, c.host, s.author, s.schedule_id, s.generation, s.reason \
             FROM scheduled_sends s JOIN communities c ON c.id = s.community_id \
             WHERE c.deleted_at IS NULL AND c.deletion_state = 'active' \
               AND s.state = 'cancelled' AND s.status_id IS NULL \
             ORDER BY s.not_before LIMIT $1",
        )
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

    /// Store the status of a schedule the relay cancelled. Returns `false`
    /// when another process stored one first.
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
    pub async fn storage_clock_now(&self) -> Result<(i64, i32)> {
        let mut conn =
            crate::observability::acquire_writer(&self.pool, WriterOperation::Authorization)
                .await?;
        let row = sqlx::query(
            "SELECT FLOOR(EXTRACT(EPOCH FROM ts))::bigint AS secs, \
                    FLOOR((EXTRACT(EPOCH FROM ts) - FLOOR(EXTRACT(EPOCH FROM ts))) * 1000000000)::int AS nanos \
             FROM (SELECT clock_timestamp() AS ts) t",
        )
        .fetch_one(&mut *conn)
        .await?;
        Ok((row.try_get("secs")?, row.try_get("nanos")?))
    }

    /// Atomically commit a NIP-FI disconnect record and cancel every pending
    /// scheduled send across all communities whose admission the record fences
    /// (NIP-FI §Deferred actions).
    ///
    /// Returns [`DisconnectRecordOutcome::AtCapacity`] without committing or
    /// cancelling anything if inserting the record would exceed
    /// `max_records_per_issuer`.
    #[allow(clippy::too_many_arguments)]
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

        // Global lock order: issuer capacity lock -> target lock -> community locks.
        // Serializes per-issuer COUNT/INSERT capacity enforcement across concurrent
        // disconnects for distinct targets while preventing lock cycles with
        // acceptance + community deletion.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(nip_fi_issuer_lock_key(issuer))
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(nip_fi_lock_key(issuer, target_pubkey))
            .execute(&mut *tx)
            .await?;

        // Sample `recorded_at` from the durable storage clock inside the tx.
        let clock_row = sqlx::query(
            "SELECT FLOOR(EXTRACT(EPOCH FROM ts))::bigint AS secs, \
                    FLOOR((EXTRACT(EPOCH FROM ts) - FLOOR(EXTRACT(EPOCH FROM ts))) * 1000000000)::int AS nanos \
             FROM (SELECT clock_timestamp() AS ts) t",
        )
        .fetch_one(&mut *tx)
        .await?;
        let recorded_at_secs: i64 = clock_row.try_get("secs")?;
        let recorded_at_nanos: i32 = clock_row.try_get("nanos")?;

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
                   AND ( \
                        ($4 < recorded_at_secs OR ($4 = recorded_at_secs AND $5 <= recorded_at_nanos)) \
                        OR ($4 < until_secs OR ($4 = until_secs AND $5 < until_nanos)) \
                   ) \
                   AND ( \
                        ($6 < recorded_at_secs OR ($6 = recorded_at_secs AND $7 <= recorded_at_nanos)) \
                        OR ($6 < until_secs OR ($6 = until_secs AND $7 <= until_nanos)) \
                   ) \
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
                   AND ( \
                        (recorded_at_secs < $4 OR (recorded_at_secs = $4 AND recorded_at_nanos <= $5)) \
                        OR (recorded_at_secs < $6 OR (recorded_at_secs = $6 AND recorded_at_nanos < $7)) \
                   ) \
                   AND ( \
                        (until_secs < $4 OR (until_secs = $4 AND until_nanos <= $5)) \
                        OR (until_secs < $6 OR (until_secs = $6 AND until_nanos <= $7)) \
                   ) \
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
               AND ($3::bigint IS NULL \
                    OR iat_secs < $3 \
                    OR (iat_secs = $3 AND iat_nanos = 0)) \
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
                Ok(admitted) => admitted,
                Err((returned_tx, _)) => {
                    tx = returned_tx;
                    continue;
                }
            };
            let cancelled = sqlx::query(
                "UPDATE scheduled_sends \
                 SET state = 'cancelled', reason = 'disconnected', channel_tag = NULL, \
                     slot = NULL, ended_at = $5, instruction_stored = false \
                 WHERE community_id = $1 AND state = 'pending' AND issuer = $2 \
                   AND (author = $3 OR owner = $3) \
                   AND ($4::bigint IS NULL \
                        OR iat_secs < $4 \
                        OR (iat_secs = $4 AND iat_nanos = 0)) \
                 RETURNING instruction_id, instruction_created_at",
            )
            .bind(community_uuid)
            .bind(issuer)
            .bind(target_pubkey.as_slice())
            .bind(revoke_through)
            .bind(recorded_at_secs)
            .fetch_all(admitted.conn())
            .await?;
            for row in &cancelled {
                let id: Vec<u8> = row.try_get("instruction_id")?;
                delete_schedule_event(
                    &mut admitted,
                    KIND_SCHEDULE_INSTRUCTION,
                    &id,
                    row.try_get("instruction_created_at")?,
                )
                .await?;
            }
            total_cancelled += cancelled.len() as u64;
            tx = admitted.into_transaction();
        }

        tx.commit().await?;
        Ok(DisconnectRecordOutcome::Recorded {
            cancelled: total_cancelled,
        })
    }

    /// Apply the retention periods in every community that has something past
    /// them: see `expire_in_transaction`. Returns how many schedules changed.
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
