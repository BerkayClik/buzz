//! Community-admitted write transactions.

use std::collections::BTreeSet;

use buzz_core::CommunityId;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

use crate::deletion::{DeletionStore, ServingWriteLease};
use crate::Result;

/// A transaction that has passed community write admission.
///
/// Its only constructors take the shared community admission lock (or
/// validate a serving write lease) on the transaction they wrap, for the
/// community they record, so construction and admission are one step.
/// Write helpers take `&mut AdmittedTx` and read the community from it,
/// so the compiler rejects a raw [`sqlx::Transaction`] or a transaction
/// admitted for a different community.
///
/// Outside this crate the value exposes neither the inner transaction nor its
/// connection, so code there can't swap in another connection or run
/// statements on it, and [`AdmittedTx::commit`] and [`AdmittedTx::rollback`]
/// are the only ways it can end the transaction. Inside the crate, the
/// `conn()` accessor hands statements the connection; the type can't stop
/// crate code from issuing a raw `COMMIT` through it. Internal writers must
/// preserve this transaction boundary and use `commit()` for staged follow-up
/// work. Dropping the value without committing rolls back, as with
/// [`sqlx::Transaction`].
///
/// These are live regressions for the guarantee. Event-write helpers accept an
/// admitted transaction:
///
/// ```no_run
/// async fn write(tx: &mut buzz_db::AdmittedTx, event: &nostr::Event) {
///     let _ = buzz_db::event::insert_event_in_transaction(tx, event, None).await;
/// }
/// ```
///
/// but not a raw transaction, which carries no proof of admission:
///
/// ```compile_fail
/// async fn write(tx: &mut sqlx::Transaction<'static, sqlx::Postgres>, event: &nostr::Event) {
///     let _ = buzz_db::event::insert_event_in_transaction(tx, event, None).await;
/// }
/// ```
///
/// Code outside the crate cannot construct one through a conversion:
///
/// ```compile_fail
/// fn forge(tx: sqlx::Transaction<'static, sqlx::Postgres>) -> buzz_db::AdmittedTx {
///     tx.into()
/// }
/// ```
///
/// and cannot reach the connection to swap it out, through a dereference:
///
/// ```compile_fail
/// fn swap(tx: &mut buzz_db::AdmittedTx, other: &mut sqlx::PgConnection) {
///     std::mem::swap(&mut **tx, other);
/// }
/// ```
///
/// or through `AsMut`:
///
/// ```compile_fail
/// fn swap(tx: &mut buzz_db::AdmittedTx, other: &mut sqlx::PgConnection) {
///     std::mem::swap(AsMut::<sqlx::PgConnection>::as_mut(tx), other);
/// }
/// ```
#[must_use = "dropping an AdmittedTx rolls it back; call commit()"]
pub struct AdmittedTx {
    tx: Transaction<'static, Postgres>,
    community: CommunityId,
    /// Channels whose TTL deadline [`AdmittedTx::commit`] refreshes.
    ttl_refresh_channels: BTreeSet<Uuid>,
    push_enqueue: Option<super::push_enqueue::PushEnqueue>,
    push_events: Vec<StagedPushEvent>,
}

struct StagedPushEvent {
    event_id: Vec<u8>,
    created_at: DateTime<Utc>,
}

/// Outcome of [`AdmittedTx::try_admit`].
pub(crate) enum AdmitAttempt {
    /// Community is active and its shared deletion lock is held on the transaction.
    Admitted(AdmittedTx),
    /// Community is missing or tombstoned (`deleted_at IS NOT NULL`) and can
    /// never return to `active`.
    MissingOrTombstoned(Transaction<'static, Postgres>),
    /// Community is reversibly write-fenced (`quiescing` or `fenced`) and may
    /// still abort back to `active`.
    Fenced(Transaction<'static, Postgres>, crate::DbError),
}

impl AdmittedTx {
    /// Take the shared community admission lock on `tx` and wrap it.
    pub(crate) async fn admit(
        tx: Transaction<'static, Postgres>,
        store: &DeletionStore,
        community: CommunityId,
    ) -> Result<Self> {
        match Self::try_admit(tx, store, community).await? {
            AdmitAttempt::Admitted(admitted) => Ok(admitted),
            AdmitAttempt::MissingOrTombstoned(_) => Err(crate::DbError::AccessDenied(format!(
                "community {community} is missing or tombstoned"
            ))),
            AdmitAttempt::Fenced(_, err) => Err(err),
        }
    }

    /// Take the shared community admission lock on `tx` and classify the
    /// community's lifecycle state so the multi-community NIP-FI deferred-action
    /// disconnect transaction (`ARCHITECTURE.md` § *Supported Writer Contract*,
    /// `docs/nips/NIP-FI.md` § *Deferred actions*) can admit affected
    /// communities in ascending `community_id` order, skip permanently
    /// tombstoned/missing communities, and fail closed on reversibly fenced
    /// (`quiescing`/`fenced`) communities.
    pub(crate) async fn try_admit(
        mut tx: Transaction<'static, Postgres>,
        store: &DeletionStore,
        community: CommunityId,
    ) -> Result<AdmitAttempt> {
        match store
            .guard_transaction_classified(&mut tx, community)
            .await?
        {
            crate::store::deletion::CommunityWriteGuard::Active => {
                Ok(AdmitAttempt::Admitted(Self {
                    tx,
                    community,
                    ttl_refresh_channels: BTreeSet::new(),
                    push_enqueue: None,
                    push_events: Vec::new(),
                }))
            }
            crate::store::deletion::CommunityWriteGuard::MissingOrTombstoned => {
                Ok(AdmitAttempt::MissingOrTombstoned(tx))
            }
            crate::store::deletion::CommunityWriteGuard::Fenced(state) => Ok(AdmitAttempt::Fenced(
                tx,
                crate::DbError::AccessDenied(format!(
                    "community {community} is write-fenced ({state})"
                )),
            )),
        }
    }

    /// Unwrap the underlying transaction after completing per-community work
    /// that generated no channel-TTL or push follow-ups.
    pub(crate) fn into_transaction(self) -> Transaction<'static, Postgres> {
        debug_assert!(self.ttl_refresh_channels.is_empty());
        debug_assert!(self.push_events.is_empty());
        self.tx
    }

    /// Validate `lease` on `tx` under the community admission lock and wrap
    /// it for the lease's community.
    pub(super) async fn admit_with_serving_lease(
        mut tx: Transaction<'static, Postgres>,
        store: &DeletionStore,
        lease: &ServingWriteLease,
    ) -> Result<Self> {
        store
            .guard_transaction_with_serving_lease(&mut tx, lease)
            .await?;
        Ok(Self {
            tx,
            community: lease.community_id,
            ttl_refresh_channels: BTreeSet::new(),
            push_enqueue: None,
            push_events: Vec::new(),
        })
    }

    pub(crate) fn set_push_enqueue(&mut self, producer: Option<super::push_enqueue::PushEnqueue>) {
        self.push_enqueue = producer;
    }

    pub(crate) fn record_push_event(
        &mut self,
        event_id: &[u8],
        created_at: DateTime<Utc>,
        kind: i32,
    ) {
        if self.push_enqueue.is_some()
            && crate::store::event_follow_up::PUSH_MATCH_KINDS.contains(&kind)
        {
            // Bound transaction-local staging as well as the shared worker queue.
            if self.push_events.len() < super::push_enqueue::CAPACITY {
                self.push_events.push(StagedPushEvent {
                    event_id: event_id.to_vec(),
                    created_at,
                });
            } else {
                super::push_enqueue::record_drop("transaction_full");
            }
        }
    }

    /// The community this transaction was admitted for.
    pub fn community(&self) -> CommunityId {
        self.community
    }

    /// The admitted connection, for statements inside this crate.
    ///
    /// Crate-private on purpose: a public `&mut PgConnection` would let safe
    /// code `std::mem::swap` another connection in while keeping the proof of
    /// admission.
    pub(crate) fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    /// Record that an event committed with this transaction belongs to
    /// `channel_id`, so [`AdmittedTx::commit`] refreshes the channel's TTL.
    pub(crate) fn record_channel_event(&mut self, channel_id: Option<Uuid>, kind: i32) {
        if let Some(channel) = crate::store::event_follow_up::ttl_refresh_channel(channel_id, kind)
        {
            self.ttl_refresh_channels.insert(channel);
        }
    }

    /// Commit the transaction. This is the only commit path for admitted
    /// writes.
    ///
    /// Refreshes the TTL of every channel that received an event first, as
    /// the last statement before COMMIT.
    pub async fn commit(mut self) -> Result<()> {
        if !self.ttl_refresh_channels.is_empty() {
            crate::store::event_follow_up::refresh_channel_ttls(
                &mut self.tx,
                self.community,
                &self.ttl_refresh_channels,
            )
            .await?;
        }
        self.tx.commit().await?;
        if let Some(producer) = self.push_enqueue {
            for event in self.push_events {
                producer.submit(self.community, event.event_id, event.created_at);
            }
        }
        Ok(())
    }

    /// Roll the transaction back explicitly.
    pub async fn rollback(self) -> Result<()> {
        self.tx.rollback().await?;
        Ok(())
    }
}

impl std::fmt::Debug for AdmittedTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedTx")
            .field("community", &self.community)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "admitted_tx/postgres_tests.rs"]
mod postgres_tests;
