//! Schedule state transitions through the production entry points.

use super::*;
use nostr::{EventBuilder, Keys, Kind, Tag, Timestamp};
use sqlx::postgres::PgPoolOptions;

const T: i64 = 1_900_000_000;

struct Fixture {
    db: Db,
    community: CommunityId,
    /// The quota the instructions are stored under.
    max_pending: i32,
}

async fn fixture() -> Fixture {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&crate::test_support::database_url())
        .await
        .expect("test database");
    // Open the connections up front. A pool with one warm connection runs
    // racing writers one after another and the races below never happen.
    drop(futures_util::future::join_all((0..16).map(|_| pool.acquire())).await);
    let community = Uuid::new_v4();
    sqlx::query("INSERT INTO communities (id, host) VALUES ($1, $2)")
        .bind(community)
        .bind(format!("sched-{}.example", community.simple()))
        .execute(&pool)
        .await
        .expect("community");
    Fixture {
        db: Db::from_pool(pool),
        community: CommunityId::from_uuid(community),
        max_pending: 100,
    }
}

fn signed(keys: &Keys, kind: u32, created_at: i64, tags: &[[&str; 2]]) -> Event {
    EventBuilder::new(Kind::Custom(kind as u16), "ciphertext")
        .tags(
            tags.iter()
                .map(|tag| Tag::parse(tag.iter().copied()).expect("tag")),
        )
        .custom_created_at(Timestamp::from(created_at as u64))
        .sign_with_keys(keys)
        .expect("signed event")
}

fn schedule_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// An instruction event for `generation`, created `generation` seconds in.
fn instruction_event(keys: &Keys, schedule: &str, generation: i64) -> Event {
    signed(
        keys,
        KIND_SCHEDULE_INSTRUCTION,
        1_800_000_000 + generation,
        &[["d", schedule], ["generation", &generation.to_string()]],
    )
}

fn status_event(relay: &Keys, author: &Keys, schedule: &str) -> Event {
    let author = author.public_key().to_hex();
    signed(
        relay,
        KIND_SCHEDULE_STATUS,
        T,
        &[["d", &format!("{author}:{schedule}")], ["p", &author]],
    )
}

const ACTIVE: ActiveSchedule = ActiveSchedule {
    not_before: T,
    channel_id: Uuid::from_u128(1),
    owner: None,
};

impl Fixture {
    async fn store(
        &self,
        event: &Event,
        schedule: &str,
        generation: i64,
        active: Option<ActiveSchedule>,
    ) -> InstructionOutcome {
        self.store_at(event, schedule, generation, active, T).await
    }

    /// [`Self::store`] with the relay's clock at `now`.
    async fn store_at(
        &self,
        event: &Event,
        schedule: &str,
        generation: i64,
        active: Option<ActiveSchedule>,
        now: i64,
    ) -> InstructionOutcome {
        let instruction = ScheduleInstruction {
            event,
            schedule_id: schedule,
            generation,
            active,
            nip_fi: None,
            max_pending: self.max_pending,
        };
        self.db
            .store_schedule_instruction(self.community, &instruction, now)
            .await
            .expect("store instruction")
    }

    /// Open a schedule at generation 1 and return its instruction.
    async fn open(&self, author: &Keys, schedule: &str, active: ActiveSchedule) -> Event {
        let event = instruction_event(author, schedule, 1);
        assert_eq!(
            self.store(&event, schedule, 1, Some(active)).await,
            InstructionOutcome::Stored
        );
        event
    }

    async fn state(&self, author: &Keys, schedule: &str) -> String {
        self.state_in(self.community, author, schedule).await
    }

    async fn state_in(&self, community: CommunityId, author: &Keys, schedule: &str) -> String {
        self.db
            .schedule_head(community, &author.public_key().to_bytes(), schedule)
            .await
            .expect("head")
            .expect("schedule exists")
            .state
    }

    async fn stored(&self, event: &Event) -> bool {
        self.db
            .get_event_by_id_including_deleted(self.community, event.id.as_bytes())
            .await
            .expect("read event")
            .is_some()
    }

    /// Release `generation` the way the relay does: mark it sent and store
    /// `message` in one transaction, or store nothing.
    async fn release(
        &self,
        author: &Keys,
        schedule: &str,
        generation: i64,
        message: &Event,
    ) -> bool {
        let mut tx = self
            .db
            .begin_event_write_transaction(self.community)
            .await
            .expect("begin");
        let pending = PendingSchedule {
            author: &author.public_key().to_bytes(),
            schedule_id: schedule,
            generation,
        };
        let status = status_event(&Keys::generate(), author, schedule);
        let sent = mark_schedule_sent_in_transaction(&mut tx, &pending, &status, T)
            .await
            .expect("mark sent");
        if sent {
            crate::event::insert_event_in_transaction(&mut tx, message, None)
                .await
                .expect("store message");
            tx.commit().await.expect("commit");
        }
        sent
    }

    /// Take up `generation` at `now` for 30 seconds, as a releasing process
    /// does.
    async fn claim(&self, author: &Keys, schedule: &str, generation: i64, now: i64) -> bool {
        let pending = PendingSchedule {
            author: &author.public_key().to_bytes(),
            schedule_id: schedule,
            generation,
        };
        self.db
            .claim_schedule(self.community, &pending, now, now + 30)
            .await
            .expect("claim")
    }

    /// How many schedules a releasing process reads as due at `now`.
    async fn due(&self, now: i64) -> usize {
        self.db
            .due_schedules(now, None, 1000)
            .await
            .expect("due schedules")
            .into_iter()
            .filter(|row| row.community_id == self.community)
            .count()
    }
}

/// The quota counts one author's pending schedules in one community. Racing
/// instructions cannot exceed it, a replacement does not count, and an ended
/// schedule frees its place.
/// Mutation: drop `lock_author_schedules` → RED (the race stores more than the
/// quota).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn racing_instructions_cannot_exceed_the_pending_quota() {
    let f = Fixture {
        max_pending: 3,
        ..fixture().await
    };
    let author = Keys::generate();
    let quota = ACTIVE;

    let attempts: Vec<_> = (0..12)
        .map(|_| {
            let schedule = schedule_id();
            (instruction_event(&author, &schedule, 1), schedule)
        })
        .collect();
    let outcomes = futures_util::future::join_all(
        attempts
            .iter()
            .map(|(event, schedule)| f.store(event, schedule, 1, Some(quota))),
    )
    .await;
    let stored: Vec<_> = attempts
        .iter()
        .zip(&outcomes)
        .filter(|(_, outcome)| **outcome == InstructionOutcome::Stored)
        .map(|((_, schedule), _)| schedule.clone())
        .collect();
    assert_eq!(stored.len(), 3, "{outcomes:?}");
    assert!(outcomes.iter().all(|outcome| matches!(
        outcome,
        InstructionOutcome::Stored | InstructionOutcome::QuotaExceeded
    )));

    // Another author and a replacement are outside the count.
    f.open(&Keys::generate(), &schedule_id(), quota).await;
    let replacement = instruction_event(&author, &stored[0], 2);
    assert_eq!(
        f.store(&replacement, &stored[0], 2, Some(quota)).await,
        InstructionOutcome::Stored
    );

    let cancel = instruction_event(&author, &stored[0], 3);
    assert_eq!(
        f.store(&cancel, &stored[0], 3, None).await,
        InstructionOutcome::Stored
    );
    let opened = schedule_id();
    f.open(&author, &opened, quota).await;
    let over = schedule_id();
    assert_eq!(
        f.store(&instruction_event(&author, &over, 1), &over, 1, Some(quota))
            .await,
        InstructionOutcome::QuotaExceeded
    );

    // The same number bounds the ended instructions kept for the author.
    // The one whose schedule ended earliest goes first, and its address
    // stays closed.
    let author_key = author.public_key().to_bytes();
    let miss = |schedule: String, now: i64| {
        let (f, author, author_key) = (&f, &author, &author_key);
        async move {
            let pending = PendingSchedule {
                author: author_key,
                schedule_id: &schedule,
                generation: 1,
            };
            let status = status_event(&Keys::generate(), author, &schedule);
            let ended =
                f.db.end_schedule(f.community, &pending, None, &status, f.max_pending, now)
                    .await
                    .unwrap();
            assert!(ended);
        }
    };
    let instruction_of = |schedule: &String| {
        let (event, _) = attempts.iter().find(|(_, id)| id == schedule).unwrap();
        event
    };
    miss(stored[1].clone(), T + 1).await;
    miss(stored[2].clone(), T + 2).await;
    assert!(f.stored(&cancel).await, "three ended instructions are kept");
    let last = instruction_event(&author, &opened, 2);
    assert_eq!(
        f.store_at(&last, &opened, 2, None, T + 3).await,
        InstructionOutcome::Stored
    );
    assert!(!f.stored(&cancel).await && f.stored(&last).await);
    assert_eq!(f.state(&author, &stored[0]).await, "author_cancelled");
    let another = schedule_id();
    f.open(&author, &another, quota).await;
    assert!(f.stored(instruction_of(&stored[1])).await);
    miss(another, T + 4).await;
    assert!(!f.stored(instruction_of(&stored[1])).await);
    assert!(f.stored(instruction_of(&stored[2])).await && f.stored(&last).await);
}

/// A release and a change to the same generation race: exactly one lands. An
/// accepted cancel or replacement means no message is stored, and a stored
/// message means the cancel or replacement was refused. Two releases store the
/// message once.
/// Mutation: drop `AND state = 'pending' AND generation = $4` from the update
/// in `end_pending` → RED (a cancelled schedule still releases).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_release_and_a_change_cannot_both_win() {
    let f = fixture().await;
    let author = Keys::generate();
    let mut sent = 0;
    for round in 0..16 {
        let schedule = schedule_id();
        let instruction = f.open(&author, &schedule, ACTIVE).await;
        let message = signed(&author, 9, T, &[["h", &schedule]]);
        let change = instruction_event(&author, &schedule, 2);
        // Alternate a cancel and a replacement as the racing change.
        let active = (round % 2 == 0).then_some(ACTIVE);
        let (first, second, changed) = tokio::join!(
            f.release(&author, &schedule, 1, &message),
            f.release(&author, &schedule, 1, &message),
            f.store(&change, &schedule, 2, active),
        );
        assert!(!(first && second), "two releases both marked it sent");
        let released = first || second;
        assert_eq!(released, f.stored(&message).await);
        match changed {
            InstructionOutcome::Stored => {
                assert!(!released, "an accepted change and a release both landed");
                assert!(f.stored(&change).await && !f.stored(&instruction).await);
            }
            InstructionOutcome::Ended => {
                assert!(released);
                assert_eq!(f.state(&author, &schedule).await, "sent");
                assert!(
                    !f.stored(&instruction).await,
                    "a sent instruction is erased"
                );
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        sent += usize::from(released);
        // The stale generation never releases afterwards.
        assert!(!f.release(&author, &schedule, 1, &message).await);
    }
    // Not asserted: which side wins. Report it so a one-sided run is visible.
    eprintln!("releases won {sent} of 16 rounds");
}

/// A relay cancellation covers a key's schedules and its agents', erases
/// their instructions, and leaves each schedule waiting for exactly one
/// status. A channel cancellation selects by channel id.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn relay_cancellation_erases_instructions_and_stores_one_status() {
    let f = fixture().await;
    let (owner, agent, bystander) = (Keys::generate(), Keys::generate(), Keys::generate());
    let owned = ActiveSchedule {
        owner: Some(owner.public_key().to_bytes()),
        ..ACTIVE
    };
    let elsewhere_channel = Uuid::from_u128(2);
    let elsewhere = ActiveSchedule {
        channel_id: elsewhere_channel,
        ..ACTIVE
    };
    let (own, agents, other, moved) = (schedule_id(), schedule_id(), schedule_id(), schedule_id());
    let own_event = f.open(&owner, &own, ACTIVE).await;
    let agent_event = f.open(&agent, &agents, owned).await;
    let other_event = f.open(&bystander, &other, ACTIVE).await;
    let moved_event = f.open(&bystander, &moved, elsewhere).await;

    let mut tx =
        f.db.begin_event_write_transaction(f.community)
            .await
            .unwrap();
    let cancelled = cancel_schedules_in_transaction(
        &mut tx,
        CancelTarget::Pubkey(&owner.public_key().to_bytes()),
        "banned",
        T,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(cancelled, 2);
    assert!(!f.stored(&own_event).await && !f.stored(&agent_event).await);
    assert_eq!(f.state(&owner, &own).await, "cancelled");
    assert_eq!(f.state(&agent, &agents).await, "cancelled");
    assert_eq!(f.state(&bystander, &other).await, "pending");

    let mut tx =
        f.db.begin_event_write_transaction(f.community)
            .await
            .unwrap();
    let cancelled = cancel_schedules_in_transaction(
        &mut tx,
        CancelTarget::Channel(elsewhere_channel),
        "channel_deleted",
        T,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(cancelled, 1);
    assert!(!f.stored(&moved_event).await && f.stored(&other_event).await);

    let waiting: Vec<_> =
        f.db.schedules_awaiting_status(T, i64::MAX)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| row.community_id == f.community)
            .map(|row| (row.schedule_id, row.reason))
            .collect();
    assert_eq!(waiting.len(), 3);
    assert!(waiting.contains(&(agents.clone(), "banned".to_string())));
    assert!(waiting.contains(&(moved.clone(), "channel_deleted".to_string())));

    let agent_key = agent.public_key().to_bytes();
    let status = signed(
        &Keys::generate(),
        KIND_SCHEDULE_STATUS,
        T + 5,
        &[
            ["d", &format!("{}:{agents}", agent.public_key().to_hex())],
            ["p", &agent.public_key().to_hex()],
        ],
    );
    for expected in [true, false] {
        assert_eq!(
            f.db.store_cancellation_status(f.community, &agent_key, &agents, &status)
                .await
                .unwrap(),
            expected
        );
    }
    assert!(f.stored(&status).await);
    // A cancelled schedule stays cancelled: its address is closed.
    let again = instruction_event(&agent, &agents, 2);
    assert_eq!(
        f.store(&again, &agents, 2, Some(owned)).await,
        InstructionOutcome::Ended
    );
    // The status was signed after the schedule ended, and is kept for the
    // status retention from then.
    f.db.expire_schedules(T, T + 4).await.unwrap();
    assert!(f.stored(&status).await);
    f.db.expire_schedules(T, T + 5).await.unwrap();
    assert!(!f.stored(&status).await);
}

/// A failed schedule keeps its instruction until the text retention passes
/// and its status until the status retention passes; then the address
/// reopens. Due schedules page in release order.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn retention_erases_the_text_then_the_status_and_reopens_the_address() {
    let f = fixture().await;
    let author = Keys::generate();
    let author_key = author.public_key().to_bytes();
    let (failed, later) = (schedule_id(), schedule_id());
    let instruction = f.open(&author, &failed, ACTIVE).await;
    f.open(
        &author,
        &later,
        ActiveSchedule {
            not_before: T + 10,
            ..ACTIVE
        },
    )
    .await;

    let due = |now: i64| {
        let f = &f;
        async move {
            let mut page = f.db.due_schedules(now, None, 1).await.unwrap();
            let mut all = Vec::new();
            while let Some(last) = page.pop() {
                page = f.db.due_schedules(now, Some(&last), 1).await.unwrap();
                all.push(last);
            }
            all.into_iter()
                .filter(|row| row.community_id == f.community)
                .map(|row| row.schedule_id)
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(due(T - 1).await, Vec::<String>::new());
    assert_eq!(due(T).await, vec![failed.clone()]);
    assert_eq!(due(T + 10).await, vec![failed.clone(), later.clone()]);

    let pending = PendingSchedule {
        author: &author_key,
        schedule_id: &failed,
        generation: 1,
    };
    let status = status_event(&Keys::generate(), &author, &failed);
    for expected in [true, false] {
        assert_eq!(
            f.db.end_schedule(
                f.community,
                &pending,
                Some("archived"),
                &status,
                f.max_pending,
                T,
            )
            .await
            .unwrap(),
            expected
        );
    }
    assert_eq!(due(T + 10).await, vec![later.clone()]);
    assert!(f.stored(&instruction).await && f.stored(&status).await);

    // Before either cutoff nothing changes.
    f.db.expire_schedules(T - 1, T - 1).await.unwrap();
    assert!(f.stored(&instruction).await);
    f.db.expire_schedules(T, T - 1).await.unwrap();
    assert!(!f.stored(&instruction).await && f.stored(&status).await);
    assert_eq!(f.state(&author, &failed).await, "failed");
    f.db.expire_schedules(T, T).await.unwrap();
    assert!(!f.stored(&status).await);
    assert_eq!(
        f.db.schedule_head(f.community, &author_key, &failed)
            .await
            .unwrap(),
        None
    );
    f.open(&author, &failed, ACTIVE).await;
    assert_eq!(f.state(&author, &later).await, "pending");
}

/// One process at a time holds a due schedule, the hold lapses on its own,
/// and a replacement is a new generation that nothing holds.
/// Mutation: drop the `claimed_until` condition from the claim → RED (a
/// second process takes a held schedule). Read held schedules as due → RED.
/// Keep the hold across a replacement → RED (the new generation is not due).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn a_claim_holds_a_due_schedule_until_it_lapses() {
    let f = fixture().await;
    let author = Keys::generate();
    let schedule = schedule_id();
    f.open(&author, &schedule, ACTIVE).await;

    assert_eq!(f.due(T).await, 1);
    assert!(f.claim(&author, &schedule, 1, T).await);
    assert!(!f.claim(&author, &schedule, 1, T + 29).await);
    assert_eq!(f.due(T + 29).await, 0);
    assert_eq!(f.due(T + 30).await, 1);
    assert!(!f.claim(&author, &schedule, 2, T + 30).await);
    assert!(f.claim(&author, &schedule, 1, T + 30).await);

    let replacement = instruction_event(&author, &schedule, 2);
    assert_eq!(
        f.store(&replacement, &schedule, 2, Some(ACTIVE)).await,
        InstructionOutcome::Stored
    );
    assert_eq!(f.due(T + 31).await, 1);
    assert!(!f.claim(&author, &schedule, 1, T + 31).await);
    assert!(f.claim(&author, &schedule, 2, T + 31).await);

    let cancel = instruction_event(&author, &schedule, 3);
    assert_eq!(
        f.store(&cancel, &schedule, 3, None).await,
        InstructionOutcome::Stored
    );
    assert!(!f.claim(&author, &schedule, 3, T + 120).await);
    assert_eq!(f.due(T + 120).await, 0);
}

/// NIP-FI §Deferred actions: a disconnect command atomically writes its record
/// and cancels every pending send across all communities whose admission it
/// fences (author and owned agents, matching issuer, `iat <= C` covered while
/// `iat = C + 0.5s` is not), fences later acceptances and cancels from fenced
/// admissions, and enforces the per-issuer record capacity independently.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn nip_fi_disconnect_cancels_across_communities_respects_cutoff_and_fences_admissions() {
    let f = fixture().await;
    let c2 =
        f.db.ensure_configured_community(&format!("sched-c2-{}.test", Uuid::new_v4().simple()))
            .await
            .expect("second community")
            .id;

    let (owner, agent, other_user) = (Keys::generate(), Keys::generate(), Keys::generate());
    let owner_pk = owner.public_key().to_bytes();
    let iss_a = format!("https://issuer-a-{}.example", Uuid::new_v4().simple());
    let iss_b = format!("https://issuer-b-{}.example", Uuid::new_v4().simple());
    let cutoff: i64 = 1_800_000_000;
    let now = f.db.storage_clock_now().await.expect("storage clock");

    let store_fi = |community: CommunityId,
                    signer: &Keys,
                    schedule: &str,
                    issuer: &str,
                    iat: (i64, i32),
                    adm: (i64, i32),
                    recorded_owner: Option<[u8; 32]>| {
        let db = f.db.clone();
        let ev = instruction_event(signer, schedule, 1);
        let (schedule, issuer) = (schedule.to_string(), issuer.to_string());
        async move {
            let instruction = ScheduleInstruction {
                event: &ev,
                schedule_id: &schedule,
                generation: 1,
                active: Some(ActiveSchedule {
                    not_before: T,
                    channel_id: Uuid::from_u128(1),
                    owner: recorded_owner,
                }),
                nip_fi: Some(NipFiAdmissionContext {
                    issuer: &issuer,
                    iat_secs: iat.0,
                    iat_nanos: iat.1,
                    admission_secs: adm.0,
                    admission_nanos: adm.1,
                    admission_owner: recorded_owner,
                }),
                max_pending: 100,
            };
            db.store_schedule_instruction(community, &instruction, T)
                .await
                .expect("store fi instruction")
        }
    };

    let (s_exact, s_half, s_agent_c2, s_other_iss) =
        (schedule_id(), schedule_id(), schedule_id(), schedule_id());
    for (c, signer, id, iss, iat, rec_owner) in [
        (f.community, &owner, &s_exact, &iss_a, (cutoff, 0), None),
        (
            f.community,
            &owner,
            &s_half,
            &iss_a,
            (cutoff, 500_000_000),
            None,
        ),
        (c2, &agent, &s_agent_c2, &iss_a, (cutoff, 0), Some(owner_pk)),
        (f.community, &owner, &s_other_iss, &iss_b, (cutoff, 0), None),
    ] {
        assert_eq!(
            store_fi(c, signer, id, iss, iat, now, rec_owner).await,
            InstructionOutcome::Stored
        );
    }

    // Record scoped disconnect on iss_a for `owner` with revoke_through = cutoff.
    let until_secs = now.0 + 60;
    assert_eq!(
        f.db.record_nip_fi_disconnect_and_cancel(
            &iss_a,
            &owner_pk,
            Some(cutoff),
            until_secs,
            0,
            3600,
            1, // per-issuer capacity = 1 to test independent bound below
        )
        .await
        .expect("record disconnect"),
        DisconnectRecordOutcome::Recorded { cancelled: 2 }
    );

    assert_eq!(f.state(&owner, &s_exact).await, "cancelled");
    assert_eq!(f.state_in(c2, &agent, &s_agent_c2).await, "cancelled");
    assert_eq!(f.state(&owner, &s_half).await, "pending");
    assert_eq!(f.state(&owner, &s_other_iss).await, "pending");

    // Check 12 fencing: fenced owner/agent rejected; unfenced iat or post-until admission accepted.
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &schedule_id(),
            &iss_a,
            (cutoff, 0),
            now,
            None
        )
        .await,
        InstructionOutcome::Disconnected
    );
    assert_eq!(
        store_fi(
            f.community,
            &agent,
            &schedule_id(),
            &iss_a,
            (cutoff, 0),
            now,
            Some(owner_pk)
        )
        .await,
        InstructionOutcome::Disconnected
    );
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &schedule_id(),
            &iss_a,
            (cutoff, 500_000_000),
            now,
            None,
        )
        .await,
        InstructionOutcome::Stored
    );
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &schedule_id(),
            &iss_a,
            (cutoff, 0),
            (until_secs + 10, 0),
            None,
        )
        .await,
        InstructionOutcome::Stored
    );

    // Per-issuer capacity = 1: iss_a rejects a second target while iss_b succeeds independently.
    let other_pk = other_user.public_key().to_bytes();
    assert_eq!(
        f.db.record_nip_fi_disconnect_and_cancel(&iss_a, &other_pk, None, until_secs, 0, 3600, 1)
            .await
            .expect("capacity check"),
        DisconnectRecordOutcome::AtCapacity
    );
    assert_eq!(
        f.db.record_nip_fi_disconnect_and_cancel(&iss_b, &other_pk, None, until_secs, 0, 3600, 1)
            .await
            .expect("other issuer"),
        DisconnectRecordOutcome::Recorded { cancelled: 0 }
    );
}

/// Concurrent disconnects for distinct target pubkeys sharing one issuer MUST
/// never overshoot `max_records_per_issuer` (serialized by the issuer lock).
#[tokio::test]
#[ignore = "requires Postgres"]
async fn concurrent_disconnects_enforce_per_issuer_capacity_without_overshoot() {
    let f = fixture().await;
    let issuer = format!("https://cap-{}.example", Uuid::new_v4().simple());
    let (now_secs, _) = f.db.storage_clock_now().await.expect("storage clock");
    let until_secs = now_secs + 120;

    let mut handles = Vec::new();
    for _ in 0..6 {
        let db = f.db.clone();
        let iss = issuer.clone();
        let pk = Keys::generate().public_key().to_bytes();
        handles.push(tokio::spawn(async move {
            db.record_nip_fi_disconnect_and_cancel(&iss, &pk, None, until_secs, 0, 3600, 2)
                .await
                .expect("record disconnect")
        }));
    }
    let mut recorded = 0usize;
    let mut at_capacity = 0usize;
    for h in handles {
        match h.await.expect("join") {
            DisconnectRecordOutcome::Recorded { .. } => recorded += 1,
            DisconnectRecordOutcome::AtCapacity => at_capacity += 1,
        }
    }
    assert_eq!(recorded, 2, "exactly 2 concurrent disconnects must commit");
    assert_eq!(at_capacity, 4, "remaining 4 must hit AtCapacity");
    let stored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM nip_fi_disconnects WHERE issuer = $1")
            .bind(&issuer)
            .fetch_one(f.db.pool())
            .await
            .expect("count disconnects");
    assert_eq!(stored, 2);
}

/// A fenced/quiescing community with more than one page of unpublished
/// cancellations MUST NOT starve an active community's status publication, and
/// retention MUST NOT delete a `cancelled` row whose status was never stored.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn fenced_community_does_not_starve_statuses_and_retention_keeps_unpublished_cancellations() {
    let f = fixture().await;
    let active =
        f.db.ensure_configured_community(&format!("sched-act-{}.test", Uuid::new_v4().simple()))
            .await
            .expect("active community")
            .id;
    let author = Keys::generate();
    let author_bytes = author.public_key().to_bytes();

    let seed_cancelled = |community: CommunityId, not_before: i64, channel_id: Uuid| {
        let db = f.db.clone();
        let sched = schedule_id();
        let ev = instruction_event(&author, &sched, 1);
        async move {
            let ins = ScheduleInstruction {
                event: &ev,
                schedule_id: &sched,
                generation: 1,
                active: Some(ActiveSchedule {
                    not_before,
                    channel_id,
                    owner: None,
                }),
                nip_fi: None,
                max_pending: 100,
            };
            assert_eq!(
                db.store_schedule_instruction(community, &ins, T - 6_000)
                    .await
                    .unwrap(),
                InstructionOutcome::Stored
            );
            assert_eq!(
                db.cancel_schedules(
                    community,
                    CancelTarget::Channel(channel_id),
                    "channel_deleted",
                    T
                )
                .await
                .unwrap(),
                1
            );
            sched
        }
    };

    // Seed 6 older unpublished cancellations in f.community (> LIMIT 5 below), then fence it.
    for i in 1..=6u128 {
        seed_cancelled(f.community, i as i64, Uuid::from_u128(i)).await;
    }
    sqlx::query("UPDATE communities SET deletion_state = 'quiescing' WHERE id = $1")
        .bind(f.community.as_uuid())
        .execute(f.db.pool())
        .await
        .expect("fence community");

    // Seed one unpublished and one published cancellation in `active` (older than `T`).
    let active_sched = seed_cancelled(active, 10, Uuid::from_u128(8)).await;
    let published_sched = seed_cancelled(active, 20, Uuid::from_u128(9)).await;
    let published_status = status_event(&Keys::generate(), &author, &published_sched);
    assert!(f
        .db
        .store_cancellation_status(active, &author_bytes, &published_sched, &published_status)
        .await
        .expect("store cancellation status"));

    // A stored `kind:30361` status must be discoverable via `#p` (`event_mentions`
    // join), the exact query shape NIP-SL complete reads issue.
    let mut status_query = crate::EventQuery::for_community(active);
    status_query.kinds = Some(vec![KIND_SCHEDULE_STATUS as i32]);
    status_query.p_tag_hex = Some(author.public_key().to_hex());
    let found_statuses =
        f.db.query_events(&status_query)
            .await
            .expect("query status by #p");
    assert!(
        found_statuses
            .iter()
            .any(|se| se.event.id == published_status.id),
        "stored kind:30361 status must be indexed in event_mentions for #p queries"
    );

    // `schedules_awaiting_status(T, 5)` skips the 6 older fenced rows and returns `active_sched`.
    let awaiting =
        f.db.schedules_awaiting_status(T, 5)
            .await
            .expect("awaiting");
    assert!(
        awaiting.iter().all(|row| row.community_id != f.community),
        "fenced community must not appear in schedules_awaiting_status"
    );
    assert!(
        awaiting
            .iter()
            .any(|row| row.community_id == active && row.schedule_id == active_sched),
        "active community unpublished cancellation must not be starved by >LIMIT fenced rows"
    );
    // Claiming an unpublished cancellation holds it until `until` so other pods
    // skip signing a duplicate status.
    assert!(f
        .db
        .claim_cancellation_status(active, &author_bytes, &active_sched, T, T + 15)
        .await
        .expect("claim cancellation"));
    assert!(!f
        .db
        .claim_cancellation_status(active, &author_bytes, &active_sched, T + 5, T + 20)
        .await
        .expect("duplicate claim while held"));
    let held =
        f.db.schedules_awaiting_status(T + 5, 50)
            .await
            .expect("awaiting while held");
    assert!(
        held.iter()
            .all(|row| !(row.community_id == active && row.schedule_id == active_sched)),
        "held cancellation must be skipped until claim expires"
    );
    let after_lapse =
        f.db.schedules_awaiting_status(T + 15, 50)
            .await
            .expect("awaiting after lapse");
    assert!(
        after_lapse
            .iter()
            .any(|row| row.community_id == active && row.schedule_id == active_sched),
        "cancellation must reappear once its claim lapses"
    );

    // Retention expires the published cancellation while keeping the unpublished one.
    f.db.expire_schedules(T + 10_000_000, T + 10_000_000)
        .await
        .expect("expire");
    assert!(
        f.db.schedule_head(active, &author_bytes, &active_sched)
            .await
            .expect("head")
            .is_some(),
        "unpublished cancellation must survive retention until its status is stored"
    );
    assert!(
        f.db.schedule_head(active, &author_bytes, &published_sched)
            .await
            .expect("published head")
            .is_none(),
        "published cancellation past status_retention must be expired"
    );
    let remaining_mentions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM event_mentions WHERE community_id = $1 AND event_id = $2",
    )
    .bind(active.as_uuid())
    .bind(published_status.id.as_bytes().as_slice())
    .fetch_one(f.db.pool())
    .await
    .expect("count status mentions");
    assert_eq!(
        remaining_mentions, 0,
        "expired kind:30361 status must remove its event_mentions index row"
    );

    // Publish the surviving status (proves it remains publishable and leaves no
    // lingering `status_id IS NULL` row on shared-DB reruns).
    let active_status = status_event(&Keys::generate(), &author, &active_sched);
    assert!(f
        .db
        .store_cancellation_status(active, &author_bytes, &active_sched, &active_status)
        .await
        .expect("publish surviving cancellation"));
}

/// NIP-FI §Deferred actions: a disconnect MUST NOT skip a reversibly fenced
/// (`quiescing`/`fenced`) community and commit 200 (an operator could abort
/// deletion back to `active` and release the uncancelled send). It MUST roll
/// back and fail closed, while permanently tombstoned communities are skipped.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn nip_fi_disconnect_fails_on_fenced_community_and_skips_tombstoned() {
    let f = fixture().await;
    let fenced =
        f.db.ensure_configured_community(&format!("sched-fenced-{}.test", Uuid::new_v4().simple()))
            .await
            .expect("fenced community")
            .id;
    let tombstoned =
        f.db.ensure_configured_community(&format!("sched-tomb-{}.test", Uuid::new_v4().simple()))
            .await
            .expect("tombstoned community")
            .id;

    let author = Keys::generate();
    let author_bytes = author.public_key().to_bytes();
    let issuer = format!("https://issuer-fence-{}.example", Uuid::new_v4().simple());
    let now = f.db.storage_clock_now().await.expect("clock");

    let (s_active, s_fenced, s_tomb) = (schedule_id(), schedule_id(), schedule_id());
    for (community, sched) in [
        (f.community, &s_active),
        (fenced, &s_fenced),
        (tombstoned, &s_tomb),
    ] {
        let ev = instruction_event(&author, sched, 1);
        let outcome =
            f.db.store_schedule_instruction(
                community,
                &ScheduleInstruction {
                    event: &ev,
                    schedule_id: sched,
                    generation: 1,
                    active: Some(ActiveSchedule {
                        not_before: T,
                        channel_id: Uuid::from_u128(1),
                        owner: None,
                    }),
                    nip_fi: Some(NipFiAdmissionContext {
                        issuer: &issuer,
                        iat_secs: now.0 - 10,
                        iat_nanos: 0,
                        admission_secs: now.0,
                        admission_nanos: now.1,
                        admission_owner: None,
                    }),
                    max_pending: 100,
                },
                T,
            )
            .await
            .expect("store");
        assert_eq!(outcome, InstructionOutcome::Stored);
    }

    // Fence `fenced` reversibly (`quiescing`) and permanently tombstone `tombstoned`.
    crate::test_support::set_deletion_state(f.db.pool(), *fenced.as_uuid(), "quiescing").await;
    crate::test_support::set_deletion_state(f.db.pool(), *tombstoned.as_uuid(), "tombstone").await;

    // Disconnect MUST fail closed (roll back everything, write no disconnect
    // record, cancel nothing in the active community).
    let err =
        f.db.record_nip_fi_disconnect_and_cancel(
            &issuer,
            &author_bytes,
            None,
            now.0 + 3600,
            0,
            3600,
            100,
        )
        .await
        .expect_err("reversibly fenced community must fail disconnect closed");
    assert!(matches!(err, DbError::AccessDenied(_)), "got {err:?}");
    assert_eq!(f.state_in(f.community, &author, &s_active).await, "pending");
    let records: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM nip_fi_disconnects WHERE issuer = $1")
            .bind(&issuer)
            .fetch_one(f.db.pool())
            .await
            .expect("count disconnects");
    assert_eq!(
        records, 0,
        "failed disconnect must roll back its disconnect record"
    );

    // Once the reversible fence is aborted back to `active`, disconnect skips
    // only the tombstoned community and cancels both active communities atomically.
    crate::test_support::set_deletion_state(f.db.pool(), *fenced.as_uuid(), "active").await;
    let outcome =
        f.db.record_nip_fi_disconnect_and_cancel(
            &issuer,
            &author_bytes,
            None,
            now.0 + 3600,
            0,
            3600,
            100,
        )
        .await
        .expect("disconnect succeeds once fenced community is active");
    assert_eq!(outcome, DisconnectRecordOutcome::Recorded { cancelled: 2 });
    assert_eq!(
        f.state_in(f.community, &author, &s_active).await,
        "cancelled"
    );
    assert_eq!(f.state_in(fenced, &author, &s_fenced).await, "cancelled");
}

/// Falsifying regression test for `lock_nip_fi_issuer`:
/// 1. Proves `store_schedule_instruction` waits on the shared issuer advisory
///    lock and `record_nip_fi_disconnect_and_cancel` waits on the exclusive
///    issuer advisory lock (removing `lock_nip_fi_issuer` from either side fails
///    deterministically).
/// 2. Races concurrent acceptances and disconnects for the same `(issuer, author)`
///    and asserts a schedule NEVER ends up `pending` after a disconnect commits.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn accept_and_disconnect_serialize_on_issuer_lock() {
    let f = fixture().await;
    let author = Keys::generate();
    let author_bytes = author.public_key().to_bytes();
    let issuer = format!("https://issuer-lock-{}.example", Uuid::new_v4().simple());
    let now = f.db.storage_clock_now().await.expect("clock");

    // 1a. Exclusive issuer lock blocks `store_schedule_instruction`.
    {
        let mut hold_tx = f.db.pool().begin().await.expect("begin hold tx");
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('buzz_nip_fi_deferred:' || $1, 0))",
        )
        .bind(&issuer)
        .execute(&mut *hold_tx)
        .await
        .expect("hold exclusive lock");

        let db = f.db.clone();
        let community = f.community;
        let sched = schedule_id();
        let ev = instruction_event(&author, &sched, 1);
        let iss = issuer.clone();
        let mut accept_fut = Box::pin(async move {
            db.store_schedule_instruction(
                community,
                &ScheduleInstruction {
                    event: &ev,
                    schedule_id: &sched,
                    generation: 1,
                    active: Some(ActiveSchedule {
                        not_before: T,
                        channel_id: Uuid::from_u128(1),
                        owner: None,
                    }),
                    nip_fi: Some(NipFiAdmissionContext {
                        issuer: &iss,
                        iat_secs: now.0 - 10,
                        iat_nanos: 0,
                        admission_secs: now.0,
                        admission_nanos: now.1,
                        admission_owner: None,
                    }),
                    max_pending: 100,
                },
                T,
            )
            .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(120), &mut accept_fut)
                .await
                .is_err(),
            "store_schedule_instruction must block while exclusive issuer lock is held"
        );
        hold_tx.commit().await.expect("release exclusive lock");
        assert_eq!(
            accept_fut.await.expect("accept after unlock"),
            InstructionOutcome::Stored
        );
    }

    // 1b. Shared issuer lock blocks `record_nip_fi_disconnect_and_cancel`.
    {
        let mut hold_tx = f.db.pool().begin().await.expect("begin shared hold tx");
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(hashtextextended('buzz_nip_fi_deferred:' || $1, 0))",
        )
        .bind(&issuer)
        .execute(&mut *hold_tx)
        .await
        .expect("hold shared lock");

        let db = f.db.clone();
        let iss = issuer.clone();
        let mut disc_fut = Box::pin(async move {
            db.record_nip_fi_disconnect_and_cancel(
                &iss,
                &author_bytes,
                None,
                now.0 + 3600,
                0,
                3600,
                100,
            )
            .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(120), &mut disc_fut)
                .await
                .is_err(),
            "record_nip_fi_disconnect_and_cancel must block while shared issuer lock is held"
        );
        hold_tx.commit().await.expect("release shared lock");
        assert!(matches!(
            disc_fut.await.expect("disconnect after unlock"),
            DisconnectRecordOutcome::Recorded { cancelled: 1 }
        ));
    }

    // 2. Concurrent accept-vs-disconnect race across distinct keys: either
    //    accept commits first and disconnect cancels it, or disconnect commits
    //    first and accept returns Disconnected — never a surviving `pending` row.
    for _ in 0..8 {
        let racer = Keys::generate();
        let racer_bytes = racer.public_key().to_bytes();
        let race_issuer = format!("https://issuer-race-{}.example", Uuid::new_v4().simple());
        let sched = schedule_id();
        let ev = instruction_event(&racer, &sched, 1);
        let t0 = f.db.storage_clock_now().await.expect("race clock");

        let ins = ScheduleInstruction {
            event: &ev,
            schedule_id: &sched,
            generation: 1,
            active: Some(ActiveSchedule {
                not_before: T,
                channel_id: Uuid::from_u128(1),
                owner: None,
            }),
            nip_fi: Some(NipFiAdmissionContext {
                issuer: &race_issuer,
                iat_secs: t0.0 - 10,
                iat_nanos: 0,
                admission_secs: t0.0,
                admission_nanos: t0.1,
                admission_owner: None,
            }),
            max_pending: 100,
        };
        let (accept_res, disc_res) = tokio::join!(
            f.db.store_schedule_instruction(f.community, &ins, T),
            f.db.record_nip_fi_disconnect_and_cancel(
                &race_issuer,
                &racer_bytes,
                None,
                t0.0 - 1, // past `until`, so fencing relies strictly on `T0 <= recorded_at`
                0,
                3600,
                100,
            )
        );
        let accept_outcome = accept_res.expect("race accept");
        let disc_outcome = disc_res.expect("race disconnect");
        match accept_outcome {
            InstructionOutcome::Stored => {
                assert_eq!(
                    disc_outcome,
                    DisconnectRecordOutcome::Recorded { cancelled: 1 }
                );
                assert_eq!(f.state(&racer, &sched).await, "cancelled");
            }
            InstructionOutcome::Disconnected => {
                assert_eq!(
                    disc_outcome,
                    DisconnectRecordOutcome::Recorded { cancelled: 0 }
                );
                assert!(f
                    .db
                    .schedule_head(f.community, &racer_bytes, &sched)
                    .await
                    .expect("head")
                    .is_none());
            }
            other => panic!("unexpected race accept outcome: {other:?}"),
        }
    }
}

/// Operator rollback withdrawal (`withdraw_all_pending_schedules`): cancels all
/// pending sends across active communities as `cancelled`/`withdrawn`, erases
/// their instructions, and reports `remaining_pending > 0` while a reversibly
/// fenced community still holds pending sends.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn withdraw_all_pending_schedules_cancels_as_withdrawn_and_flags_fenced() {
    let (pool, _scratch) =
        crate::test_support::ScratchDb::migrated(&crate::test_support::database_url(), "sched_wd")
            .await;
    let db = Db::from_pool(pool);
    let c1 = db
        .ensure_configured_community("sched-w1.test")
        .await
        .expect("c1")
        .id;
    let c2 = db
        .ensure_configured_community("sched-w2.test")
        .await
        .expect("c2")
        .id;
    let fenced = db
        .ensure_configured_community("sched-wf.test")
        .await
        .expect("fenced")
        .id;
    let tombstoned = db
        .ensure_configured_community("sched-wt.test")
        .await
        .expect("tombstoned")
        .id;

    let author = Keys::generate();
    let author_bytes = author.public_key().to_bytes();
    let (s1, s2, sf, st) = (schedule_id(), schedule_id(), schedule_id(), schedule_id());
    let mut stored_events = Vec::new();
    for (community, sched) in [(c1, &s1), (c2, &s2), (fenced, &sf), (tombstoned, &st)] {
        let ev = instruction_event(&author, sched, 1);
        let outcome = db
            .store_schedule_instruction(
                community,
                &ScheduleInstruction {
                    event: &ev,
                    schedule_id: sched,
                    generation: 1,
                    active: Some(ActiveSchedule {
                        not_before: T,
                        channel_id: Uuid::from_u128(1),
                        owner: None,
                    }),
                    nip_fi: None,
                    max_pending: 100,
                },
                T,
            )
            .await
            .expect("store");
        assert_eq!(outcome, InstructionOutcome::Stored);
        stored_events.push((community, ev));
    }

    crate::test_support::set_deletion_state(db.pool(), *fenced.as_uuid(), "quiescing").await;
    crate::test_support::set_deletion_state(db.pool(), *tombstoned.as_uuid(), "tombstone").await;

    let report = db
        .withdraw_all_pending_schedules(T + 10)
        .await
        .expect("withdraw");
    assert_eq!(report.cancelled, 2);
    assert_eq!(report.communities, 2);
    assert_eq!(
        report.remaining_pending, 1,
        "only the reversibly fenced community pending send must be counted (not tombstoned)"
    );
    assert_eq!(report.awaiting_status, 2);
    assert_eq!(
        db.schedule_head(c1, &author_bytes, &s1)
            .await
            .expect("head c1")
            .expect("present")
            .state,
        "cancelled"
    );
    assert_eq!(
        db.schedule_head(c2, &author_bytes, &s2)
            .await
            .expect("head c2")
            .expect("present")
            .state,
        "cancelled"
    );
    assert_eq!(
        db.schedule_head(fenced, &author_bytes, &sf)
            .await
            .expect("head fenced")
            .expect("present")
            .state,
        "pending"
    );
    let instruction_present: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM events WHERE community_id = $1 AND id = $2)",
    )
    .bind(c1.as_uuid())
    .bind(stored_events[0].1.id.as_bytes().as_slice())
    .fetch_one(db.pool())
    .await
    .expect("check erased instruction");
    assert!(
        !instruction_present,
        "withdrawn instruction event must be erased"
    );

    let waiting = db
        .schedules_awaiting_status(T + 10, 50)
        .await
        .expect("awaiting");
    assert_eq!(waiting.len(), 2);
    assert!(waiting.iter().all(|r| r.reason == "withdrawn"));

    // Abort fence and withdraw again: remaining row is withdrawn too.
    crate::test_support::set_deletion_state(db.pool(), *fenced.as_uuid(), "active").await;
    let second = db
        .withdraw_all_pending_schedules(T + 20)
        .await
        .expect("second withdraw");
    assert_eq!(second.cancelled, 1);
    assert_eq!(second.communities, 1);
    assert_eq!(second.remaining_pending, 0);
    assert_eq!(second.awaiting_status, 3);
}

#[tokio::test]
#[ignore = "requires Postgres"]
async fn next_schedule_wake_at_tracks_horizon_retries_and_cancellations() {
    let admin_url = crate::test_support::database_url();
    let (pool, _scratch) =
        crate::test_support::ScratchDb::migrated(&admin_url, "sched_next_wake").await;
    let db = Db::from_pool(pool);
    let active_community = db
        .ensure_configured_community("sched-wake-active.test")
        .await
        .expect("active community")
        .id;
    let deleted_community = db
        .ensure_configured_community("sched-wake-deleted.test")
        .await
        .expect("deleted community")
        .id;

    // 1. Empty table -> None.
    assert_eq!(db.next_schedule_wake_at(T).await.expect("empty wake"), None);

    let author = Keys::generate();
    let author_bytes = author.public_key().to_bytes();

    // 2. Future pending sends return the earliest `not_before` among active communities.
    let s_far = schedule_id();
    let s_near = schedule_id();
    let s_deleted = schedule_id();
    for (community, sched, due) in [
        (active_community, &s_far, T + 3_600),
        (active_community, &s_near, T + 120),
        (deleted_community, &s_deleted, T + 10),
    ] {
        let ev = instruction_event(&author, sched, 1);
        assert_eq!(
            db.store_schedule_instruction(
                community,
                &ScheduleInstruction {
                    event: &ev,
                    schedule_id: sched,
                    generation: 1,
                    active: Some(ActiveSchedule {
                        not_before: due,
                        channel_id: Uuid::from_u128(1),
                        owner: None,
                    }),
                    nip_fi: None,
                    max_pending: 100,
                },
                T,
            )
            .await
            .expect("store future"),
            InstructionOutcome::Stored
        );
    }
    crate::test_support::set_deletion_state(db.pool(), *deleted_community.as_uuid(), "tombstone")
        .await;
    assert_eq!(
        db.next_schedule_wake_at(T).await.expect("future wake"),
        Some(T + 120),
        "must pick earliest active future schedule and ignore tombstoned community"
    );

    // 3. Overdue unclaimed pending rows are excluded (prevents hot-spin when a
    // community's Send Later flag is off); overdue claimed retries ARE included.
    assert_eq!(
        db.next_schedule_wake_at(T + 120)
            .await
            .expect("overdue unclaimed ignored"),
        Some(T + 3_600)
    );
    assert!(db
        .claim_schedule(
            active_community,
            &PendingSchedule {
                author: &author_bytes,
                schedule_id: &s_near,
                generation: 1,
            },
            T + 120,
            T + 135,
        )
        .await
        .expect("claim overdue"));
    assert_eq!(
        db.next_schedule_wake_at(T + 120)
            .await
            .expect("overdue claimed retry"),
        Some(T + 135)
    );

    // 4. Unpublished cancellation: unclaimed -> immediate (`now`), claimed -> `claimed_until`.
    let cancelled = db
        .cancel_schedules(
            active_community,
            CancelTarget::Pubkey(&author_bytes),
            "banned",
            T + 125,
        )
        .await
        .expect("cancel");
    assert_eq!(cancelled, 2);
    assert_eq!(
        db.next_schedule_wake_at(T + 125)
            .await
            .expect("unclaimed cancellation wakes immediately"),
        Some(T + 125)
    );
    assert!(db
        .claim_cancellation_status(active_community, &author_bytes, &s_near, T + 125, T + 140)
        .await
        .expect("claim first cancel"));
    assert!(db
        .claim_cancellation_status(active_community, &author_bytes, &s_far, T + 125, T + 145)
        .await
        .expect("claim second cancel"));
    assert_eq!(
        db.next_schedule_wake_at(T + 125)
            .await
            .expect("claimed cancellations return earliest claim expiry"),
        Some(T + 140)
    );
}
