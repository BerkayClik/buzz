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
    channel_tag: [1; 32],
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

    async fn state(&self, author: &Keys, schedule: &str) -> ScheduleState {
        self.db
            .schedule_head(self.community, &author.public_key().to_bytes(), schedule)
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
        let sent =
            mark_schedule_sent_in_transaction(&mut tx, &pending, message.id.as_bytes(), &status, T)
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

/// An address takes generation 1, then each next generation that sorts after
/// the stored one, and closes when its author cancels. A replaced instruction
/// is gone from storage, not soft-deleted.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn an_address_advances_one_generation_at_a_time_and_closes_on_cancel() {
    let f = fixture().await;
    let author = Keys::generate();
    let schedule = schedule_id();

    let cancel = instruction_event(&author, &schedule, 2);
    assert_eq!(
        f.store(&cancel, &schedule, 2, None).await,
        InstructionOutcome::NoSuchSchedule
    );
    assert_eq!(
        f.store(&cancel, &schedule, 2, Some(ACTIVE)).await,
        InstructionOutcome::StaleGeneration,
        "an address opens at generation 1"
    );

    let first = f.open(&author, &schedule, ACTIVE).await;
    assert_eq!(
        f.store(&first, &schedule, 1, Some(ACTIVE)).await,
        InstructionOutcome::Duplicate
    );
    let skipped = instruction_event(&author, &schedule, 3);
    assert_eq!(
        f.store(&skipped, &schedule, 3, Some(ACTIVE)).await,
        InstructionOutcome::StaleGeneration
    );
    // Generation 2 signed before generation 1 loses NIP-01 ordering.
    let older = signed(
        &author,
        KIND_SCHEDULE_INSTRUCTION,
        1_800_000_000,
        &[["d", &schedule], ["generation", "2"]],
    );
    assert_eq!(
        f.store(&older, &schedule, 2, Some(ACTIVE)).await,
        InstructionOutcome::StaleReplacement
    );
    assert!(f.stored(&first).await && !f.stored(&older).await);

    let second = instruction_event(&author, &schedule, 2);
    assert_eq!(
        f.store(&second, &schedule, 2, Some(ACTIVE)).await,
        InstructionOutcome::Stored
    );
    assert!(
        !f.stored(&first).await,
        "the replaced instruction is erased"
    );
    assert!(f.stored(&second).await);

    let cancel = instruction_event(&author, &schedule, 3);
    assert_eq!(
        f.store(&cancel, &schedule, 3, None).await,
        InstructionOutcome::Stored
    );
    assert_eq!(
        f.state(&author, &schedule).await,
        ScheduleState::AuthorCancelled
    );
    assert!(!f.stored(&second).await && f.stored(&cancel).await);
    assert_eq!(
        f.store(&cancel, &schedule, 3, None).await,
        InstructionOutcome::Duplicate
    );
    let late = instruction_event(&author, &schedule, 4);
    assert_eq!(
        f.store(&late, &schedule, 4, Some(ACTIVE)).await,
        InstructionOutcome::Ended
    );
}

/// The quota counts one author's pending schedules in one community. Racing
/// instructions cannot exceed it, a replacement does not count, and an ended
/// schedule frees its place.
/// Mutation: drop the unique slot index from the schema → RED (the race stores
/// more than the quota).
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
                f.db.end_schedule(
                    f.community,
                    &pending,
                    ScheduleState::Missed,
                    None,
                    &status,
                    f.max_pending,
                    now,
                )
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
    assert_eq!(
        f.state(&author, &stored[0]).await,
        ScheduleState::AuthorCancelled
    );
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
                assert_eq!(f.state(&author, &schedule).await, ScheduleState::Sent);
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
/// status. A channel cancellation selects by the channel's keyed hash.
#[tokio::test]
#[ignore = "requires Postgres"]
async fn relay_cancellation_erases_instructions_and_stores_one_status() {
    let f = fixture().await;
    let (owner, agent, bystander) = (Keys::generate(), Keys::generate(), Keys::generate());
    let owned = ActiveSchedule {
        owner: Some(owner.public_key().to_bytes()),
        ..ACTIVE
    };
    let elsewhere = ActiveSchedule {
        channel_tag: [2; 32],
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
    assert_eq!(f.state(&owner, &own).await, ScheduleState::Cancelled);
    assert_eq!(f.state(&agent, &agents).await, ScheduleState::Cancelled);
    assert_eq!(f.state(&bystander, &other).await, ScheduleState::Pending);

    let mut tx =
        f.db.begin_event_write_transaction(f.community)
            .await
            .unwrap();
    let cancelled = cancel_schedules_in_transaction(
        &mut tx,
        CancelTarget::Channel(&[2; 32]),
        "channel_deleted",
        T,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(cancelled, 1);
    assert!(!f.stored(&moved_event).await && f.stored(&other_event).await);

    let waiting: Vec<_> =
        f.db.schedules_awaiting_status(i64::MAX)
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
                ScheduleState::Failed,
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
    assert_eq!(f.state(&author, &failed).await, ScheduleState::Failed);
    f.db.expire_schedules(T, T).await.unwrap();
    assert!(!f.stored(&status).await);
    assert_eq!(
        f.db.schedule_head(f.community, &author_key, &failed)
            .await
            .unwrap(),
        None
    );
    f.open(&author, &failed, ACTIVE).await;
    assert_eq!(f.state(&author, &later).await, ScheduleState::Pending);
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

    let owner = Keys::generate();
    let agent = Keys::generate();
    let other_user = Keys::generate();
    let iss_a_owned = format!("https://issuer-a-{}.example", Uuid::new_v4().simple());
    let iss_b_owned = format!("https://issuer-b-{}.example", Uuid::new_v4().simple());
    let iss_a = iss_a_owned.as_str();
    let iss_b = iss_b_owned.as_str();
    let cutoff: i64 = 1_800_000_000;
    let (now_secs, now_nanos) = f.db.storage_clock_now().await.expect("storage clock");

    let store_fi = |community: CommunityId,
                    signer: &Keys,
                    schedule: &str,
                    issuer: &str,
                    iat_secs: i64,
                    iat_nanos: i32,
                    adm_secs: i64,
                    adm_nanos: i32,
                    recorded_owner: Option<[u8; 32]>| {
        let db = f.db.clone();
        let ev = instruction_event(signer, schedule, 1);
        let schedule = schedule.to_string();
        let issuer = issuer.to_string();
        async move {
            let instruction = ScheduleInstruction {
                event: &ev,
                schedule_id: &schedule,
                generation: 1,
                active: Some(ActiveSchedule {
                    not_before: T,
                    channel_tag: [1; 32],
                    owner: recorded_owner,
                }),
                nip_fi: Some(NipFiAdmissionContext {
                    issuer: &issuer,
                    iat_secs,
                    iat_nanos,
                    admission_secs: adm_secs,
                    admission_nanos: adm_nanos,
                    admission_owner: recorded_owner,
                }),
                max_pending: 100,
            };
            db.store_schedule_instruction(community, &instruction, T)
                .await
                .expect("store fi instruction")
        }
    };

    let s_exact = schedule_id();
    let s_half = schedule_id();
    let s_agent_c2 = schedule_id();
    let s_other_iss = schedule_id();

    // 1. owner send in c1 at iat = C.0 (must cancel)
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &s_exact,
            iss_a,
            cutoff,
            0,
            now_secs,
            now_nanos,
            None
        )
        .await,
        InstructionOutcome::Stored
    );
    // 2. owner send in c1 at iat = C + 0.5s (must survive)
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &s_half,
            iss_a,
            cutoff,
            500_000_000,
            now_secs,
            now_nanos,
            None
        )
        .await,
        InstructionOutcome::Stored
    );
    // 3. agent send in c2 owned by `owner` at iat = C.0 (must cancel across communities)
    assert_eq!(
        store_fi(
            c2,
            &agent,
            &s_agent_c2,
            iss_a,
            cutoff,
            0,
            now_secs,
            now_nanos,
            Some(owner.public_key().to_bytes())
        )
        .await,
        InstructionOutcome::Stored
    );
    // 4. owner send in c1 under iss_b at iat = C.0 (must survive: other issuer)
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &s_other_iss,
            iss_b,
            cutoff,
            0,
            now_secs,
            now_nanos,
            None
        )
        .await,
        InstructionOutcome::Stored
    );

    // Record scoped disconnect on iss_a for `owner` with revoke_through = cutoff.
    let until_secs = now_secs + 60;
    let outcome =
        f.db.record_nip_fi_disconnect_and_cancel(
            iss_a,
            &owner.public_key().to_bytes(),
            Some(cutoff),
            until_secs,
            0,
            3600,
            1, // per-issuer capacity = 1 to test independent bound below
        )
        .await
        .expect("record disconnect");
    assert_eq!(outcome, DisconnectRecordOutcome::Recorded { cancelled: 2 });

    // Verify exact cancellation outcomes across both communities.
    assert_eq!(
        f.db.schedule_head(f.community, &owner.public_key().to_bytes(), &s_exact)
            .await
            .unwrap()
            .unwrap()
            .state,
        ScheduleState::Cancelled
    );
    assert_eq!(
        f.db.schedule_head(c2, &agent.public_key().to_bytes(), &s_agent_c2)
            .await
            .unwrap()
            .unwrap()
            .state,
        ScheduleState::Cancelled
    );
    assert_eq!(
        f.db.schedule_head(f.community, &owner.public_key().to_bytes(), &s_half)
            .await
            .unwrap()
            .unwrap()
            .state,
        ScheduleState::Pending
    );
    assert_eq!(
        f.db.schedule_head(f.community, &owner.public_key().to_bytes(), &s_other_iss)
            .await
            .unwrap()
            .unwrap()
            .state,
        ScheduleState::Pending
    );

    // Check 12 fencing:
    // - Fenced admission (iat = C, adm <= recorded_at) -> Disconnected
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &schedule_id(),
            iss_a,
            cutoff,
            0,
            now_secs,
            now_nanos,
            None
        )
        .await,
        InstructionOutcome::Disconnected
    );
    // - Agent of fenced owner (iat = C, adm <= recorded_at) -> Disconnected
    assert_eq!(
        store_fi(
            f.community,
            &agent,
            &schedule_id(),
            iss_a,
            cutoff,
            0,
            now_secs,
            now_nanos,
            Some(owner.public_key().to_bytes())
        )
        .await,
        InstructionOutcome::Disconnected
    );
    // - Unfenced iat = C + 0.5s -> Stored
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &schedule_id(),
            iss_a,
            cutoff,
            500_000_000,
            now_secs,
            now_nanos,
            None
        )
        .await,
        InstructionOutcome::Stored
    );
    // - Admission strictly after max(recorded_at, until) -> Stored
    assert_eq!(
        store_fi(
            f.community,
            &owner,
            &schedule_id(),
            iss_a,
            cutoff,
            0,
            until_secs + 10,
            0,
            None
        )
        .await,
        InstructionOutcome::Stored
    );

    // Per-issuer capacity = 1: a second distinct target on iss_a hits AtCapacity,
    // while iss_b still succeeds independently.
    assert_eq!(
        f.db.record_nip_fi_disconnect_and_cancel(
            iss_a,
            &other_user.public_key().to_bytes(),
            None,
            until_secs,
            0,
            3600,
            1,
        )
        .await
        .expect("capacity check"),
        DisconnectRecordOutcome::AtCapacity
    );
    assert_eq!(
        f.db.record_nip_fi_disconnect_and_cancel(
            iss_b,
            &other_user.public_key().to_bytes(),
            None,
            until_secs,
            0,
            3600,
            1,
        )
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

/// A fenced/quiescing community with more than one page (>100) of unpublished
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

    // Seed 105 cancelled rows with status_id IS NULL in f.community (older not_before).
    for i in 0..105 {
        let sched = schedule_id();
        let ev = instruction_event(&author, &sched, 1);
        let ins = ScheduleInstruction {
            event: &ev,
            schedule_id: &sched,
            generation: 1,
            active: Some(ActiveSchedule {
                not_before: T - 10_000 + i,
                channel_tag: [7; 32],
                owner: None,
            }),
            nip_fi: None,
            max_pending: 200,
        };
        assert_eq!(
            f.db.store_schedule_instruction(f.community, &ins, T - 20_000)
                .await
                .unwrap(),
            InstructionOutcome::Stored
        );
    }
    assert_eq!(
        f.db.cancel_schedules(
            f.community,
            CancelTarget::Channel(&[7; 32]),
            "channel_deleted",
            T - 5000
        )
        .await
        .unwrap(),
        105
    );

    // Fence f.community for deletion (`quiescing`).
    sqlx::query("UPDATE communities SET deletion_state = 'quiescing' WHERE id = $1")
        .bind(f.community.as_uuid())
        .execute(f.db.pool())
        .await
        .expect("fence community");

    // Seed 1 unpublished cancellation in the active community (newer than
    // f.community's 105 rows so an unfiltered LIMIT 100 page would starve it,
    // yet older than `T` so unrelated rows on a shared database cannot push it
    // off the page).
    let active_sched = schedule_id();
    let active_ev = instruction_event(&author, &active_sched, 1);
    let active_ins = ScheduleInstruction {
        event: &active_ev,
        schedule_id: &active_sched,
        generation: 1,
        active: Some(ActiveSchedule {
            not_before: T - 5_000,
            channel_tag: [8; 32],
            owner: None,
        }),
        nip_fi: None,
        max_pending: 100,
    };
    assert_eq!(
        f.db.store_schedule_instruction(active, &active_ins, T - 6_000)
            .await
            .unwrap(),
        InstructionOutcome::Stored
    );
    assert_eq!(
        f.db.cancel_schedules(
            active,
            CancelTarget::Channel(&[8; 32]),
            "channel_deleted",
            T
        )
        .await
        .unwrap(),
        1
    );

    // Seed a published cancellation in `active` as a positive retention control.
    let published_sched = schedule_id();
    let published_ev = instruction_event(&author, &published_sched, 1);
    let published_ins = ScheduleInstruction {
        event: &published_ev,
        schedule_id: &published_sched,
        generation: 1,
        active: Some(ActiveSchedule {
            not_before: T - 4_000,
            channel_tag: [9; 32],
            owner: None,
        }),
        nip_fi: None,
        max_pending: 100,
    };
    assert_eq!(
        f.db.store_schedule_instruction(active, &published_ins, T - 6_000)
            .await
            .unwrap(),
        InstructionOutcome::Stored
    );
    assert_eq!(
        f.db.cancel_schedules(
            active,
            CancelTarget::Channel(&[9; 32]),
            "channel_deleted",
            T
        )
        .await
        .unwrap(),
        1
    );
    let published_status = status_event(&Keys::generate(), &author, &published_sched);
    assert!(f
        .db
        .store_cancellation_status(active, &author_bytes, &published_sched, &published_status)
        .await
        .expect("store cancellation status"));

    // `schedules_awaiting_status(100)` MUST skip the fenced community and
    // return the active community's unpublished cancellation immediately.
    let awaiting = f.db.schedules_awaiting_status(100).await.expect("awaiting");
    assert!(
        awaiting.iter().all(|row| row.community_id != f.community),
        "fenced community must not appear in schedules_awaiting_status"
    );
    assert!(
        awaiting
            .iter()
            .any(|row| row.community_id == active && row.schedule_id == active_sched),
        "active community unpublished cancellation must not be starved by >PAGE fenced rows"
    );

    // Retention past `status_retention` MUST delete the published cancellation
    // while keeping the `cancelled` row whose `status_id IS NULL`.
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
}
