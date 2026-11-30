//! Postgres-backed tests for NIP-SL: accepting schedule instructions through
//! ingest.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use buzz_auth::Scope;
use buzz_core::kind::KIND_SCHEDULE_INSTRUCTION;
use buzz_db::scheduled_send::{ActiveSchedule, InstructionOutcome, ScheduleInstruction};
use buzz_feature_flags::{BooleanFlag, EvaluationContext, FlagEvaluator, IntegerFlag};
use nostr::{Event, EventBuilder, Keys, Kind, Tag, Timestamp};
use serde_json::json;
use uuid::Uuid;

use super::group_state_postgres_tests::create_channel;
use super::scheduled_send::{Limits, ACCEPTING_FLAG, DUPLICATE};
use super::system_channel_postgres_tests::{fixture, req, Fixture, LiveReq};
use crate::handlers::ingest::{ingest_event, HttpAuthMethod, IngestAuth, IngestError};
use crate::state::AppState;

/// Boolean flags a test turns on and off by key.
#[derive(Default)]
pub(super) struct Switches(Mutex<HashSet<&'static str>>);

impl Switches {
    pub(super) fn set(&self, flag: BooleanFlag, on: bool) {
        let mut keys = self.0.lock().expect("switches");
        if on {
            keys.insert(flag.key());
        } else {
            keys.remove(flag.key());
        }
    }
}

impl FlagEvaluator for Switches {
    fn evaluate_bool(&self, flag: BooleanFlag, _: &EvaluationContext) -> bool {
        self.0.lock().expect("switches").contains(flag.key())
    }

    fn evaluate_int(&self, flag: IntegerFlag, _: &EvaluationContext) -> i64 {
        flag.default()
    }
}

/// A relay that accepts schedules, an author and a channel the author owns.
pub(super) struct Bench {
    pub(super) f: Fixture,
    pub(super) switches: Arc<Switches>,
    pub(super) author: Keys,
    pub(super) channel: Uuid,
    pub(super) now: i64,
}

/// Make `state` read its flags from `switches`.
pub(super) fn switch(state: &mut Arc<AppState>, switches: &Arc<Switches>) {
    Arc::get_mut(state)
        .expect("the test owns its state")
        .feature_flags = Arc::new(crate::feature_flags::FeatureFlags::from_evaluator(
        "test",
        switches.clone(),
    ));
}

pub(super) async fn bench() -> Bench {
    let mut f = fixture().await;
    let switches = Arc::new(Switches::default());
    switches.set(ACCEPTING_FLAG, true);
    switch(&mut f.state, &switches);
    let author = Keys::generate();
    let channel = create_channel(&f.state, &f.tenant, &author, &[]).await;
    Bench {
        f,
        switches,
        author,
        channel,
        now: chrono::Utc::now().timestamp(),
    }
}

pub(super) fn signed(
    keys: &Keys,
    kind: u32,
    created_at: i64,
    tags: &[&[&str]],
    content: &str,
) -> Event {
    EventBuilder::new(Kind::Custom(kind as u16), content)
        .tags(
            tags.iter()
                .map(|tag| Tag::parse(tag.iter().copied()).expect("tag")),
        )
        .custom_created_at(Timestamp::from(created_at as u64))
        .sign_with_keys(keys)
        .expect("signed event")
}

pub(super) fn new_address() -> String {
    Uuid::new_v4().simple().to_string()
}

impl Bench {
    /// A kind 9 by the author for the bench channel, dated `at`.
    fn message(&self, at: i64) -> Event {
        signed(
            &self.author,
            9,
            at,
            &[&["h", &self.channel.to_string()]],
            "hello",
        )
    }

    /// An active instruction by the author carrying `plaintext`, created at
    /// `created_at`.
    pub(super) fn sealed(
        &self,
        address: &str,
        generation: u32,
        not_before: i64,
        created_at: i64,
        plaintext: &str,
    ) -> Event {
        signed(
            &self.author,
            KIND_SCHEDULE_INSTRUCTION,
            created_at,
            &[
                &["d", address],
                &["not_before", &not_before.to_string()],
                &["generation", &generation.to_string()],
            ],
            plaintext,
        )
    }

    /// An active instruction for a well-formed message due at `not_before`.
    fn active(&self, address: &str, generation: u32, not_before: i64, created_at: i64) -> Event {
        let message = serde_json::to_string(&self.message(not_before)).expect("message json");
        self.sealed(address, generation, not_before, created_at, &message)
    }

    pub(super) fn cancel(&self, address: &str, generation: u32, created_at: i64) -> Event {
        signed(
            &self.author,
            KIND_SCHEDULE_INSTRUCTION,
            created_at,
            &[&["d", address], &["generation", &generation.to_string()]],
            "",
        )
    }

    /// Submit `event` as the author. `Ok` is the message of an accepted
    /// event, `Err` the message of a refusal.
    pub(super) async fn submit(&self, event: &Event) -> Result<String, String> {
        let auth = IngestAuth::Http {
            pubkey: self.author.public_key(),
            scopes: Scope::all_non_admin(),
            auth_method: HttpAuthMethod::Nip98,
        };
        match ingest_event(&self.f.state, &self.f.tenant, event.clone(), auth).await {
            Ok(result) => {
                assert!(result.accepted, "not accepted: {}", result.message);
                Ok(result.message)
            }
            Err(IngestError::Rejected(message) | IngestError::AuthFailed(message)) => Err(message),
            Err(error) => panic!("unexpected ingest error: {error:?}"),
        }
    }

    /// The ids of the instructions the author can read.
    pub(super) async fn instructions(&self) -> Vec<String> {
        let filter = json!({
            "kinds": [KIND_SCHEDULE_INSTRUCTION],
            "authors": [self.author.public_key().to_hex()],
        });
        let mut ids = req(&self.f, &self.author, filter).await;
        ids.sort();
        ids
    }

    /// The ids of the messages stored in the bench channel.
    async fn messages(&self) -> Vec<String> {
        let filter = json!({"kinds": [9], "#h": [self.channel.to_string()]});
        req(&self.f, &self.author, filter).await
    }
}

fn refused(message: &str) -> Result<String, String> {
    Err(message.to_string())
}

/// One address through its life: scheduled, resent, edited, cancelled and
/// closed, with each refusal the stored head decides.
/// Mutation: drop the check-only return from ingest → RED (the message is
/// stored when it is scheduled). Drop the head check ahead of the timestamp
/// window → RED (an old resend is refused). Skip the Accepting switch for
/// active instructions, or apply it to cancels → RED.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn an_address_is_scheduled_replaced_and_cancelled() {
    let b = bench().await;
    let (address, due) = (new_address(), b.now + 3600);
    let own = json!({
        "kinds": [KIND_SCHEDULE_INSTRUCTION],
        "authors": [b.author.public_key().to_hex()],
    });
    let mut live = LiveReq::open(&b.f, &b.author, json!([own])).await;

    // Schedule: stored, delivered to the author, and the message is not sent.
    let first = b.active(&address, 1, due, b.now - 2);
    assert_eq!(b.submit(&first).await, Ok(String::new()));
    assert_eq!(live.next_event().await.2, first.id.to_hex());
    assert_eq!(b.instructions().await, [first.id.to_hex()]);
    assert!(b.messages().await.is_empty());
    assert_eq!(b.submit(&first).await, Ok(DUPLICATE.to_string()));

    // Edit: the next generation replaces the stored instruction.
    let second = b.active(&address, 2, due + 60, b.now - 1);
    assert_eq!(b.submit(&second).await, Ok(String::new()));
    assert_eq!(live.next_event().await.2, second.id.to_hex());
    assert_eq!(b.instructions().await, [second.id.to_hex()]);
    assert_eq!(
        b.submit(&b.active(&address, 2, due, b.now)).await,
        refused("invalid: stale generation")
    );
    assert_eq!(
        b.submit(&b.active(&address, 3, due, b.now - 2)).await,
        refused("invalid: stale replacement")
    );

    // A deletion request reaches no instruction, by id or by address.
    let by_id = second.id.to_hex();
    let by_address = format!(
        "{KIND_SCHEDULE_INSTRUCTION}:{}:{address}",
        b.author.public_key().to_hex()
    );
    for target in [["e", by_id.as_str()], ["a", by_address.as_str()]] {
        let request = signed(&b.author, 5, b.now, &[&target, &["k", "30360"]], "");
        assert_eq!(
            b.submit(&request).await,
            refused("invalid: deletion target not found or not deletable by you")
        );
    }
    assert_eq!(b.instructions().await, [second.id.to_hex()]);

    // With accepting off, an edit is refused and the cancel is not.
    b.switches.set(ACCEPTING_FLAG, false);
    assert_eq!(
        b.submit(&b.active(&address, 3, due, b.now)).await,
        refused("restricted: send later disabled")
    );
    let cancel = b.cancel(&address, 3, b.now);
    assert_eq!(b.submit(&cancel).await, Ok(String::new()));
    assert_eq!(live.next_event().await.2, cancel.id.to_hex());
    assert_eq!(b.instructions().await, [cancel.id.to_hex()]);
    b.switches.set(ACCEPTING_FLAG, true);

    // The address is closed.
    assert_eq!(b.submit(&cancel).await, Ok(DUPLICATE.to_string()));
    assert_eq!(
        b.submit(&b.active(&address, 4, due, b.now)).await,
        refused("invalid: send ended")
    );
    assert_eq!(
        b.submit(&b.cancel(&address, 4, b.now)).await,
        refused("invalid: send ended")
    );
    assert_eq!(
        b.submit(&b.cancel(&new_address(), 2, b.now)).await,
        refused("invalid: no such send")
    );
    assert_eq!(
        b.submit(&b.active(&new_address(), 2, due, b.now)).await,
        refused("invalid: stale generation")
    );

    // An instruction older than the timestamp window is refused, unless it
    // already is the head of its address.
    let (old_address, long_ago) = (new_address(), b.now - 2000);
    let old = b.active(&old_address, 1, due, long_ago);
    assert_eq!(
        b.submit(&old).await,
        refused("invalid: event timestamp too far from server time")
    );
    let stored =
        b.f.state
            .db
            .store_schedule_instruction(
                b.f.tenant.community(),
                &ScheduleInstruction {
                    event: &old,
                    schedule_id: &old_address,
                    generation: 1,
                    active: Some(ActiveSchedule {
                        not_before: due,
                        channel_tag: [0; 32],
                        owner: None,
                    }),
                    nip_fi: None,
                    max_pending: Limits::RECOMMENDED.max_pending,
                },
                b.now,
            )
            .await
            .expect("store the old instruction");
    assert_eq!(stored, InstructionOutcome::Stored);
    assert_eq!(b.submit(&old).await, Ok(DUPLICATE.to_string()));

    assert!(b.messages().await.is_empty());
    live.assert_quiet("author").await;
}

/// Each check on an active instruction refuses with its own message and
/// stores nothing; a timeout refuses a new schedule and not a cancel.
/// Mutation: drop the check-only pass of the message through ingest → RED
/// (the archived-channel, non-member and timeout rows are accepted).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn an_active_instruction_meets_every_check_before_it_is_stored() {
    let b = bench().await;
    let due = b.now + 3600;
    let stranger = Keys::generate();
    let json_of = |event: &Event| serde_json::to_string(event).expect("event json");
    let scheduled = |tags: &[&[&str]], kind: u32, by: &Keys, at: i64| {
        json_of(&signed(by, kind, at, tags, "hello"))
    };
    let here: &[&str] = &["h", &b.channel.to_string()];

    let private = create_channel(
        &b.f.state,
        &b.f.tenant,
        &stranger,
        &[&["visibility", "private"]],
    )
    .await;
    let archived = create_channel(&b.f.state, &b.f.tenant, &b.author, &[]).await;
    b.f.state
        .db
        .archive_channel(b.f.tenant.community(), archived)
        .await
        .expect("archive");

    let far = b.now + Limits::RECOMMENDED.max_not_before_delta + 60;
    let with_tags =
        |tags: &[&[&str]]| signed(&b.author, KIND_SCHEDULE_INSTRUCTION, b.now, tags, "c");
    let cases: Vec<(&str, Event)> = vec![
        (
            "invalid: malformed instruction",
            with_tags(&[
                &["d", &new_address()],
                &["not_before", &due.to_string()],
                &["generation", "1"],
                here,
            ]),
        ),
        (
            "invalid: malformed instruction",
            with_tags(&[
                &["d", &new_address()],
                &["not_before", &due.to_string()],
                &["generation", "1"],
                &["exec", "legacy-exec-tag"],
            ]),
        ),
        (
            "invalid: malformed not_before",
            with_tags(&[
                &["d", &new_address()],
                &["not_before", "01"],
                &["generation", "1"],
            ]),
        ),
        (
            "invalid: not_before in the past",
            b.active(&new_address(), 1, b.now - 120, b.now),
        ),
        (
            "invalid: not_before too far",
            b.active(&new_address(), 1, far, b.now),
        ),
        (
            "invalid: message: not one signed event",
            with_tags(&[
                &["d", &new_address()],
                &["not_before", &due.to_string()],
                &["generation", "1"],
            ]),
        ),
        (
            "invalid: message: signed by another key",
            b.sealed(
                &new_address(),
                1,
                due,
                b.now,
                &scheduled(&[here], 9, &stranger, due),
            ),
        ),
        (
            "invalid: message: created_at differs from not_before",
            b.sealed(
                &new_address(),
                1,
                due,
                b.now,
                &scheduled(&[here], 9, &b.author, due + 1),
            ),
        ),
        (
            "invalid: message: kind cannot be scheduled",
            b.sealed(
                &new_address(),
                1,
                due,
                b.now,
                &scheduled(&[here], 1, &b.author, due),
            ),
        ),
        (
            "invalid: message: needs exactly one h tag naming a channel",
            b.sealed(
                &new_address(),
                1,
                due,
                b.now,
                &scheduled(&[], 9, &b.author, due),
            ),
        ),
        (
            "restricted: message: not a channel member",
            b.sealed(
                &new_address(),
                1,
                due,
                b.now,
                &scheduled(&[&["h", &private.to_string()]], 9, &b.author, due),
            ),
        ),
        (
            "restricted: message: channel is archived",
            b.sealed(
                &new_address(),
                1,
                due,
                b.now,
                &scheduled(&[&["h", &archived.to_string()]], 9, &b.author, due),
            ),
        ),
    ];
    for (refusal, event) in &cases {
        assert_eq!(b.submit(event).await, refused(refusal));
    }
    assert!(b.instructions().await.is_empty());

    // A send now, inside the clock tolerance, is accepted.
    let kept = new_address();
    let send_now = b.active(&kept, 1, b.now - 30, b.now);
    assert_eq!(b.submit(&send_now).await, Ok(String::new()));

    // A timed-out author cannot schedule and can still cancel.
    let muted_until = chrono::Utc::now() + chrono::Duration::hours(1);
    b.f.state
        .db
        .timeout_community_member(
            b.f.tenant.community(),
            &b.author.public_key().to_bytes(),
            &stranger.public_key().to_bytes(),
            muted_until,
            None,
        )
        .await
        .expect("time out the author");
    b.f.state.invalidate_restrictions(&b.f.tenant);
    assert_eq!(
        b.submit(&b.active(&new_address(), 1, due, b.now)).await,
        refused(&format!(
            "restricted: message: you are timed out until {}",
            muted_until.timestamp()
        ))
    );
    let cancel = b.cancel(&kept, 2, b.now + 1);
    assert_eq!(b.submit(&cancel).await, Ok(String::new()));
    assert_eq!(b.instructions().await, [cancel.id.to_hex()]);
    assert!(b.messages().await.is_empty());
}

/// Instructions whose JSON content exceeds the generic 256 KiB event cap (but
/// fits within NIP-SL's advertised 512 KiB `max_content_len`) are accepted,
/// instructions above 512 KiB are rejected, and a NIP-FI deferred admission
/// missing a storage-sampled `admission_time` fails closed instead of falling
/// back to pod-local `Utc::now()`.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn scheduled_send_content_cap_and_missing_storage_admission_time_fail_closed() {
    let b = bench().await;
    let due = b.now + 3600;
    let h = b.channel.to_string();

    // Build a valid kind:9 inner message whose JSON encoding is > 256 KiB
    // (262,144 bytes) because JSON escapes quotes/backslashes, while its own
    // inner content stays under 256 KiB and the outer instruction stays under
    // 512 KiB (524,288 bytes).
    let inner_body = "\"".repeat(140_000);
    let inner_event = signed(&b.author, 9, due, &[&["h", &h]], &inner_body);
    let inner_json = serde_json::to_string(&inner_event).expect("json");
    assert!(
        inner_json.len() > 256 * 1024,
        "outer content must exceed 256 KiB"
    );
    assert!(
        inner_json.len() <= Limits::RECOMMENDED.max_content_len,
        "outer content must fit within advertised 512 KiB"
    );
    let big_addr = new_address();
    let big_instr = b.sealed(&big_addr, 1, due, b.now, &inner_json);
    assert_eq!(b.submit(&big_instr).await, Ok(String::new()));

    // Above 512 KiB MUST be rejected.
    let over_cap = "x".repeat(Limits::RECOMMENDED.max_content_len + 1);
    let over_instr = b.sealed(&new_address(), 1, due, b.now, &over_cap);
    assert!(b.submit(&over_instr).await.is_err());

    // Fail-closed when a NIP-FI deferred admission has `admission_time: None`.
    let assertion = buzz_auth::VerifiedAssertion::new_for_test(b.author.public_key());
    let deferred = crate::handlers::ingest::DeferredActionAdmission {
        nip_fi: Some(crate::handlers::ingest::DeferredNipFi::from_assertion(
            &assertion, None,
        )),
        nip_oa_auth_tag: None,
        admitted_owner: None,
    };
    let auth = IngestAuth::Http {
        pubkey: b.author.public_key(),
        scopes: buzz_auth::Scope::all_known(),
        auth_method: crate::handlers::ingest::HttpAuthMethod::Nip98,
    };
    let res = crate::handlers::ingest::ingest_event_with_deferred_admission(
        &b.f.state,
        &b.f.tenant,
        b.active(&new_address(), 1, due, b.now),
        auth,
        Some(deferred),
    )
    .await;
    assert!(
        matches!(res, Err(IngestError::Internal(_))),
        "NIP-FI admission without storage clock sample must fail closed"
    );

    // Preserved storage `admission_time` from `SessionAdmissionGate::new_with_admission_time`
    // fences a surviving session against an expired-`until` disconnect record (`T0 <= recorded_at`, `until < now`).
    let t0 = b.f.state.db.storage_clock_now().await.expect("clock");
    let gate = crate::nip_fi_gate::SessionAdmissionGate::new_with_admission_time(
        chrono::Utc::now() + chrono::Duration::hours(1),
        Some(t0),
        tokio_util::sync::CancellationToken::new(),
    );
    let iss = assertion.identity().issuer();
    assert_eq!(
        b.f.state
            .db
            .record_nip_fi_disconnect_and_cancel(
                iss,
                &b.author.public_key().to_bytes(),
                None,
                t0.0 - 10, // `until` already in the past
                0,
                3600,
                100,
            )
            .await
            .expect("record past-until disconnect"),
        buzz_db::scheduled_send::DisconnectRecordOutcome::Recorded { cancelled: 0 }
    );
    let fenced_deferred = crate::handlers::ingest::DeferredActionAdmission {
        nip_fi: Some(crate::handlers::ingest::DeferredNipFi::from_assertion(
            &assertion,
            gate.admission_time(),
        )),
        nip_oa_auth_tag: None,
        admitted_owner: None,
    };
    let fenced_auth = IngestAuth::Http {
        pubkey: b.author.public_key(),
        scopes: buzz_auth::Scope::all_known(),
        auth_method: crate::handlers::ingest::HttpAuthMethod::Nip98,
    };
    let fenced_res = crate::handlers::ingest::ingest_event_with_deferred_admission(
        &b.f.state,
        &b.f.tenant,
        b.active(&new_address(), 1, due, b.now),
        fenced_auth,
        Some(fenced_deferred),
    )
    .await;
    match fenced_res {
        Err(IngestError::Rejected(msg)) => assert_eq!(msg, "restricted: authorization denied"),
        Err(other) => panic!("expected authorization denied, got {other:?}"),
        Ok(_) => panic!("fenced session must not be accepted after past-until disconnect"),
    }
}
