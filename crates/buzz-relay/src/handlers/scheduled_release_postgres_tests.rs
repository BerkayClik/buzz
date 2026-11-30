//! Postgres-backed tests for NIP-SL release: sending due schedules through
//! ingest, and ending the ones that cannot be sent.

use std::sync::Arc;

use buzz_auth::LimitType;
use buzz_core::kind::{KIND_DM_OPEN, KIND_SCHEDULE_STATUS};
use buzz_db::channel::MemberRole;
use buzz_db::event::EventQuery;
use buzz_db::scheduled_send::PendingSchedule;
use nostr::{Event, Keys};
use serde_json::json;
use uuid::Uuid;

use super::group_state_postgres_tests::{create_channel, http_auth};
use super::scheduled_release::{publish_cancellations, release, release_due, RELEASING_FLAG};
use super::scheduled_send::Limits;
use super::scheduled_send_postgres_tests::{bench, bench_with, new_address, signed, switch, Bench};
use super::system_channel_postgres_tests::{publish, req, sorted, LiveReq};
use crate::handlers::ingest::ingest_event;
use crate::state::AppState;

/// A kind 9 by the bench author for `channel`, dated `at`.
fn note(b: &Bench, channel: Uuid, at: i64, text: &str, extra: &[&[&str]]) -> Event {
    let channel = channel.to_string();
    let here = ["h", channel.as_str()];
    let mut tags: Vec<&[&str]> = vec![&here];
    tags.extend(extra);
    signed(&b.author, 9, at, &tags, text)
}

/// Generation `generation` of `address`, sending `message` at its own time.
fn instruction(b: &Bench, address: &str, generation: u32, message: &Event) -> Event {
    let plaintext = serde_json::to_string(message).expect("message json");
    let due = message.created_at.as_secs() as i64;
    let created_at = b.now + i64::from(generation) - 1;
    b.sealed(address, generation, due, created_at, &plaintext)
}

/// Schedule `message` at a new address and return the address.
async fn schedule(b: &Bench, message: &Event) -> String {
    let address = new_address();
    let accepted = b.submit(&instruction(b, &address, 1, message)).await;
    assert_eq!(accepted, Ok(String::new()));
    address
}

/// One pass of the release loop at `now`.
async fn pass(state: &Arc<AppState>, now: i64) {
    release_due(state, &move || now)
        .await
        .expect("release pass");
    publish_cancellations(state, now)
        .await
        .expect("cancellation statuses");
}

/// How the schedule at `address` ended, from its stored status: the status,
/// then the message a `sent` status names or the reason of another.
async fn outcome(b: &Bench, address: &str) -> Option<String> {
    let statuses =
        b.f.state
            .db
            .query_events(&EventQuery {
                kinds: Some(vec![KIND_SCHEDULE_STATUS as i32]),
                d_tag: Some(format!("{}:{address}", b.author.public_key().to_hex())),
                limit: Some(1),
                ..EventQuery::for_community(b.f.tenant.community())
            })
            .await
            .expect("query statuses");
    let status = &statuses.first()?.event;
    let tag = |name: &str| {
        status
            .tags
            .iter()
            .map(|tag| tag.as_slice())
            .find(|tag| tag[0] == name)
            .map(|tag| tag[1].clone())
    };
    let detail = tag("e").or_else(|| tag("reason"));
    Some(
        [tag("status"), detail]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn sent(message: &Event) -> Option<String> {
    Some(format!("sent:{}", message.id.to_hex()))
}

/// The ids of `messages` that are stored, sorted.
async fn stored(b: &Bench, messages: &[&Event]) -> Vec<String> {
    let ids: Vec<String> = messages.iter().map(|m| m.id.to_hex()).collect();
    sorted(req(&b.f, &b.author, json!({"kinds": [9], "ids": ids})).await)
}

/// Sending at the release time: a channel message, a thread reply and a DM
/// are stored and delivered once with their statuses, and a message that is
/// already stored ends its schedule as sent.
/// Mutation: release ahead of `not_before` → RED (stored before its time).
/// Commit the message without ending the schedule → RED (no status, and the
/// later pass sends again). Skip ordinary delivery after the store → RED (no
/// live message).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_due_schedule_is_sent_once_at_its_time() {
    let b = bench().await;
    b.switches.set(RELEASING_FLAG, true);
    let (state, community) = (&b.f.state, b.f.tenant.community());
    let due = b.now + 3600;

    let by_hand = note(&b, b.channel, b.now - 30, "sent by hand first", &[]);
    let by_hand_address = schedule(&b, &by_hand).await;
    assert_eq!(b.submit(&by_hand).await, Ok(String::new()));
    pass(state, b.now).await;
    assert_eq!(outcome(&b, &by_hand_address).await, sent(&by_hand));

    let root = publish(
        &b.f,
        &b.author,
        9,
        "root",
        &[&["h", &b.channel.to_string()]],
    )
    .await;
    let peer = Keys::generate();
    let opened = signed(
        &b.author,
        KIND_DM_OPEN,
        b.now,
        &[&["p", &peer.public_key().to_hex()]],
        "",
    );
    let opened = ingest_event(state, &b.f.tenant, opened, http_auth(&b.author))
        .await
        .expect("open the DM");
    let response = opened.message.strip_prefix("response:").expect("response");
    let response: serde_json::Value = serde_json::from_str(response).expect("response json");
    let dm: Uuid = response["channel_id"]
        .as_str()
        .and_then(|id| id.parse().ok())
        .expect("DM id");

    let messages = [
        note(&b, b.channel, due, "to the channel", &[]),
        note(
            &b,
            b.channel,
            due,
            "to the thread",
            &[&["e", &root, "", "reply"]],
        ),
        note(&b, dm, due, "to the DM", &[]),
    ];
    let all: Vec<&Event> = messages.iter().collect();
    let ids = sorted(messages.iter().map(|m| m.id.to_hex()).collect());
    let mut addresses = Vec::new();
    for message in &messages {
        addresses.push(schedule(&b, message).await);
    }
    let author = b.author.public_key().to_hex();
    let filters = json!([
        {"kinds": [9], "#h": [b.channel.to_string(), dm.to_string()]},
        {"kinds": [KIND_SCHEDULE_STATUS], "#p": [author]},
    ]);
    let mut live = LiveReq::open(&b.f, &b.author, filters).await;

    pass(state, due - 1).await;
    assert!(stored(&b, &all).await.is_empty());
    live.assert_quiet("author").await;

    pass(state, due).await;
    let (mut delivered, mut statuses) = (Vec::new(), 0);
    for _ in 0..2 * messages.len() {
        match live.next_event().await {
            (9, _, id) => delivered.push(id),
            (kind, _, _) => {
                assert_eq!(u32::from(kind), KIND_SCHEDULE_STATUS);
                statuses += 1;
            }
        }
    }
    assert_eq!((sorted(delivered), statuses), (ids.clone(), messages.len()));
    assert_eq!(stored(&b, &all).await, ids);
    for (address, message) in addresses.iter().zip(&messages) {
        assert_eq!(outcome(&b, address).await, sent(message));
    }
    assert!(b.instructions().await.is_empty());
    let in_dm = json!({"kinds": [9], "#h": [dm.to_string()]});
    assert_eq!(req(&b.f, &peer, in_dm).await, [messages[2].id.to_hex()]);
    let replies = state
        .db
        .get_thread_metadata_by_event(community, &hex::decode(&root).expect("root id"))
        .await
        .expect("thread metadata")
        .map(|thread| thread.reply_count);
    assert_eq!(replies, Some(1));

    pass(state, due + 1).await;
    live.assert_quiet("author").await;
}

/// A cancel or an edit races the release of its schedule on another process:
/// either the change is accepted and the message is never sent, or the
/// message is sent and the change is refused.
/// Mutation: end the schedule as sent without the pending-generation
/// condition → RED (an accepted cancel and a sent message together). Fail
/// a schedule whose instruction this process cannot open → RED.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_change_and_a_release_cannot_both_win() {
    let b = bench().await;
    b.switches.set(RELEASING_FLAG, true);
    let mut other_process = crate::api::bridge::postgres_tests::bridge_handler_test_state()
        .await
        .expect("a second relay state");
    switch(&mut other_process, &b.switches);
    let (due, moved) = (b.now + 3600, b.now + 7200);
    Arc::get_mut(&mut other_process)
        .expect("the test owns its state")
        .relay_keypair = b.f.state.relay_keypair.clone();

    for round in 0..4 {
        let message = note(&b, b.channel, due, &format!("round {round}"), &[]);
        let address = schedule(&b, &message).await;
        let change = if round % 2 == 0 {
            b.cancel(&address, 2, b.now + 1)
        } else {
            let edited = note(&b, b.channel, moved, &format!("round {round}, edited"), &[]);
            instruction(&b, &address, 2, &edited)
        };
        let at_due = move || due;
        let (released, changed) =
            tokio::join!(release_due(&other_process, &at_due), b.submit(&change));
        released.expect("release pass");
        let was_sent = !stored(&b, &[&message]).await.is_empty();
        match changed {
            Ok(_) => assert!(!was_sent, "round {round}: changed and sent"),
            Err(refusal) => {
                assert_eq!(refusal, "invalid: send ended");
                assert!(was_sent, "round {round}: refused and not sent");
            }
        }
        assert_eq!(outcome(&b, &address).await == sent(&message), was_sent);
    }

    // In order: a cancel keeps the message unsent, and an edit moves it.
    let cancelled = note(&b, b.channel, due, "cancelled", &[]);
    let address = schedule(&b, &cancelled).await;
    assert_eq!(
        b.submit(&b.cancel(&address, 2, b.now + 1)).await,
        Ok(String::new())
    );
    let first = note(&b, b.channel, due, "first text", &[]);
    let second = note(&b, b.channel, moved, "second text", &[]);
    let edited = schedule(&b, &first).await;
    assert_eq!(
        b.submit(&instruction(&b, &edited, 2, &second)).await,
        Ok(String::new())
    );
    pass(&other_process, due).await;
    assert!(stored(&b, &[&cancelled, &first, &second]).await.is_empty());
    assert_eq!(outcome(&b, &address).await, None);
    pass(&other_process, moved).await;
    assert_eq!(
        stored(&b, &[&cancelled, &first, &second]).await,
        [second.id.to_hex()]
    );
    assert_eq!(outcome(&b, &edited).await, sent(&second));
}

/// What stops a send at release decides how the schedule ends, and nothing
/// is sent: an archived channel, a lost membership, a deleted channel, a
/// timeout and a ban. Deleting a channel by command cancels its schedules
/// at once.
/// Mutation: answer every refusal with the general reason → RED. Cancel only
/// the released schedule on a ban or a deleted channel → RED (the later
/// schedule stays pending).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_schedule_that_cannot_be_sent_ends_with_its_reason() {
    let b = bench().await;
    b.switches.set(RELEASING_FLAG, true);
    let (state, tenant, community) = (&b.f.state, &b.f.tenant, b.f.tenant.community());
    let author = b.author.public_key().to_bytes();
    let host = Keys::generate();
    let moderator = host.public_key().to_bytes();
    let (due, far) = (b.now + 3600, b.now + 86400);

    let archived = create_channel(state, tenant, &b.author, &[]).await;
    let deleted = create_channel(state, tenant, &b.author, &[]).await;
    let deleted_by_command = create_channel(state, tenant, &b.author, &[]).await;
    let left = create_channel(state, tenant, &host, &[&["visibility", "private"]]).await;
    state
        .db
        .add_member(
            community,
            left,
            &author,
            MemberRole::Member,
            Some(&moderator),
        )
        .await
        .expect("join");
    state.invalidate_membership(tenant, left, &author);

    let mut messages = Vec::new();
    let mut plan = |channel: Uuid, at: i64, text: &str| {
        messages.push(note(&b, channel, at, text, &[]));
        messages.len() - 1
    };
    let in_archived = plan(archived, due, "archived");
    let in_left = plan(left, due, "left");
    let in_deleted = [plan(deleted, due, "deleted"), plan(deleted, far, "deleted")];
    let at_deletion = plan(deleted_by_command, far, "deleted by command");
    let timed_out = plan(b.channel, due + 60, "timed out");
    let banned = [
        plan(b.channel, due + 120, "banned"),
        plan(b.channel, far, "banned"),
    ];
    let mut addresses = Vec::new();
    for message in &messages {
        addresses.push(schedule(&b, message).await);
    }
    let ended = |index: usize| outcome(&b, &addresses[index]);
    let reason = |text: &str| Some(text.to_string());

    state
        .db
        .archive_channel(community, archived)
        .await
        .expect("archive");
    state
        .db
        .remove_member(community, left, &author, &author)
        .await
        .expect("leave");
    state.invalidate_membership(tenant, left, &author);
    state
        .db
        .soft_delete_channel(community, deleted)
        .await
        .expect("delete the channel");
    let gone = deleted_by_command.to_string();
    publish(&b.f, &b.author, 9008, "", &[&["h", &gone]]).await;
    publish_cancellations(state, b.now)
        .await
        .expect("cancellation statuses");
    assert_eq!(
        ended(at_deletion).await,
        reason("cancelled:channel_deleted")
    );
    for index in in_deleted {
        assert_eq!(ended(index).await, None);
    }
    pass(state, due).await;
    assert_eq!(ended(in_archived).await, reason("failed:archived"));
    assert_eq!(ended(in_left).await, reason("failed:not_permitted"));
    for index in in_deleted {
        assert_eq!(ended(index).await, reason("cancelled:channel_deleted"));
    }
    for index in [timed_out, banned[0], banned[1]] {
        assert_eq!(ended(index).await, None);
    }

    let muted_until = chrono::Utc::now() + chrono::Duration::hours(1);
    state
        .db
        .timeout_community_member(community, &author, &moderator, muted_until, None)
        .await
        .expect("time out the author");
    state.invalidate_restrictions(tenant);
    pass(state, due + 60).await;
    assert_eq!(ended(timed_out).await, reason("failed:restricted"));

    // The timeout left the author's row; a ban set on it cancels nothing.
    let banned_rows = sqlx::query(
        "UPDATE community_bans SET banned = true WHERE community_id = $1 AND pubkey = $2",
    )
    .bind(community.as_uuid())
    .bind(author.as_slice())
    .execute(state.db.pool())
    .await
    .expect("store a ban that cancelled nothing")
    .rows_affected();
    assert_eq!(banned_rows, 1);
    state.invalidate_restrictions(tenant);
    pass(state, due + 120).await;
    for index in banned {
        assert_eq!(ended(index).await, reason("cancelled:banned"));
    }

    let all: Vec<&Event> = messages.iter().collect();
    assert!(stored(&b, &all).await.is_empty());
}

/// A release waits while Releasing is off, while another process holds the
/// schedule and while its author is over the message rate limit, and a
/// schedule that waits past its window is missed.
/// Mutation: release a schedule another process holds → RED (sent under
/// the hold). Skip
/// the author's rate limit → RED (sent over the limit). Release after the
/// window → RED (sent instead of missed).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn a_release_waits_for_its_turn_and_not_past_its_window() {
    let b = bench().await;
    let (state, community) = (&b.f.state, b.f.tenant.community());
    let author = b.author.public_key().to_bytes();
    let window = Limits::RECOMMENDED.release_window;

    let early = b.now + 100;
    let unreleased = note(&b, b.channel, early, "never released", &[]);
    let address = schedule(&b, &unreleased).await;
    pass(state, early + window).await;
    assert_eq!(outcome(&b, &address).await, None);
    pass(state, early + window + 1).await;
    assert_eq!(outcome(&b, &address).await, Some("missed".into()));
    b.switches.set(RELEASING_FLAG, true);

    // A hold that outlives its process lapses, and the schedule is sent.
    let due = b.now + 3600;
    let held = note(&b, b.channel, due, "held", &[]);
    let address = schedule(&b, &held).await;
    let pending = PendingSchedule {
        author: &author,
        schedule_id: &address,
        generation: 1,
    };
    let read_before_the_hold = state.db.due_schedules(due, None, 10).await.expect("due");
    assert_eq!(read_before_the_hold.len(), 1);
    let claimed = state
        .db
        .claim_schedule(community, &pending, due, due + 30)
        .await
        .expect("claim");
    assert!(claimed);
    release(state, &read_before_the_hold[0], due)
        .await
        .expect("release");
    pass(state, due + 29).await;
    assert!(stored(&b, &[&held]).await.is_empty());
    pass(state, due + 30).await;
    assert_eq!(outcome(&b, &address).await, sent(&held));

    let waiting = note(&b, b.channel, due, "over the limit", &[]);
    let address = schedule(&b, &waiting).await;
    let per_minute = state.auth.config().rate_limits.human_messages_per_min;
    for now in [due + 31, due + window] {
        while crate::admission::check_principal(
            state.admission_rate_limiter.as_ref(),
            &b.f.tenant,
            &b.author.public_key(),
            LimitType::Messages,
            60,
            per_minute,
        )
        .await
        .is_ok()
        {}
        pass(state, now).await;
        assert_eq!(outcome(&b, &address).await, None);
    }
    pass(state, due + window + 1).await;
    assert_eq!(outcome(&b, &address).await, Some("missed".into()));
    assert!(stored(&b, &[&unreleased, &waiting]).await.is_empty());
}

/// An agent's schedule is sent like its owner's, and a ban of the owner
/// cancels the agent's schedules with the ban.
/// Mutation: record the ban without cancelling → RED (no status until a
/// release).
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn an_agents_schedule_is_sent_and_ends_with_its_owners_ban() {
    let mut b = bench().await;
    b.switches.set(RELEASING_FLAG, true);
    let owner = std::mem::replace(&mut b.author, Keys::generate());
    let (state, community) = (&b.f.state, b.f.tenant.community());
    let (agent, owner) = (
        b.author.public_key().to_bytes(),
        owner.public_key().to_bytes(),
    );
    for user in [&agent, &owner] {
        state.db.ensure_user(community, user).await.expect("user");
    }
    let owned = state
        .db
        .set_agent_owner(community, &agent, &owner)
        .await
        .expect("set the owner");
    assert!(owned);
    state
        .db
        .add_member(community, b.channel, &agent, MemberRole::Member, None)
        .await
        .expect("join");
    state.invalidate_membership(&b.f.tenant, b.channel, &agent);

    let due = b.now + 3600;
    let first = note(&b, b.channel, due, "from the agent", &[]);
    let second = note(&b, b.channel, due + 60, "after the ban", &[]);
    let later = note(&b, b.channel, b.now + 86400, "long after the ban", &[]);
    let first_address = schedule(&b, &first).await;
    let cancelled = [schedule(&b, &second).await, schedule(&b, &later).await];

    pass(state, due).await;
    assert_eq!(outcome(&b, &first_address).await, sent(&first));
    state
        .db
        .ban_community_member(community, &owner, &owner, None, None)
        .await
        .expect("ban the owner");
    publish_cancellations(state, due)
        .await
        .expect("cancellation statuses");
    for address in &cancelled {
        assert_eq!(
            outcome(&b, address).await,
            Some("cancelled:banned".to_string())
        );
    }
    assert_eq!(
        stored(&b, &[&first, &second, &later]).await,
        [first.id.to_hex()]
    );
}

/// NIP-SL §Release: removing a direct member or an agent's stored owner from
/// `relay_members`, or removing an author from `pubkey_allowlist`, ends the
/// pending send as `failed/not_permitted` at release time instead of posting.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn release_denies_removed_relay_member_owner_and_non_allowlisted_author() {
    // Cases 1 & 2: require_relay_membership = true (configured before channel
    // creation so AppState is uniquely owned).
    let b = bench_with(|state, _| {
        let mut config = (*state.config).clone();
        config.require_relay_membership = true;
        state.config = Arc::new(config);
    })
    .await;
    b.switches.set(RELEASING_FLAG, true);
    let community = b.f.tenant.community();

    // Case 1: direct member removed from `relay_members` before release.
    let author_hex = b.author.public_key().to_hex();
    let relay_keys = b.f.state.relay_keypair.clone();
    let _ =
        b.f.state
            .db
            .add_relay_member(community, &author_hex, "member", None, &relay_keys)
            .await
            .expect("add relay member");
    let due = b.now + 3600;
    let msg1 = note(&b, b.channel, due, "direct member revoked", &[]);
    let addr1 = schedule(&b, &msg1).await;
    let _ =
        b.f.state
            .db
            .remove_relay_member(community, &author_hex, &relay_keys)
            .await
            .expect("remove relay member");
    pass(&b.f.state, due).await;
    assert_eq!(
        outcome(&b, &addr1).await,
        Some("failed:not_permitted".to_string())
    );
    assert!(stored(&b, &[&msg1]).await.is_empty());

    // Case 2: agent whose stored owner is removed from `relay_members` before release.
    let owner = Keys::generate();
    let owner_hex = owner.public_key().to_hex();
    let agent = b.author.public_key().to_bytes();
    b.f.state
        .db
        .ensure_user(community, owner.public_key().as_bytes())
        .await
        .expect("ensure owner");
    b.f.state
        .db
        .ensure_user(community, &agent)
        .await
        .expect("ensure agent");
    b.f.state
        .db
        .set_agent_owner(community, &agent, &owner.public_key().to_bytes())
        .await
        .expect("link owner");
    let _ =
        b.f.state
            .db
            .add_relay_member(community, &owner_hex, "member", None, &relay_keys)
            .await
            .expect("add owner relay member");
    let msg2 = note(&b, b.channel, due + 60, "owner removed from relay", &[]);
    let addr2 = schedule(&b, &msg2).await;
    let _ =
        b.f.state
            .db
            .remove_relay_member(community, &owner_hex, &relay_keys)
            .await
            .expect("remove owner relay member");
    pass(&b.f.state, due + 60).await;
    assert_eq!(
        outcome(&b, &addr2).await,
        Some("failed:not_permitted".to_string())
    );
    assert!(stored(&b, &[&msg2]).await.is_empty());

    // Case 3: author removed from `pubkey_allowlist` before release.
    let b3 = bench_with(|state, _| {
        let mut config = (*state.config).clone();
        config.require_relay_membership = false;
        config.pubkey_allowlist_enabled = true;
        state.config = Arc::new(config);
    })
    .await;
    b3.switches.set(RELEASING_FLAG, true);
    let community3 = b3.f.tenant.community();
    let author3 = b3.author.public_key().to_bytes();
    b3.f.state
        .db
        .add_to_allowlist(community3, &author3, &author3, None)
        .await
        .expect("allowlist author");
    let due3 = b3.now + 3600;
    let msg3 = note(&b3, b3.channel, due3, "removed from allowlist", &[]);
    let addr3 = schedule(&b3, &msg3).await;
    b3.f.state
        .db
        .remove_from_allowlist(community3, &author3)
        .await
        .expect("remove allowlist author");
    pass(&b3.f.state, due3).await;
    assert_eq!(
        outcome(&b3, &addr3).await,
        Some("failed:not_permitted".to_string())
    );
    assert!(stored(&b3, &[&msg3]).await.is_empty());
}

/// Media publication markers (`media_publications`) MUST remain untouched on
/// schedule acceptance, cancellation, release refusal, and a lost release race
/// in both `Enforce` and `Shadow` modes — and be recorded only when a release
/// commits its message. Also verifies outer `kind:30360` instructions do not
/// run media accessibility checks ahead of NIP-SL checks 2–10.
#[tokio::test]
#[ignore = "requires Postgres and Redis"]
async fn scheduled_media_publications_stay_immutable_until_committed_release() {
    use crate::api::media_access::MediaReadMode;
    use axum::body::{to_bytes, Body, Bytes};
    use axum::extract::{Path, State};
    use axum::http::{Method, Request, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::any;
    use axum::Router;
    use std::collections::HashMap;
    use tokio::sync::Mutex;

    // Minimal in-process S3 object store for sidecar reads/writes.
    let objects: Arc<Mutex<HashMap<String, Bytes>>> = Arc::new(Mutex::new(HashMap::new()));
    let s3_app = Router::new()
        .route(
            "/{*key}",
            any(
                |State(store): State<Arc<Mutex<HashMap<String, Bytes>>>>,
                 Path(key): Path<String>,
                 req: Request<Body>| async move {
                    if req.method() == Method::PUT {
                        let body = to_bytes(req.into_body(), 1_000_000).await.unwrap();
                        store.lock().await.insert(key, body);
                        return StatusCode::OK.into_response();
                    }
                    match store.lock().await.get(&key).cloned() {
                        Some(data) => Response::builder()
                            .status(StatusCode::OK)
                            .header(axum::http::header::CONTENT_LENGTH, data.len())
                            .body(if req.method() == Method::HEAD {
                                Body::empty()
                            } else {
                                Body::from(data)
                            })
                            .unwrap(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .with_state(Arc::clone(&objects));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock s3");
    let s3_addr = listener.local_addr().expect("s3 addr");
    let s3_endpoint = format!("http://{s3_addr}");
    let s3_server = tokio::spawn(async move {
        let _ = axum::serve(listener, s3_app).await;
    });

    for mode in [MediaReadMode::Enforce, MediaReadMode::Shadow] {
        let s3_ep = s3_endpoint.clone();
        let b = bench_with(move |state, _| {
            let mut cfg = (*state.config).clone();
            cfg.media_read_mode = mode;
            cfg.media.s3_endpoint = s3_ep;
            cfg.media.s3_access_key = "fixture".into();
            cfg.media.s3_secret_key = "fixture".into();
            let storage = buzz_media::MediaStorage::new(&cfg.media).expect("media storage");
            state.config = Arc::new(cfg);
            state.media_storage = Arc::new(storage);
        })
        .await;
        b.switches.set(RELEASING_FLAG, true);
        let community = b.f.tenant.community();
        let media_base = crate::api::media::media_base_url_for_tenant(
            &b.f.state.config.relay_url,
            b.f.tenant.host(),
        );
        let due = b.now + 3600;

        let media_note = |channel: Uuid, at: i64, hash: &str, url: &str| {
            let url_field = format!("url {url}");
            let x_field = format!("x {hash}");
            let imeta = [
                "imeta",
                url_field.as_str(),
                x_field.as_str(),
                "m image/png",
                "size 16",
            ];
            note(&b, channel, at, "attachment", &[&imeta])
        };

        let is_published = |hash: &str| {
            let pool = b.f.state.db.pool().clone();
            let hash = hash.to_owned();
            async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM media_publications WHERE community_id = $1 AND sha256 = $2)",
                )
                .bind(community.as_uuid())
                .bind(hash)
                .fetch_one(&pool)
                .await
                .expect("query media_publications")
            }
        };

        let seed_media = |label: u8| {
            let state = Arc::clone(&b.f.state);
            let tenant = b.f.tenant.clone();
            let author_bytes = b.author.public_key().to_bytes();
            let media_base = media_base.clone();
            let hash = format!(
                "{:02x}{}",
                label,
                &Uuid::new_v4().simple().to_string().repeat(2)[..62]
            );
            async move {
                state
                    .media_storage
                    .put(&format!("{hash}.png"), &[0u8; 16], "image/png")
                    .await
                    .expect("put blob");
                state
                    .media_storage
                    .put_sidecar(
                        &tenant,
                        &hash,
                        &buzz_media::BlobMeta {
                            dim: String::new(),
                            blurhash: String::new(),
                            thumb_url: String::new(),
                            ext: "png".into(),
                            mime_type: "image/png".into(),
                            size: 16,
                            uploaded_at: b.now,
                            duration_secs: None,
                        },
                    )
                    .await
                    .expect("put sidecar");
                state
                    .db
                    .record_media_upload(community, &hash, &author_bytes)
                    .await
                    .expect("record uploader");
                let url = format!("{media_base}/{hash}.png");
                (hash, url)
            }
        };

        // 1. Outer `kind:30360` MUST NOT fail with media error ahead of NIP-SL check 8 (disabled).
        if mode == MediaReadMode::Enforce {
            b.switches.set(super::scheduled_send::ACCEPTING_FLAG, false);
            let inaccessible_hash = "e".repeat(64);
            let inaccessible_url = format!("{media_base}/{inaccessible_hash}.png");
            let blocked_msg = media_note(b.channel, due, &inaccessible_hash, &inaccessible_url);
            let blocked_instr = instruction(&b, &new_address(), 1, &blocked_msg);
            assert_eq!(
                b.submit(&blocked_instr).await,
                Err("restricted: send later disabled".to_string()),
                "outer kind:30360 must report NIP-SL refusal, not premature media denial"
            );
            assert!(!is_published(&inaccessible_hash).await);
            b.switches.set(super::scheduled_send::ACCEPTING_FLAG, true);
        }

        // 2. Acceptance + author cancel: never records `media_publications`.
        let (hash_cancel, url_cancel) = seed_media(0x11).await;
        let cancel_msg = media_note(b.channel, due, &hash_cancel, &url_cancel);
        let cancel_addr = schedule(&b, &cancel_msg).await;
        assert!(
            !is_published(&hash_cancel).await,
            "acceptance must not record media_publications ({mode:?})"
        );
        assert_eq!(
            b.submit(&b.cancel(&cancel_addr, 2, b.now + 2)).await,
            Ok(String::new())
        );
        assert!(
            !is_published(&hash_cancel).await,
            "cancelled schedule must not record media_publications ({mode:?})"
        );

        // 3. Refused release past channel/archived/membership checks (`refusal()` reaches
        //    `check_media_references_readonly` then fails `validate_event_imeta` on a deleted
        //    second blob): ends as `failed:attachment` and never records `media_publications`.
        let (hash_kept, url_kept) = seed_media(0x22).await;
        let (hash_gone, url_gone) = seed_media(0x23).await;
        let kept_url = format!("url {url_kept}");
        let kept_x = format!("x {hash_kept}");
        let gone_url = format!("url {url_gone}");
        let gone_x = format!("x {hash_gone}");
        let imeta_kept = [
            "imeta",
            kept_url.as_str(),
            kept_x.as_str(),
            "m image/png",
            "size 16",
        ];
        let imeta_gone = [
            "imeta",
            gone_url.as_str(),
            gone_x.as_str(),
            "m image/png",
            "size 16",
        ];
        let refusal_msg = note(
            &b,
            b.channel,
            due,
            "two attachments",
            &[&imeta_kept, &imeta_gone],
        );
        let refusal_addr = schedule(&b, &refusal_msg).await;
        // Remove the second blob from S3 after acceptance so release passes
        // channel/archived/membership + uploader access checks and fails in `validate_event_imeta`.
        objects
            .lock()
            .await
            .retain(|k, _| !k.contains(hash_gone.as_str()));
        pass(&b.f.state, due).await;
        assert_eq!(
            outcome(&b, &refusal_addr).await,
            Some("failed:attachment".to_string())
        );
        assert!(
            !is_published(&hash_kept).await && !is_published(&hash_gone).await,
            "refused release must not record media_publications ({mode:?})"
        );

        // 4. Lost release race (`store()` sees schedule is no longer pending): never records `media_publications`.
        let (hash_race, url_race) = seed_media(0x33).await;
        let race_msg = media_note(b.channel, due, &hash_race, &url_race);
        let race_addr = schedule(&b, &race_msg).await;
        // Cancel the schedule before `release_scheduled_message` reaches `store()`.
        assert_eq!(
            b.submit(&b.cancel(&race_addr, 2, b.now + 3)).await,
            Ok(String::new())
        );
        let race_status = super::scheduled_send::status_event(
            &b.f.state.relay_keypair,
            &b.author.public_key(),
            &race_addr,
            1,
            super::scheduled_send::Outcome::Sent(&race_msg.id),
            due as u64,
            Limits::RECOMMENDED.status_retention,
        )
        .expect("race status");
        let author_bytes = b.author.public_key().to_bytes();
        let race_release = super::scheduled_release::Release {
            schedule: PendingSchedule {
                author: &author_bytes,
                schedule_id: &race_addr,
                generation: 1,
            },
            status: &race_status,
            now: due,
        };
        let race_res = super::ingest::release_scheduled_message(
            &b.f.state,
            &b.f.tenant,
            race_msg.clone(),
            &race_release,
        )
        .await
        .expect("lost race returns Ok(accepted=false)");
        assert!(!race_res.accepted, "lost race must not accept");
        assert!(
            !is_published(&hash_race).await,
            "lost release race must not record media_publications ({mode:?})"
        );

        // 5. Committed release DOES record `media_publications`.
        let (hash_sent, url_sent) = seed_media(0x44).await;
        let sent_msg = media_note(b.channel, due, &hash_sent, &url_sent);
        let sent_addr = schedule(&b, &sent_msg).await;
        assert!(
            !is_published(&hash_sent).await,
            "pending schedule must not record media_publications before release ({mode:?})"
        );
        pass(&b.f.state, due).await;
        assert_eq!(outcome(&b, &sent_addr).await, sent(&sent_msg));
        assert!(
            is_published(&hash_sent).await,
            "committed release must record media_publications ({mode:?})"
        );
    }

    s3_server.abort();
}
