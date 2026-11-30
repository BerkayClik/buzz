//! NIP-SL scheduled sends: accepting `kind:30360` instructions and building
//! the `kind:30361` status the relay signs when a schedule ends. Releasing
//! them is [`super::scheduled_release`].

use std::sync::Arc;

use buzz_core::kind::KIND_SCHEDULE_STATUS;
use buzz_core::{CommunityId, StoredEvent, TenantContext};
use buzz_db::scheduled_send::{
    ActiveSchedule, InstructionOutcome, NipFiAdmissionContext, ScheduleInstruction,
};
use buzz_feature_flags::{BooleanFlag, EvaluationContext};
use buzz_pubsub::EventTopic;
use hmac::{Hmac, KeyInit as _, Mac as _};
use nostr::{Event, EventBuilder, Keys, Kind, PublicKey, SecretKey, Tag, Timestamp};
use serde::de::IgnoredAny;
use serde::Deserialize;
use sha2::Sha256;

use super::ingest::{DeferredActionAdmission, IngestAuth, IngestError};
use crate::state::AppState;

/// The limits a relay advertises in its `send_later` descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How far ahead a message may be scheduled, in seconds.
    pub max_not_before_delta: i64,
    /// Pending schedules one author may have in a community.
    pub max_pending: i32,
    /// How long after its time a message may still be released, in seconds.
    pub release_window: i64,
    /// How long the instruction of a failed or missed schedule stays readable.
    pub text_retention: i64,
    /// How long a status stays readable.
    pub status_retention: i64,
    /// Maximum length of instruction content, in bytes.
    pub max_content_len: usize,
}

impl Limits {
    /// The limits NIP-SL recommends.
    pub const RECOMMENDED: Self = Self {
        max_not_before_delta: 120 * 24 * 60 * 60,
        max_pending: 100,
        release_window: 15 * 60,
        text_retention: 7 * 24 * 60 * 60,
        status_retention: 30 * 24 * 60 * 60,
        // 384 KiB: fits any 256 KiB live message (`MAX_EVENT_CONTENT_BYTES`)
        // plus tags and JSON structure while leaving 128 KiB of headroom below
        // `DEFAULT_MAX_FRAME_BYTES` (512 KiB) for the outer `["EVENT", ...]`
        // envelope and JSON string escaping over WebSocket.
        max_content_len: 384 * 1024,
    };
}

/// Clock difference allowed between a client and the relay on a send now.
pub(crate) const PAST_TOLERANCE_SECS: i64 = 60;

/// The message kinds that may be scheduled.
pub const SCHEDULABLE_KINDS: &[u32] = &[buzz_core::kind::KIND_STREAM_MESSAGE];

/// Per-community switch for accepting schedules. While it is off the relay
/// refuses active instructions; cancels are still accepted.
pub const ACCEPTING_FLAG: BooleanFlag =
    BooleanFlag::new("buzz.relay.scheduled-sends.accepting", false);

// A complete read is one page of up to `2 * max_pending` instructions, so
// the page limit the relay advertises must hold them.
const _: () =
    assert!(buzz_db::DEFAULT_MAX_PAGE_LIMIT >= 2 * Limits::RECOMMENDED.max_pending as i64);
const _: () = assert!(Limits::RECOMMENDED.status_retention > Limits::RECOMMENDED.text_retention);
const _: () = assert!(Limits::RECOMMENDED.release_window > PAST_TOLERANCE_SECS);
const _: () = assert!(Limits::RECOMMENDED.max_content_len > 256 * 1024);
const _: () = assert!(Limits::RECOMMENDED.max_content_len < crate::config::DEFAULT_MAX_FRAME_BYTES);

/// The NIP-11 `supported_extensions` entry that goes with the descriptor.
pub(crate) const EXTENSION: &str = "buzz-send-later";

/// The NIP-11 `send_later` descriptor of `community`, or `None` when send
/// later is not enabled in it, when the relay has no NIP-11 `self` key, or
/// when NIP-FI evaluates without deferred actions enabled.
pub(crate) fn descriptor(state: &AppState, community: CommunityId) -> Option<serde_json::Value> {
    state.config.relay_private_key.as_ref()?;
    if state.config.nip_fi.mode.evaluates() && !state.config.nip_fi.deferred_actions_enabled {
        return None;
    }
    let accepting = enabled(state, ACCEPTING_FLAG, community);
    if !accepting && !enabled(state, super::scheduled_release::RELEASING_FLAG, community) {
        return None;
    }
    let limits = Limits::RECOMMENDED;
    Some(serde_json::json!({
        "v": 1,
        "accepting": accepting,
        "kinds": SCHEDULABLE_KINDS,
        "limitation": {
            "max_not_before_delta": limits.max_not_before_delta,
            "max_pending": limits.max_pending,
            "release_window": limits.release_window,
            "text_retention": limits.text_retention,
            "status_retention": limits.status_retention,
            "max_content_len": limits.max_content_len,
        },
    }))
}

/// The `OK` message for an instruction that already is the head of its address.
pub(crate) const DUPLICATE: &str = "duplicate: already have this event";

const MALFORMED_SCHEDULE: &str = "invalid: malformed instruction";
const MALFORMED_NOT_BEFORE: &str = "invalid: malformed not_before";

/// What an instruction asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// Schedule, edit, reschedule or send now.
    Active {
        /// Release time `T`.
        not_before: i64,
    },
    /// The author's cancel.
    Cancel,
}

/// The public envelope of a `kind:30360` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Instruction<'a> {
    /// The `d` tag: 32 lowercase hex characters.
    pub schedule_id: &'a str,
    /// The generation this instruction claims.
    pub generation: i64,
    /// Active or cancel form.
    pub form: Form,
}

/// Parse the tags of an instruction, or return the `OK` message that refuses it.
///
/// The tags are exactly one `d`, one `generation` and at most one `alt`, plus
/// one `not_before` in the active form. Each tag has one value.
/// Anything else is malformed, so an instruction never carries an `h`, `p` or
/// `e` tag that a channel, mention or thread query could match.
pub(crate) fn parse_instruction(
    event: &Event,
    max_content_len: usize,
) -> Result<Instruction<'_>, &'static str> {
    let (mut d, mut generation, mut not_before, mut alt) = (None, None, None, None);
    for tag in event.tags.iter() {
        let [name, value] = tag.as_slice() else {
            return Err(MALFORMED_SCHEDULE);
        };
        let slot = match name.as_str() {
            "d" => &mut d,
            "generation" => &mut generation,
            "not_before" => &mut not_before,
            "alt" => &mut alt,
            _ => return Err(MALFORMED_SCHEDULE),
        };
        if slot.replace(value.as_str()).is_some() {
            return Err(MALFORMED_SCHEDULE);
        }
    }
    let not_before = not_before
        .map(|value| decimal(value).ok_or(MALFORMED_NOT_BEFORE))
        .transpose()?;
    let schedule_id = d.filter(|d| is_schedule_id(d)).ok_or(MALFORMED_SCHEDULE)?;
    let generation = generation
        .and_then(decimal)
        .filter(|generation| *generation >= 1)
        .ok_or(MALFORMED_SCHEDULE)?;
    let form = match not_before {
        Some(not_before) if !event.content.is_empty() && event.content.len() <= max_content_len => {
            Form::Active { not_before }
        }
        None if event.content.is_empty() => Form::Cancel,
        _ => return Err(MALFORMED_SCHEDULE),
    };
    Ok(Instruction {
        schedule_id,
        generation,
        form,
    })
}

fn is_schedule_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The NIP-ER decimal grammar: ASCII digits only, no leading zero, at most
/// `Number.MAX_SAFE_INTEGER`.
fn decimal(value: &str) -> Option<i64> {
    super::ingest::validate_not_before(value)
        .ok()
        .and_then(|value| i64::try_from(value).ok())
}

/// The members of a signed event. A plaintext with a missing, repeated or
/// additional member does not deserialize.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SignedEventMembers {
    id: IgnoredAny,
    pubkey: IgnoredAny,
    created_at: IgnoredAny,
    kind: IgnoredAny,
    tags: IgnoredAny,
    content: IgnoredAny,
    sig: IgnoredAny,
}

/// Parse the plaintext JSON message of an active instruction and check it
/// against the instruction that carries it (NIP-SL §Instruction).
///
/// Returns the scheduled message and the channel its one `h` tag names, or the
/// `OK` message that refuses the instruction. The checks a live send of the
/// message would meet are the caller's.
pub(crate) fn open_scheduled_message(
    instruction: &Event,
    not_before: i64,
) -> Result<(Event, uuid::Uuid), String> {
    let plaintext = instruction.content.as_str();
    let refuse = |reason: &str| format!("invalid: message: {reason}");
    serde_json::from_str::<SignedEventMembers>(plaintext)
        .map_err(|_| refuse("not one signed event"))?;
    let message: Event =
        serde_json::from_str(plaintext).map_err(|_| refuse("not one signed event"))?;
    if message.verify().is_err() {
        return Err(refuse("bad id or signature"));
    }
    if message.pubkey != instruction.pubkey {
        return Err(refuse("signed by another key"));
    }
    if i64::try_from(message.created_at.as_secs()) != Ok(not_before) {
        return Err(refuse("created_at differs from not_before"));
    }
    if !SCHEDULABLE_KINDS.contains(&u32::from(message.kind.as_u16())) {
        return Err(refuse("kind cannot be scheduled"));
    }
    let mut channels = message.tags.iter().filter_map(|tag| match tag.as_slice() {
        [name, value, ..] if name == "h" => Some(value.as_str()),
        _ => None,
    });
    let channel = match (channels.next(), channels.next()) {
        (Some(channel), None) => uuid::Uuid::parse_str(channel).ok(),
        _ => None,
    }
    .ok_or_else(|| refuse("needs exactly one h tag naming a channel"))?;
    Ok((message, channel))
}

/// Enforce NIP-SL §Acceptance checks owner-credential time bounds (evaluated
/// against `not_before`):
///
/// 1. If a NIP-OA `auth` tag proved the stored owner at acceptance, its
///    `created_at` conditions MUST hold at `T`.
/// 2. Any `auth` tag on the inner message MUST name the stored owner and MUST
///    be valid with its `created_at` conditions evaluated against `T` (both at
///    acceptance and at release).
pub(crate) fn verify_scheduled_message_owner(
    message: &Event,
    stored_owner: Option<PublicKey>,
    admitting_nip_oa_tag: Option<&str>,
    not_before: u64,
) -> Result<(), &'static str> {
    if let Some(tag_json) = admitting_nip_oa_tag {
        buzz_sdk::nip_oa::verify_auth_tag_for_auth_event(tag_json, &message.pubkey, not_before)
            .map_err(|_| "owner credential does not cover scheduled time")?;
    }

    let mut auth_tags = message
        .tags
        .iter()
        .filter(|tag| tag.as_slice().first().map(String::as_str) == Some("auth"));
    let Some(first_auth) = auth_tags.next() else {
        return Ok(());
    };
    if auth_tags.next().is_some() {
        return Err("multiple auth tags");
    }
    let tag_json =
        serde_json::to_string(first_auth.as_slice()).map_err(|_| "malformed auth tag")?;
    let tag_owner = buzz_sdk::nip_oa::verify_auth_tag_for_event(
        &tag_json,
        &message.pubkey,
        u32::from(message.kind.as_u16()),
        not_before,
    )
    .map_err(|_| "auth tag invalid for scheduled message")?;
    if stored_owner != Some(tag_owner) {
        return Err("auth tag owner does not match stored owner");
    }
    Ok(())
}

/// The value stored for a pending schedule in place of its channel.
///
/// A keyed hash under the executor secret: the relay can find the schedules of
/// a deleted channel, and a reader of storage without that secret cannot learn
/// which channel a pending schedule is for.
pub(crate) fn channel_tag(executor: &SecretKey, channel: uuid::Uuid) -> [u8; 32] {
    let mut mac = <Hmac<Sha256>>::new_from_slice(&executor.to_secret_bytes())
        .expect("HMAC-SHA256 takes a key of any length");
    mac.update(b"scheduled send channel tag\0");
    mac.update(channel.as_bytes());
    mac.finalize().into_bytes().into()
}

/// How a schedule ended, as its status reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome<'a> {
    /// The message is stored under this id.
    Sent(&'a nostr::EventId),
    /// A release check refused it for good; the reason code says which.
    Failed(&'a str),
    /// The release window passed.
    Missed,
    /// The relay cancelled it; the reason code says why.
    Cancelled(&'a str),
}

/// Build and sign the one `kind:30361` status of a schedule.
pub(crate) fn status_event(
    executor: &Keys,
    author: &PublicKey,
    schedule_id: &str,
    generation: i64,
    outcome: Outcome<'_>,
    now: u64,
    status_retention: i64,
) -> Result<Event, nostr::event::builder::Error> {
    let author = author.to_hex();
    let (status, extra) = match outcome {
        Outcome::Sent(message) => ("sent", Some(["e".to_string(), message.to_hex()])),
        Outcome::Failed(reason) => ("failed", Some(["reason".to_string(), reason.to_string()])),
        Outcome::Missed => ("missed", None),
        Outcome::Cancelled(reason) => (
            "cancelled",
            Some(["reason".to_string(), reason.to_string()]),
        ),
    };
    let expiration = now.saturating_add(status_retention.max(0) as u64);
    let mut tags = vec![
        ["d".to_string(), format!("{author}:{schedule_id}")],
        ["p".to_string(), author],
        ["status".to_string(), status.to_string()],
        ["generation".to_string(), generation.to_string()],
    ];
    tags.extend(extra);
    tags.push(["expiration".to_string(), expiration.to_string()]);
    EventBuilder::new(Kind::Custom(KIND_SCHEDULE_STATUS as u16), "")
        .tags(
            tags.into_iter()
                .map(|[name, value]| Tag::custom(nostr::TagKind::custom(name), [value])),
        )
        .custom_created_at(Timestamp::from(now))
        .sign_with_keys(executor)
}

pub(crate) fn enabled(state: &AppState, flag: BooleanFlag, community: CommunityId) -> bool {
    state
        .feature_flags
        .evaluator()
        .evaluate_bool(flag, &EvaluationContext::for_community(community))
}

fn internal(error: buzz_db::DbError) -> IngestError {
    IngestError::Internal(format!("error: database error: {}", error.kind()))
}

fn refused(message: &str) -> IngestError {
    IngestError::Rejected(message.to_string())
}

/// Whether `event` already is the stored head of the address it names.
pub(crate) async fn is_stored_head(
    state: &AppState,
    tenant: &TenantContext,
    event: &Event,
) -> Result<bool, IngestError> {
    let schedule_id = event.tags.iter().find_map(|tag| match tag.as_slice() {
        [name, value] if name == "d" && is_schedule_id(value) => Some(value.as_str()),
        _ => None,
    });
    let Some(schedule_id) = schedule_id else {
        return Ok(false);
    };
    let head = state
        .db
        .schedule_head(tenant.community(), &event.pubkey.to_bytes(), schedule_id)
        .await
        .map_err(internal)?;
    Ok(head.is_some_and(|head| head.instruction_id == event.id.as_bytes()))
}

/// Whether an instruction was newly stored (`true`) or already was the head of
/// its address (`false`), or the `OK` message that refuses it.
fn accepted(outcome: InstructionOutcome) -> Result<bool, IngestError> {
    Err(refused(match outcome {
        InstructionOutcome::Stored => return Ok(true),
        InstructionOutcome::Duplicate => return Ok(false),
        InstructionOutcome::Ended => "invalid: send ended",
        InstructionOutcome::StaleGeneration => "invalid: stale generation",
        InstructionOutcome::StaleReplacement => "invalid: stale replacement",
        InstructionOutcome::NoSuchSchedule => "invalid: no such send",
        InstructionOutcome::QuotaExceeded => "restricted: send later quota exceeded",
        InstructionOutcome::Disconnected => "restricted: authorization denied",
    }))
}

/// A check that refuses a live send of the scheduled message refuses the
/// instruction that carries it, for the same reason.
fn scheduled_message_refusal(error: IngestError) -> IngestError {
    let reword = |message: String| {
        let reason = message
            .split_once(": ")
            .map_or(message.as_str(), |(_, reason)| reason);
        format!("restricted: message: {reason}")
    };
    match error {
        IngestError::Rejected(message) | IngestError::CanvasConflict(message) => {
            IngestError::Rejected(reword(message))
        }
        IngestError::AuthFailed(message) => IngestError::AuthFailed(reword(message)),
        error @ (IngestError::Internal(_) | IngestError::Ban { .. }) => error,
    }
}

/// Accept a `kind:30360` instruction that ingest has verified and
/// authenticated as written by its author, applying the checks in the order
/// NIP-SL gives them.
///
/// Returns whether the instruction was newly stored; `false` means it already
/// was the head of its address.
pub(crate) async fn accept(
    tenant: &TenantContext,
    state: &Arc<AppState>,
    tracer: &Arc<dyn buzz_conformance::Tracer>,
    event: &Event,
    auth: &IngestAuth,
    deferred: Option<&DeferredActionAdmission>,
    now: i64,
) -> Result<bool, IngestError> {
    let limits = Limits::RECOMMENDED;
    let community = tenant.community();
    let instruction = parse_instruction(event, limits.max_content_len).map_err(refused)?;
    let author = event.pubkey.to_bytes();

    // What the stored head decides comes before every later check. The store
    // decides it again, in its transaction, on the head it writes over.
    let head = state
        .db
        .schedule_head(community, &author, instruction.schedule_id)
        .await
        .map_err(internal)?;
    if let Some(outcome) = InstructionOutcome::decided_by_head(
        head.as_ref(),
        event,
        instruction.generation,
        instruction.form != Form::Cancel,
    ) {
        return accepted(outcome);
    }

    let db_owner = state
        .db
        .get_agent_channel_policy(community, &author)
        .await
        .map_err(internal)?
        .and_then(|(_, owner)| owner)
        .and_then(|owner| <[u8; 32]>::try_from(owner).ok());
    let stored_owner = deferred.and_then(|d| d.admitted_owner).or(db_owner);

    let active = match instruction.form {
        Form::Cancel => None,
        Form::Active { not_before } => {
            if !enabled(state, ACCEPTING_FLAG, community) {
                return Err(refused("restricted: send later disabled"));
            }
            // NIP-SL §Federated identity / NIP-FI §Deferred actions: never
            // accept deferred actions in a NIP-FI deployment unless Deferred
            // actions enforcement is enabled.
            if state.config.nip_fi.mode.evaluates() && !state.config.nip_fi.deferred_actions_enabled
            {
                return Err(refused("restricted: send later disabled"));
            }
            if not_before < now - PAST_TOLERANCE_SECS {
                return Err(refused("invalid: not_before in the past"));
            }
            if not_before > now + limits.max_not_before_delta {
                return Err(refused("invalid: not_before too far"));
            }
            let (message, channel) =
                open_scheduled_message(event, not_before).map_err(IngestError::Rejected)?;
            let stored_owner_pk = stored_owner
                .as_ref()
                .and_then(|bytes| PublicKey::from_slice(bytes).ok());
            verify_scheduled_message_owner(
                &message,
                stored_owner_pk,
                deferred.and_then(|d| d.nip_oa_auth_tag.as_deref()),
                not_before as u64,
            )
            .map_err(|reason| refused(&format!("invalid: message: {reason}")))?;
            super::ingest::check_scheduled_message(state, tracer, tenant, message, auth.clone())
                .await
                .map_err(scheduled_message_refusal)?;
            let key = state.relay_keypair.secret_key();
            Some(ActiveSchedule {
                not_before,
                channel_tag: channel_tag(key, channel),
                owner: stored_owner,
            })
        }
    };
    let nip_fi = match deferred.and_then(|d| d.nip_fi.as_ref()) {
        Some(fi) => {
            let Some((admission_secs, admission_nanos)) = fi.admission_time else {
                // Fail closed: never compare pod-local wall clocks against
                // Postgres `recorded_at` in NIP-FI §Deferred actions.
                return Err(IngestError::Internal(
                    "error: missing NIP-FI storage admission time".into(),
                ));
            };
            Some(NipFiAdmissionContext {
                issuer: fi.issuer.as_str(),
                iat_secs: fi.iat_secs,
                iat_nanos: fi.iat_nanos,
                admission_secs,
                admission_nanos,
                admission_owner: fi.owner.or(stored_owner),
            })
        }
        None => None,
    };
    let outcome = state
        .db
        .store_schedule_instruction(
            community,
            &ScheduleInstruction {
                event,
                schedule_id: instruction.schedule_id,
                generation: instruction.generation,
                active,
                nip_fi,
                max_pending: limits.max_pending,
            },
            now,
        )
        .await
        .map_err(internal)?;
    let stored = accepted(outcome)?;
    if stored {
        deliver(tenant, state, event).await;
    }
    Ok(stored)
}

/// Send a stored schedule event to the live subscriptions that may read it,
/// on this process and, through pub/sub, on the others.
pub(crate) async fn deliver(tenant: &TenantContext, state: &Arc<AppState>, event: &Event) {
    let stored = StoredEvent::new(event.clone(), None);
    super::artifact_sync::publish_reliably(state, tenant, EventTopic::Global, &stored).await;
    super::event::fan_out_event_to_local_subscribers(state, tenant.community(), &stored).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use buzz_core::kind::KIND_SCHEDULE_INSTRUCTION;

    const ID: &str = "a3f8c2e1b4d79600e5d2f1a8c3b6094d";
    const T: i64 = 1_900_000_000;

    fn event(keys: &Keys, kind: u32, created_at: i64, tags: &[&[&str]], content: &str) -> Event {
        EventBuilder::new(Kind::Custom(kind as u16), content)
            .tags(
                tags.iter()
                    .map(|tag| Tag::parse(tag.iter().copied()).expect("tag")),
            )
            .custom_created_at(Timestamp::from(created_at as u64))
            .sign_with_keys(keys)
            .expect("signed event")
    }

    fn instruction(tags: &[&[&str]], content: &str) -> Event {
        event(
            &Keys::generate(),
            KIND_SCHEDULE_INSTRUCTION,
            T - 100,
            tags,
            content,
        )
    }

    const ACTIVE: &[&[&str]] = &[
        &["d", ID],
        &["not_before", "1900000000"],
        &["generation", "1"],
    ];

    #[test]
    fn both_forms_parse_and_alt_is_optional() {
        let active = instruction(ACTIVE, "{}");
        assert_eq!(
            parse_instruction(&active, 64),
            Ok(Instruction {
                schedule_id: ID,
                generation: 1,
                form: Form::Active { not_before: T },
            })
        );
        let cancel = instruction(&[&["generation", "3"], &["alt", "x"], &["d", ID]], "");
        assert_eq!(
            parse_instruction(&cancel, 64),
            Ok(Instruction {
                schedule_id: ID,
                generation: 3,
                form: Form::Cancel,
            })
        );
    }

    #[test]
    fn anything_outside_the_two_forms_is_malformed() {
        type Tags = Vec<&'static [&'static str]>;
        fn with(extra: &'static [&'static str]) -> Tags {
            let mut tags = ACTIVE.to_vec();
            tags.push(extra);
            tags
        }
        fn without(name: &str) -> Tags {
            ACTIVE
                .iter()
                .copied()
                .filter(|tag| tag[0] != name)
                .collect()
        }
        fn replace(tag: &'static [&'static str]) -> Tags {
            ACTIVE
                .iter()
                .map(|old| if old[0] == tag[0] { tag } else { *old })
                .collect()
        }
        let cases: Vec<(&str, Tags, &str)> = vec![
            ("channel tag", with(&["h", "x"]), "c"),
            ("mention tag", with(&["p", "x"]), "c"),
            ("legacy exec tag", with(&["exec", "2026-11"]), "c"),
            ("repeated tag", with(&["d", ID]), "c"),
            ("extra tag value", replace(&["d", ID, "x"]), "c"),
            ("tag without a value", with(&["alt"]), "c"),
            ("no d", without("d"), "c"),
            (
                "uppercase d",
                replace(&["d", "A3F8C2E1B4D79600E5D2F1A8C3B6094D"]),
                "c",
            ),
            ("short d", replace(&["d", "a3f8"]), "c"),
            ("no generation", without("generation"), "c"),
            ("generation zero", replace(&["generation", "0"]), "c"),
            (
                "generation with a sign",
                replace(&["generation", "+1"]),
                "c",
            ),
            ("active form without content", ACTIVE.to_vec(), ""),
            ("content over the limit", ACTIVE.to_vec(), "cccccc"),
            (
                "cancel with content",
                vec![&["d", ID], &["generation", "2"]],
                "c",
            ),
        ];
        for (name, tags, content) in cases {
            assert_eq!(
                parse_instruction(&instruction(&tags, content), 5),
                Err(MALFORMED_SCHEDULE),
                "{name}"
            );
        }
        for value in [
            "01900000000",
            "1.9e9",
            " 1900000000",
            "9007199254740992",
            "",
        ] {
            let tags = replace_not_before(value);
            let tags: Vec<&[&str]> = tags.iter().map(Vec::as_slice).collect();
            assert_eq!(
                parse_instruction(&instruction(&tags, "c"), 5),
                Err(MALFORMED_NOT_BEFORE),
                "{value:?}"
            );
        }
    }

    fn replace_not_before(value: &str) -> Vec<Vec<&str>> {
        ACTIVE
            .iter()
            .map(|tag| {
                if tag[0] == "not_before" {
                    vec!["not_before", value]
                } else {
                    tag.to_vec()
                }
            })
            .collect()
    }

    /// An instruction from `author` whose content is `plaintext`.
    fn wrapped(author: &Keys, plaintext: &str) -> Event {
        event(
            author,
            KIND_SCHEDULE_INSTRUCTION,
            T - 100,
            ACTIVE,
            plaintext,
        )
    }

    #[test]
    fn the_scheduled_message_must_match_its_instruction() {
        use nostr::JsonUtil as _;

        let author = Keys::generate();
        let channel = uuid::Uuid::new_v4();
        let h = channel.to_string();
        let message = |keys: &Keys, kind: u32, at: i64, tags: &[&[&str]]| {
            event(keys, kind, at, tags, "see you Monday").as_json()
        };
        let open = |plaintext: &str| open_scheduled_message(&wrapped(&author, plaintext), T);

        let good = message(&author, 9, T, &[&["h", &h], &["p", &"1".repeat(64)]]);
        let (opened, opened_channel) = open(&good).expect("a well-formed scheduled message");
        assert_eq!(opened.as_json(), good);
        assert_eq!(opened_channel, channel);

        let mut tampered: serde_json::Value = serde_json::from_str(&good).expect("json");
        tampered["content"] = "see you never".into();
        let mut extra: serde_json::Value = serde_json::from_str(&good).expect("json");
        extra["wrapper"] = true.into();
        let repeated = good.replacen('{', r#"{"kind":9,"#, 1);
        let cases = [
            ("not json", "hello".to_string(), "not one signed event"),
            ("an array", format!("[{good}]"), "not one signed event"),
            (
                "an additional member",
                extra.to_string(),
                "not one signed event",
            ),
            ("a repeated member", repeated, "not one signed event"),
            (
                "a changed content",
                tampered.to_string(),
                "bad id or signature",
            ),
            (
                "another signer",
                message(&Keys::generate(), 9, T, &[&["h", &h]]),
                "signed by another key",
            ),
            (
                "another time",
                message(&author, 9, T + 1, &[&["h", &h]]),
                "created_at differs from not_before",
            ),
            (
                "another kind",
                message(&author, 1, T, &[&["h", &h]]),
                "kind cannot be scheduled",
            ),
            (
                "no channel",
                message(&author, 9, T, &[]),
                "needs exactly one h tag naming a channel",
            ),
            (
                "two channels",
                message(&author, 9, T, &[&["h", &h], &["h", &h]]),
                "needs exactly one h tag naming a channel",
            ),
            (
                "a channel that is not an id",
                message(&author, 9, T, &[&["h", "general"]]),
                "needs exactly one h tag naming a channel",
            ),
        ];
        for (name, plaintext, reason) in cases {
            assert_eq!(
                open(&plaintext).map(|_| ()),
                Err(format!("invalid: message: {reason}")),
                "{name}"
            );
        }
    }

    #[test]
    fn the_channel_tag_needs_the_executor_secret() {
        let (executor, channel) = (Keys::generate(), uuid::Uuid::new_v4());
        let tag = channel_tag(executor.secret_key(), channel);
        assert_eq!(tag, channel_tag(executor.secret_key(), channel));
        assert_ne!(tag, channel_tag(Keys::generate().secret_key(), channel));
        assert_ne!(
            tag,
            channel_tag(executor.secret_key(), uuid::Uuid::new_v4())
        );
    }

    #[test]
    fn a_status_names_its_schedule_author_and_outcome() {
        let (executor, author) = (Keys::generate(), Keys::generate().public_key());
        let message = nostr::EventId::all_zeros();
        let tags = |outcome| {
            let status =
                status_event(&executor, &author, ID, 2, outcome, 1_000, 30).expect("status");
            assert_eq!(status.pubkey, executor.public_key());
            assert_eq!(status.content, "");
            assert!(status.verify().is_ok());
            status
                .tags
                .iter()
                .map(|tag| tag.as_slice().join("="))
                .collect::<Vec<_>>()
        };
        let head = [
            format!("d={}:{ID}", author.to_hex()),
            format!("p={}", author.to_hex()),
        ];
        let expect = |middle: &[&str]| {
            let mut all = head.to_vec();
            all.extend(middle.iter().map(|tag| tag.to_string()));
            all.push("expiration=1030".to_string());
            all
        };
        assert_eq!(
            tags(Outcome::Sent(&message)),
            expect(&[
                "status=sent",
                "generation=2",
                &format!("e={}", message.to_hex())
            ])
        );
        assert_eq!(
            tags(Outcome::Failed("archived")),
            expect(&["status=failed", "generation=2", "reason=archived"])
        );
        assert_eq!(
            tags(Outcome::Missed),
            expect(&["status=missed", "generation=2"])
        );
        assert_eq!(
            tags(Outcome::Cancelled("banned")),
            expect(&["status=cancelled", "generation=2", "reason=banned"])
        );
    }

    #[test]
    fn nip_oa_owner_credential_bounds_scheduled_time_and_matches_stored_owner() {
        let owner = Keys::generate();
        let other_owner = Keys::generate();
        let agent = Keys::generate();
        let channel = uuid::Uuid::new_v4().to_string();

        let expired_admitting = buzz_sdk::nip_oa::compute_auth_tag(
            &owner,
            &agent.public_key(),
            &format!("created_at<{T}"),
        )
        .expect("auth tag");
        let valid_admitting = buzz_sdk::nip_oa::compute_auth_tag(
            &owner,
            &agent.public_key(),
            &format!("created_at<{}", T + 1),
        )
        .expect("auth tag");
        let wrong_owner_tag =
            buzz_sdk::nip_oa::compute_auth_tag(&other_owner, &agent.public_key(), "")
                .expect("auth tag");

        // 1. Omitted inner `auth` tag still fails when admitting NIP-OA credential expires at T.
        let plain_msg = event(&agent, 9, T, &[&["h", &channel]], "hello");
        assert!(verify_scheduled_message_owner(
            &plain_msg,
            Some(owner.public_key()),
            Some(&expired_admitting),
            T as u64,
        )
        .is_err());
        assert!(verify_scheduled_message_owner(
            &plain_msg,
            Some(owner.public_key()),
            Some(&valid_admitting),
            T as u64,
        )
        .is_ok());

        // 2. Inner message `auth` tag with expired `created_at` fails even without admitting tag.
        let expired_fields: Vec<String> = serde_json::from_str(&expired_admitting).unwrap();
        let expired_refs: Vec<&str> = expired_fields.iter().map(String::as_str).collect();
        let msg_expired = event(&agent, 9, T, &[&["h", &channel], &expired_refs], "hello");
        assert!(verify_scheduled_message_owner(
            &msg_expired,
            Some(owner.public_key()),
            None,
            T as u64,
        )
        .is_err());

        // 3. Inner message `auth` tag naming wrong owner (or with no stored owner) fails closed.
        let wrong_fields: Vec<String> = serde_json::from_str(&wrong_owner_tag).unwrap();
        let wrong_refs: Vec<&str> = wrong_fields.iter().map(String::as_str).collect();
        let msg_wrong = event(&agent, 9, T, &[&["h", &channel], &wrong_refs], "hello");
        assert!(verify_scheduled_message_owner(
            &msg_wrong,
            Some(owner.public_key()),
            None,
            T as u64,
        )
        .is_err());
        assert!(verify_scheduled_message_owner(&msg_wrong, None, None, T as u64).is_err());

        // 4. Inner message `auth` tag restricted to another kind (e.g. kind=22242 or kind=1)
        // MUST be rejected on a kind:9 scheduled message, whereas kind=9 succeeds.
        for wrong_kind in [
            "kind=22242",
            "kind=1",
            &format!("kind=1&created_at<{}", T + 60),
        ] {
            let tag = buzz_sdk::nip_oa::compute_auth_tag(&owner, &agent.public_key(), wrong_kind)
                .expect("auth tag");
            let fields: Vec<String> = serde_json::from_str(&tag).unwrap();
            let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
            let msg = event(&agent, 9, T, &[&["h", &channel], &refs], "hello");
            assert!(
                verify_scheduled_message_owner(&msg, Some(owner.public_key()), None, T as u64)
                    .is_err(),
                "expected inner kind:9 with {wrong_kind} to be rejected"
            );
        }
        let kind9_tag = buzz_sdk::nip_oa::compute_auth_tag(
            &owner,
            &agent.public_key(),
            &format!("kind=9&created_at<{}", T + 60),
        )
        .expect("auth tag");
        let kind9_fields: Vec<String> = serde_json::from_str(&kind9_tag).unwrap();
        let kind9_refs: Vec<&str> = kind9_fields.iter().map(String::as_str).collect();
        let msg_kind9 = event(&agent, 9, T, &[&["h", &channel], &kind9_refs], "hello");
        assert!(verify_scheduled_message_owner(
            &msg_kind9,
            Some(owner.public_key()),
            None,
            T as u64,
        )
        .is_ok());

        // 5. Inner message `auth` tag naming stored owner and valid at T succeeds.
        let valid_fields: Vec<String> = serde_json::from_str(&valid_admitting).unwrap();
        let valid_refs: Vec<&str> = valid_fields.iter().map(String::as_str).collect();
        let msg_valid = event(&agent, 9, T, &[&["h", &channel], &valid_refs], "hello");
        assert!(verify_scheduled_message_owner(
            &msg_valid,
            Some(owner.public_key()),
            Some(&valid_admitting),
            T as u64,
        )
        .is_ok());
    }
}
