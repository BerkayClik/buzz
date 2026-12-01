//! Cross-pod wake nudges for the NIP-SL scheduled-send release leader.
//!
//! One relay replica holds the `SessionLeader` advisory lock and sleeps until
//! the earliest due schedule or a bounded backstop interval. When another pod
//! accepts a near-term `kind:30360` instruction or cancels pending schedules
//! (ban, channel deletion, NIP-FI disconnect), it publishes a [`ScheduledSendWake`]
//! hint on [`SCHEDULED_SEND_WAKE_CHANNEL`] so the leader pulls its sleep
//! deadline forward immediately instead of waiting for the backstop.
//!
//! This channel carries a pure latency hint — never schedule payloads. The
//! database remains the single source of truth, so dropped or duplicated nudges
//! never cause missed or duplicate sends.

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::keepalive::Keepalive;

/// Global Redis pub/sub channel for scheduled-send release leader wake nudges.
///
/// Global (not community-scoped) because the release leader schedules across
/// every active community in the database.
pub const SCHEDULED_SEND_WAKE_CHANNEL: &str = "buzz:scheduled-send:wake";

/// Hint telling the scheduled-send release leader that work is actionable at or
/// before `wake_at` (Unix seconds).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduledSendWake {
    /// Earliest Unix timestamp (seconds) when work is actionable (`0` means now).
    pub wake_at: i64,
}

/// Encode a [`ScheduledSendWake`] message to JSON for Redis `PUBLISH`.
pub fn encode_scheduled_send_wake(wake: ScheduledSendWake) -> Result<String, serde_json::Error> {
    serde_json::to_string(&wake)
}

/// Decode a [`ScheduledSendWake`] message received from Redis pub/sub.
pub fn decode_scheduled_send_wake(payload: &str) -> Result<ScheduledSendWake, serde_json::Error> {
    serde_json::from_str(payload)
}

/// Initial reconnect backoff (1 second).
const BACKOFF_INITIAL_SECS: u64 = 1;
/// Maximum reconnect backoff (30 seconds).
const BACKOFF_MAX_SECS: u64 = 30;

/// Subscribes to [`SCHEDULED_SEND_WAKE_CHANNEL`] and forwards wake hints to
/// `broadcast_tx`, reconnecting with exponential backoff on disconnect. Never
/// returns.
pub async fn run_scheduled_send_wake_subscriber(
    redis_url: String,
    broadcast_tx: broadcast::Sender<ScheduledSendWake>,
) {
    let mut backoff_secs = BACKOFF_INITIAL_SECS;

    loop {
        match connect_and_subscribe(&redis_url, &broadcast_tx, Keepalive::DEFAULT).await {
            Ok(()) => {
                backoff_secs = BACKOFF_INITIAL_SECS;
                tracing::warn!(
                    "Redis scheduled-send wake stream ended (clean disconnect) — reconnecting in {backoff_secs}s"
                );
            }
            Err(e) => {
                tracing::error!(
                    "Redis scheduled-send wake error: {e} — reconnecting in {backoff_secs}s"
                );
            }
        }

        tokio::time::sleep(tokio::time::Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(BACKOFF_MAX_SECS);
    }
}

async fn connect_and_subscribe(
    redis_url: &str,
    broadcast_tx: &broadcast::Sender<ScheduledSendWake>,
    keepalive: Keepalive,
) -> Result<(), redis::RedisError> {
    let (mut sink, mut stream) = keepalive.connect(redis_url).await?;
    keepalive
        .bounded(sink.subscribe(SCHEDULED_SEND_WAKE_CHANNEL))
        .await?;

    tracing::info!(
        "Redis scheduled-send wake subscriber connected — listening on {SCHEDULED_SEND_WAKE_CHANNEL}"
    );

    let heartbeat = keepalive.heartbeat(sink);
    tokio::pin!(heartbeat);
    loop {
        let msg = tokio::select! {
            msg = stream.next() => match msg {
                Some(msg) => msg,
                None => return Ok(()),
            },
            err = &mut heartbeat => return Err(err),
        };
        let payload: String = match msg.get_payload() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("Failed to get scheduled-send wake payload: {e}");
                continue;
            }
        };
        let wake = match decode_scheduled_send_wake(&payload) {
            Ok(w) => w,
            Err(e) => {
                tracing::warn!("Failed to deserialize scheduled-send wake message: {e}");
                continue;
            }
        };
        if broadcast_tx.send(wake).is_err() {
            tracing::trace!("No scheduled-send wake receivers — message dropped");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::*;
    use crate::keepalive::fake_redis::{message, FakeRedis, FAST};

    const BOUND: Duration = Duration::from_secs(2);

    #[test]
    fn wake_serde_round_trips() {
        let wake = ScheduledSendWake {
            wake_at: 1_900_000_042,
        };
        let json = encode_scheduled_send_wake(wake).expect("encode");
        assert_eq!(json, r#"{"wake_at":1900000042}"#);
        assert_eq!(decode_scheduled_send_wake(&json).expect("decode"), wake);
    }

    #[test]
    fn malformed_wake_payload_is_rejected() {
        assert!(decode_scheduled_send_wake(r#"{"wake_at":"soon"}"#).is_err());
    }

    #[tokio::test]
    async fn subscriber_forwards_wake_and_drops_stalled_connection() {
        let fake = FakeRedis::start().await;
        fake.hold_pong.store(true, Ordering::SeqCst);
        let (tx, mut rx) = broadcast::channel(8);
        let sub = connect_and_subscribe(&fake.url, &tx, FAST);
        tokio::pin!(sub);

        tokio::select! {
            () = fake.pinged.notified() => {}
            r = &mut sub => panic!("subscriber returned before its first PING: {r:?}"),
        }

        let wake = ScheduledSendWake {
            wake_at: 1_900_000_123,
        };
        let payload = encode_scheduled_send_wake(wake).expect("encode");
        fake.push
            .send(message(SCHEDULED_SEND_WAKE_CHANNEL, &payload))
            .expect("push");

        tokio::select! {
            got = rx.recv() => assert_eq!(got.expect("wake"), wake),
            r = &mut sub => panic!("PING pending blocked wake delivery: {r:?}"),
        }

        let err = tokio::time::timeout(BOUND, &mut sub)
            .await
            .expect("withheld PONG must end the connection")
            .unwrap_err();
        assert_eq!(err.kind(), redis::ErrorKind::Io);
        tokio::time::timeout(BOUND, fake.closed.notified())
            .await
            .expect("old socket must be closed");
    }
}
