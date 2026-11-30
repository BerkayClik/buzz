-- NIP-SL scheduled sends and NIP-FI deferred-action disconnect records.
-- Additive: the relay deployed before this migration lists scheduled_sends as
-- a pending tenant table and reads neither table.
SET LOCAL lock_timeout = '5s';

-- One row per schedule address. Every writer goes through community
-- admission, and every state change is a conditional update of one row.
-- `slot` numbers an author's pending schedules, so the unique index is the
-- pending quota. `channel_tag` is a keyed hash of the channel: the table names
-- no channel. A process that takes up a due schedule holds it until
-- `claimed_until`, and the others leave it alone until then.
-- Under NIP-FI, `issuer`, `iat_secs` and `iat_nanos` record the admitting
-- assertion so a disconnect command can match on them atomically across all
-- communities.
CREATE TABLE scheduled_sends (
    community_id UUID NOT NULL,
    author BYTEA NOT NULL CHECK (length(author) = 32),
    schedule_id TEXT NOT NULL CHECK (octet_length(schedule_id) = 32),
    generation BIGINT NOT NULL CHECK (generation > 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'sent', 'failed', 'missed', 'cancelled', 'author_cancelled')),
    reason TEXT,
    not_before BIGINT NOT NULL,
    claimed_until BIGINT,
    instruction_id BYTEA NOT NULL CHECK (length(instruction_id) = 32),
    instruction_created_at BIGINT NOT NULL,
    instruction_stored BOOLEAN NOT NULL,
    channel_tag BYTEA CHECK (channel_tag IS NULL OR length(channel_tag) = 32),
    issuer TEXT,
    iat_secs BIGINT,
    iat_nanos INTEGER CHECK (iat_nanos IS NULL OR (iat_nanos >= 0 AND iat_nanos < 1000000000)),
    owner BYTEA CHECK (owner IS NULL OR length(owner) = 32),
    slot INTEGER CHECK (slot IS NULL OR slot > 0),
    message_id BYTEA CHECK (message_id IS NULL OR length(message_id) = 32),
    ended_at BIGINT,
    status_id BYTEA CHECK (status_id IS NULL OR length(status_id) = 32),
    status_created_at BIGINT,
    PRIMARY KEY (community_id, author, schedule_id),
    -- Written with IS NULL: pgschema drops a table CHECK that contains IS NOT NULL.
    CONSTRAINT scheduled_sends_pending_has_slot CHECK ((state <> 'pending') = (slot IS NULL)),
    CONSTRAINT scheduled_sends_pending_not_ended CHECK ((state = 'pending') = (ended_at IS NULL)),
    CONSTRAINT scheduled_sends_issuer_has_iat CHECK ((issuer IS NULL) = (iat_secs IS NULL)),
    CONSTRAINT scheduled_sends_iat_complete CHECK ((iat_secs IS NULL) = (iat_nanos IS NULL))
);
CREATE UNIQUE INDEX idx_scheduled_sends_slot ON scheduled_sends (community_id, author, slot);
CREATE INDEX idx_scheduled_sends_work ON scheduled_sends (state, status_id, not_before);
CREATE INDEX idx_scheduled_sends_ended ON scheduled_sends (ended_at);
CREATE INDEX idx_scheduled_sends_channel ON scheduled_sends (community_id, channel_tag);
CREATE INDEX idx_scheduled_sends_author ON scheduled_sends (author, community_id);
CREATE INDEX idx_scheduled_sends_owner ON scheduled_sends (owner, community_id);
CREATE INDEX idx_scheduled_sends_issuer_author ON scheduled_sends (issuer, author);
CREATE INDEX idx_scheduled_sends_issuer_owner ON scheduled_sends (issuer, owner);

-- NIP-FI disconnect records for deferred actions, keyed by issuer and not
-- owned by a community: one disconnect covers every community of its issuer.
-- Multiple scoped records (distinct `revoke_through` / `recorded_at` / `until`)
-- may coexist for one `(issuer, target_pubkey)` until pruned past
-- `retain_until_secs = max(recorded_at, until) + max_connection_lifetime`.
CREATE TABLE nip_fi_disconnects (
    id BIGSERIAL PRIMARY KEY,
    issuer TEXT NOT NULL,
    target_pubkey BYTEA NOT NULL CHECK (length(target_pubkey) = 32),
    revoke_through BIGINT,
    recorded_at_secs BIGINT NOT NULL,
    recorded_at_nanos INTEGER NOT NULL CHECK (recorded_at_nanos >= 0 AND recorded_at_nanos < 1000000000),
    until_secs BIGINT NOT NULL,
    until_nanos INTEGER NOT NULL CHECK (until_nanos >= 0 AND until_nanos < 1000000000),
    retain_until_secs BIGINT NOT NULL
);
CREATE INDEX idx_nip_fi_disconnects_lookup ON nip_fi_disconnects (issuer, target_pubkey, retain_until_secs);
CREATE INDEX idx_nip_fi_disconnects_issuer ON nip_fi_disconnects (issuer, retain_until_secs);

INSERT INTO _operator_global_tables (table_name, reason) VALUES
    ('nip_fi_disconnects', 'NIP-FI disconnect records are keyed by issuer and span communities');
