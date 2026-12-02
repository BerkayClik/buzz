-- NIP-FI disconnect records for deferred actions, keyed by issuer and not
-- owned by a community: one disconnect covers every community of its issuer.
-- Multiple scoped records (distinct `revoke_through` / `recorded_at` / `until`)
-- may coexist for one `(issuer, target_pubkey)` until pruned past
-- `retain_until_secs = max(recorded_at, until) + max_connection_lifetime + max_deferred_horizon`.
CREATE TABLE nip_fi_disconnects (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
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
