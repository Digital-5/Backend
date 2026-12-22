ALTER TABLE account ADD COLUMN suspended BOOLEAN DEFAULT FALSE NOT NULL;
ALTER TABLE account ADD COLUMN legacy_pending BOOLEAN DEFAULT FALSE NOT NULL;
UPDATE account SET legacy_pending = TRUE WHERE status = 0;

-- Classify the installation once, not on each restart or when an account disappears.
CREATE TABLE admission_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cutover_at BIGINT NOT NULL,
    grace_until BIGINT NOT NULL,
    bootstrap_sealed BOOLEAN NOT NULL,
    bootstrap_digest VARCHAR(64),
    bootstrap_expires_at BIGINT,
    CHECK ((bootstrap_digest IS NULL AND bootstrap_expires_at IS NULL)
        OR (NOT bootstrap_sealed AND bootstrap_digest IS NOT NULL AND bootstrap_expires_at IS NOT NULL))
);
INSERT INTO admission_state (id, cutover_at, grace_until, bootstrap_sealed)
SELECT 1, cutover, CASE WHEN upgrading THEN cutover + 604800000 ELSE 0 END, upgrading
FROM (SELECT CAST(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) * 1000 AS BIGINT) AS cutover,
             EXISTS (SELECT 1 FROM account) AS upgrading) AS installation;

CREATE TABLE member_invite (
    code_digest VARCHAR(64) PRIMARY KEY,
    revocation_digest VARCHAR(64) NOT NULL UNIQUE,
    expires_at BIGINT NOT NULL
);
CREATE INDEX member_invite_expiry_idx ON member_invite (expires_at);

CREATE TABLE invite_rate_limit (
    bucket VARCHAR(64) PRIMARY KEY,
    expires_at BIGINT NOT NULL,
    attempts INTEGER NOT NULL
);
CREATE INDEX invite_rate_limit_expiry_idx ON invite_rate_limit (expires_at);

-- An attempt can be recovered without retaining a link to the consumed invitation.
CREATE TABLE registration_receipt (
    registration_id UUID PRIMARY KEY,
    request_fingerprint VARCHAR(64) NOT NULL,
    account_id VARCHAR(255) NOT NULL UNIQUE
);
