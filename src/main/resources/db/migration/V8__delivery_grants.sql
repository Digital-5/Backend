-- Incremented only by the transaction that commits an identity replacement.
ALTER TABLE account ADD COLUMN identity_generation BIGINT DEFAULT 0 NOT NULL;

-- A row is a current, one-way permission. Revocation retains no history.
CREATE TABLE delivery_grant (
    recipient_id VARCHAR(36) NOT NULL REFERENCES account(uuid) ON DELETE CASCADE,
    sender_id VARCHAR(36) NOT NULL REFERENCES account(uuid) ON DELETE CASCADE,
    PRIMARY KEY (recipient_id, sender_id)
);
