-- A UUID survives migration to a new phone; authorization to old photos does not.
ALTER TABLE account ADD COLUMN photo_generation BIGINT DEFAULT 0 NOT NULL;
ALTER TABLE protocol_device ADD COLUMN photo_enabled BOOLEAN DEFAULT FALSE NOT NULL;

-- Never delete or recycle transfer IDs. Terminal rows have metadata but no ciphertext.
CREATE TABLE photo_transfer (
    transfer_id UUID PRIMARY KEY,
    sender_id VARCHAR(255) NOT NULL,
    recipient_id VARCHAR(255) NOT NULL,
    sender_generation BIGINT NOT NULL,
    recipient_generation BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    receipt_hash VARCHAR(64) NOT NULL,
    ciphertext_hash VARCHAR(64) NOT NULL,
    state VARCHAR(9) NOT NULL,
    receipt VARCHAR(64),
    ciphertext BYTEA,
    CHECK ((state = 'QUEUED' AND receipt IS NULL AND ciphertext IS NOT NULL
                AND OCTET_LENGTH(ciphertext) BETWEEN 1 AND 2097152)
        OR (state = 'EXPIRED' AND receipt IS NULL AND ciphertext IS NULL)
        OR (state = 'DELIVERED' AND receipt IS NOT NULL AND ciphertext IS NULL))
);

CREATE INDEX photo_expiry_idx ON photo_transfer (state, expires_at);
CREATE INDEX photo_mailbox_idx ON photo_transfer (recipient_id, state, sender_id);

-- Take any needed account locks (UUID order) before this byte-accounting lock.
CREATE TABLE photo_queue_usage (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    pending_bytes BIGINT NOT NULL CHECK (pending_bytes BETWEEN 0 AND 107374182400)
);
INSERT INTO photo_queue_usage (id, pending_bytes) VALUES (1, 0);
