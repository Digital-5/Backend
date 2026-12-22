-- No foreign key to the queue: ACK removes the only stored copy of content.
CREATE TABLE text_retry_receipt (
    envelope_id BIGINT PRIMARY KEY,
    sender_id VARCHAR(255) NOT NULL,
    send_key UUID NOT NULL,
    request_digest VARCHAR(64) NOT NULL,
    sender_username VARCHAR(255) NOT NULL,
    expires_at BIGINT NOT NULL,
    purge_after BIGINT NOT NULL CHECK (purge_after >= expires_at),
    UNIQUE (sender_id, send_key)
);
CREATE INDEX text_retry_purge_idx ON text_retry_receipt (purge_after, envelope_id);
