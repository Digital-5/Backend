-- Mailbox policy is account-scoped, unlike install-scoped photo capability.
-- Do not infer opt-in or any V8 grant from message history.
ALTER TABLE account ADD COLUMN protected_inbox BOOLEAN NOT NULL DEFAULT FALSE;
-- At most one persistent budget per account, even if every request has already been declined.
ALTER TABLE account ADD COLUMN request_window_end BIGINT NOT NULL DEFAULT 0;
ALTER TABLE account ADD COLUMN request_count INTEGER NOT NULL DEFAULT 0;

-- A block is negative policy, not an alternate grant. Only delivery_grant admits protected traffic.
CREATE TABLE delivery_request (
    recipient_id VARCHAR(36) NOT NULL REFERENCES account(uuid) ON DELETE CASCADE,
    sender_id VARCHAR(36) NOT NULL REFERENCES account(uuid) ON DELETE CASCADE,
    blocked BOOLEAN NOT NULL,
    PRIMARY KEY (recipient_id, sender_id)
);
CREATE INDEX delivery_request_sender_idx ON delivery_request(sender_id);
CREATE INDEX delivery_grant_sender_idx ON delivery_grant(sender_id);
