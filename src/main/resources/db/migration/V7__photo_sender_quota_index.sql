-- The recipient-leading mailbox index covers incoming transfers. The per-account
-- quota also aggregates outgoing live ciphertext across every recipient.
CREATE INDEX photo_sender_quota_idx ON photo_transfer (sender_id, state);
