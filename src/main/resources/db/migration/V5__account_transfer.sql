-- One pending transfer of an account to a new phone. While a row is unexpired the
-- account is locked: nobody can send to it, it cannot send, and its prekeys are not handed out.
CREATE TABLE account_transfer (
    user_id VARCHAR(255) PRIMARY KEY,
    transfer_id VARCHAR(36) NOT NULL UNIQUE,
    nonce VARCHAR(44) NOT NULL,
    -- Set once the old phone has approved the new phone's identity key.
    new_identity_key VARCHAR(44) UNIQUE,
    expires_at BIGINT NOT NULL
);
