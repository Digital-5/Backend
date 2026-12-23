-- Keep large, opaque bytes out of ordinary transfer checks. The parent is single-use.
CREATE TABLE account_transfer_history (
    transfer_id VARCHAR(36) PRIMARY KEY REFERENCES account_transfer (transfer_id) ON DELETE CASCADE,
    receipt_hash VARCHAR(64) NOT NULL CHECK (CHAR_LENGTH(receipt_hash) = 64),
    ciphertext BYTEA NOT NULL CHECK (OCTET_LENGTH(ciphertext) BETWEEN 73 AND 8388680)
);
CREATE INDEX account_transfer_expiry_idx ON account_transfer (expires_at);

-- Only written in the transaction that replaces the identity. No link back to the account.
CREATE TABLE account_transfer_receipt (
    transfer_id VARCHAR(36) PRIMARY KEY,
    receipt VARCHAR(64) NOT NULL CHECK (CHAR_LENGTH(receipt) = 64),
    expires_at BIGINT NOT NULL
);
CREATE INDEX account_transfer_receipt_expiry_idx ON account_transfer_receipt (expires_at);
