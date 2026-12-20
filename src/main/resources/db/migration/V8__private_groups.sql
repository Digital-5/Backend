CREATE TABLE profile_key_commitment (
    user_id VARCHAR(255) NOT NULL,
    version VARCHAR(64) NOT NULL,
    commitment BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, version)
);

CREATE TABLE private_group (
    group_id VARCHAR(64) PRIMARY KEY,
    public_params BYTEA NOT NULL,
    revision BIGINT NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL
);

CREATE TABLE private_group_member (
    group_id VARCHAR(64) NOT NULL REFERENCES private_group(group_id) ON DELETE CASCADE,
    uid_ciphertext BYTEA NOT NULL,
    profile_key_ciphertext BYTEA,
    role VARCHAR(16) NOT NULL CHECK (role IN ('ADMIN', 'MEMBER')),
    PRIMARY KEY (group_id, uid_ciphertext)
);
