CREATE TABLE account (
    uuid VARCHAR(255) PRIMARY KEY,
    username VARCHAR(255) NOT NULL UNIQUE,
    status SMALLINT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE TABLE keys (
    uuid VARCHAR(255) PRIMARY KEY,
    identity_key VARCHAR(255) NOT NULL UNIQUE,
    prekey VARCHAR(255) NOT NULL,
    prekey_signature VARCHAR(255) NOT NULL,
    kemkey VARCHAR(255) NOT NULL,
    kemkey_signature VARCHAR(255) NOT NULL
);

CREATE TABLE onetimes (
    id VARCHAR(255) PRIMARY KEY,
    uuid VARCHAR(255) NOT NULL,
    onetimecurve VARCHAR(255) NOT NULL,
    onetimekem VARCHAR(255) NOT NULL,
    kem_signature VARCHAR(255) NOT NULL
);

CREATE TABLE messages (
    id VARCHAR(255) PRIMARY KEY,
    sender VARCHAR(255) NOT NULL,
    recipient VARCHAR(255) NOT NULL,
    data VARCHAR(255) NOT NULL,
    timestamp TIMESTAMP(6) NOT NULL
);
