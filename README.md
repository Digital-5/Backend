# Digital5 Backend

Clients use this Spring Boot API to register accounts, exchange prekey bundles
and relay encrypted messages. Account approval is not implemented.

## Test and run locally

With JDK 21, run `sh mvnw verify` (Windows: `.\mvnw.cmd verify`). Spring tests use
in-memory H2 by default and disposable PostgreSQL 17 in CI. Migration tests use H2.
To include the optional client interoperability test, put Node.js on `PATH` and
set `SIGNAL_LIB_DIR` to a client library checkout containing `scripts/test-backend.mjs`.

For a fresh database, use Docker Compose v2 with `--wait` and set `DB_USER` and
`DB_PASSWORD` in the environment. [Upgrade existing data](#upgrade-an-existing-database) first.

```sh
docker compose build app
docker compose up --detach --no-build --wait --wait-timeout 180 app
curl -fsS http://127.0.0.1:8080/api/v1/actuator/health/readiness
```

Readiness returns HTTP 200 when the app is ready and the database is reachable.
Compose supplies `DB_URL` and stores PostgreSQL 17 data in `db_data`. Without
Compose, also set `DB_URL` to a PostgreSQL JDBC URL and run `sh mvnw spring-boot:run`.

## Account API

All paths below use the `/api/v1` prefix. Send JSON request bodies and use
`Accept: text/plain` for unquoted account responses.

- `POST /account/register` (public) takes `username` (4 to 30 alphanumeric characters)
  and signed key material. It returns the account UUID.
- `GET /account/status` returns the caller's numeric status (initially `0`, unverified).
- `POST /account/add_onetimes` stores legacy one-time keys and returns the record UUID.

For all account and relay calls except registration, send
`Authorization: Bearer <token>`. Sign the ASCII
`base64url(header).base64url(payload)` with the account's XEdDSA identity and
append `.` plus the hex signature. Use `alg=XEdDSA`, `typ=JWT`, `sub` (account
UUID), `iat` and `exp` (epoch seconds). Relative to server time, `iat` may be
at most 60 seconds ahead and `exp` must be within the next 24 hours.

For legacy registration and `/account/add_onetimes`, send keys and signatures
as hex: 64 characters for `identityKey`, `preKey` and
`oneTimeCurveKey`, 3136 for `kemKey` and `oneTimeKemKey`, 128 per signature.
For `preKeySignature`, `keyKemSignature` and `oneTimeKemSignature`, sign the
**decoded bytes** of `preKey`, `kemKey` and `oneTimeKemKey`, respectively, not the hex text.

## Protocol relay

For protocol registration, send `username` alongside the
[`KeyUpload` fields](src/main/java/com/digital5/data/models/ProtocolWire.java)
to `POST /account/register`: `identityKey`, `signedPreKey`, `kemPreKey` with
`lastResort: true` and optional one-time prekeys. Use canonical standard Base64
with required padding for protocol keys, signatures and envelope `content`.
For signed prekeys, sign the decoded bytes including the type prefix (`0x05`
for EC, `0x0A` for KEM). JWT encoding stays the same.

Only device `1` is supported. The JWT binds the sender and inbox to the caller.

- `PUT /keys` publishes or rotates prekeys without changing the account identity.
  Use it to enable messaging for a legacy account.
- `POST /keys/one-time` replenishes one-time prekeys. `GET /keys/count` returns
  the caller's remaining EC and KEM counts.
- `GET /keys/{userId}/{deviceId}/bundle` returns the device's bundle, consuming
  one EC and one KEM one-time prekey when available. If no one-time KEM key
  remains, the bundle uses the last-resort key.
- `POST /messages` queues an `INITIAL` or `RATCHET` envelope for `recipientUserId`
  and `recipientDeviceId`. Its `content` encodes version 1 protocol JSON in UTF-8.
- `GET /messages` returns up to 50 pending envelopes for the caller.
  `DELETE /messages/{id}` acknowledges and removes one from that inbox.

The legacy `POST /messages/send` and `POST /messages/get` still return HTTP 501.

### Private photo transfers

The normal inbox carries the encrypted **description** of a photo, not the image. Do not remove an `INITIAL` or `RATCHET` envelope because its associated photo expired. It can still establish or advance a recipient's session. The photo queue holds only client-encrypted bytes, with a separate transfer ID and receipt. All routes require the same bearer authentication as the inbox; do not log bodies or receipt proofs.

| Request | Purpose |
| --- | --- |
| `PUT /photos/capability` | Advertise that this installation understands photo messages. |
| `PUT /photos/{transferId}?recipient={userId}` | Upload `application/octet-stream` ciphertext with `X-Receipt-Hash` (lowercase hex SHA-256 of the 32 raw receipt-proof bytes). A successful response gives the transfer state and `expiresAt` in epoch milliseconds. |
| `GET /photos/{transferId}` | Fetch the bytes as the intended recipient. Fetch does not acknowledge delivery. |
| `PUT /photos/{transferId}/receipt` | Recipient submits `{"receipt":"<hex proof>"}` only after verifying and saving the picture. |
| `GET /photos/{transferId}/status` | Sender checks `QUEUED`, `DELIVERED` or `EXPIRED` and verifies any delivery proof. |

The maximum encrypted body is 2 MiB including encryption overhead. Pending ciphertext across the service is capped at **100 GiB** (107,374,182,400 bytes). Reject new work at capacity rather than evicting accepted transfers. The quota is not a filesystem size guarantee: provision separate headroom for indexes, database overhead, WAL and backups. Pictures expire **14 days from first acceptance**; repeating an upload is not a TTL extension. Acknowledgment or expiry releases the live payload, not copies in historical backups. Define backup retention separately and use HTTPS, including at the reverse proxy.

Each account shares **10 GiB** (10,737,418,240 bytes) across all its pending incoming and outgoing pictures. A self-send counts once. Each transfer also counts only once toward the server-wide cap. The server measures actual encrypted bytes, not a size claimed by the client. `photo.queue.user-bytes` can lower the per-account ceiling but cannot raise it. The separate incoming mailbox and sender-to-recipient limits still apply. Exceeding an account or mailbox allowance returns HTTP 429; exhausting the shared server capacity returns 507. Neither evicts an existing picture. Download alone does not free capacity; verified receipt or expiry does. This is a server queue limit, not a cap on local chat history.

A retry after expiry is a new transfer for the same logical chat message. It does not rewind a ratchet or reuse a photo key/nonce. A missing receipt means *delivery unconfirmed*, not proof that the recipient never saved the picture.

## Upgrade an existing database

At startup, Flyway applies [the versioned migrations](src/main/resources/db/migration) to an
empty database. V2 widens both KEM columns. V3 adds account bundle counters and
creates the protocol tables. Hibernate then validates the schema. Flyway does not
automatically baseline a nonempty schema without migration history.

**Freeze writes, back up the database and verify an isolated restore before
stopping or replacing the old app.** A `create-drop` build can erase data on
shutdown. Never connect the old image to the restored database.

- **Valid Flyway history:** the new app automatically applies only pending
  migrations on startup. Do not baseline a managed database.
- **No history, exact V1 schema only:** compare all tables, columns, types and
  constraints on the restore with [V1](src/main/resources/db/migration/V1__initial_schema.sql).
  Only if they match exactly, point the Flyway CLI's `FLYWAY_URL`, `FLYWAY_USER`
  and `FLYWAY_PASSWORD` at the isolated copy and run `flyway -baselineVersion=1 baseline`
  there. Keep automatic baselining off.
- **Any mismatch: stop.** An unmanaged Hibernate `ddl-auto=update` schema with
  protocol tables or data is **not V1**. Do not guess a baseline. Reconcile the
  schema and test the upgrade on an isolated copy. Preserve all data, including
  accounts, keys, pending envelopes, bundle counters, consumed key IDs, row IDs
  and sequence positions.

Start the new app on the managed or V1-baselined copy. Verify migration history
through V6 (including the photo queue and its account-quota indexes), row counts, readiness and a real client-signed `GET /account/status`
before routing traffic. For rollback, use a schema-compatible app and, if
needed, restore the verified backup to a separate database.

## Production

[CI](.github/workflows/maven.yml) verifies the backend against disposable PostgreSQL.
It has no deployment step. Re-running CI does not roll out the app or migrate a production database.

**Before merging, pushing or dispatching this upgrade on `main` with existing
data**, [back up and migrate an isolated restore](#upgrade-an-existing-database).
Confirm Compose will use the verified copy. Do not deploy against an unreconciled schema.

For a separately managed deployment, verify readiness before switching traffic.
Keep PostgreSQL private. Terminate HTTPS at a
reverse proxy on the host, forwarding `/api/v1` unchanged to the loopback
binding. Keep the readiness endpoint internal.
