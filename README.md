# Digital5 Backend

Digital5 clients use this Spring Boot API to register by invitation, exchange
prekey bundles and relay encrypted messages. The first member has the same
rights as every other verified member. There is no approval queue or referral tree.

## Test and run locally

With JDK 21, run `sh mvnw verify` (Windows: `.\mvnw.cmd verify`). Spring tests use
in-memory H2 by default and disposable PostgreSQL 17 in CI.
To include the optional client interoperability test, put Node.js on `PATH` and
set `SIGNAL_LIB_DIR` to a built client library checkout containing `dist/index.js`.
See [the staged photo client test](scripts/photo-http.md) for the additional photo codec.
CI also enables native bootstrap, migration and photo restart/locking tests.
To run those locally, set `D5_PHOTO_PG_BIN`
to a PostgreSQL bin directory containing `initdb` and `pg_ctl` and run as a non-root user.
Those tests start their own private clusters, never an existing service.

For a fresh database, use Docker Compose v2 with `--wait`. Set `DB_USER`,
`DB_PASSWORD` and `D5_APP_SIGNUP_URL` in the environment. The URL must be the
public HTTPS **app signup page**, not the API, with no credentials, query or
fragment. [Upgrade existing data](#upgrade-an-existing-database) first.

```sh
docker compose build app
docker compose up --detach --no-build --wait --wait-timeout 180 app
curl -fsS http://127.0.0.1:8080/api/v1/actuator/health/readiness
```

Readiness returns HTTP 200 when the app is ready and the database is reachable,
even if first signup is still pending.
Compose supplies `DB_URL` and stores PostgreSQL 17 data in `db_data`. Without
Compose, also set `DB_URL` to a PostgreSQL JDBC URL and run `sh mvnw spring-boot:run`.

### First signup

On a fresh database an interactive start can offer setup. Detached startup
leaves registration closed and logs instructions, **not a code**. From a
private, unrecorded local Java 21 terminal, use the running container:

```sh
docker compose exec app java -jar app.jar --setup
```

Outside Compose, run `java -jar target/Backend-0.0.1-SNAPSHOT.jar --setup`
with the same configuration as the running server. Do not pipe, record or
redirect the session. Confirm with `PRIVATE` only if the terminal is safe.
The console shows the public signup URL, a **separate one-time code** and its
UTC expiry once. Open the URL in a compatible app and enter the code within
15 minutes. Opening the URL alone grants nothing.

Only a digest and expiry are stored. If the display is lost, wait for expiry
and rerun `--setup`. An active code cannot be printed again or renewed, and
restarting never replaces it. Failed registration does not spend the code.
First successful registration permanently closes setup, even if that account
is later suspended or removed.

## Account API

All paths below use the `/api/v1` prefix. Send JSON request bodies and use
`Accept: text/plain` for unquoted account responses.

- `POST /account/register` needs no bearer token. Send `username` (4 to 30 ASCII
  letters or digits), signed key material, `inviteCode` and a random UUID v4
  `registrationId`. Success returns `200` and the verified account's UUID.
- `GET /account/status` returns `0` pending, `1` verified, `2` deleted or `3`
  suspended. `GET /account/access` returns `status`, `canUseApp`, `canClaimInvite`,
  `canInvite` and `mode` (`GRACE` or `ENFORCED`). Both require a signature and
  remain available to restricted accounts. Do not cache these decisions.
- `POST /account/claim-invite` takes `{inviteCode}` from an eligible signed-in
  pending account. Success (`204`) preserves its UUID and keys. After a lost
  response check access before retrying. Phone transfers need no new invite.
- `POST /account/invites` returns `{inviteUrl, expiresAt, revocationSecret}` once.
  Share only the private link (`#invite=<code>`). It is single-use and expires
  in seven days; `expiresAt` is in epoch milliseconds.
- `POST /account/invites/revoke` takes `{revocationSecret}`. It cancels an unused
  invitation and returns `204` even if the invitation no longer exists.
- `POST /account/add_onetimes` stores legacy one-time keys and returns the record UUID.

Save the registration attempt and keys securely **before** submitting. Retry the
same request after a timeout to recover the UUID without spending another code.
Reusing the ID with different account data returns `409 REGISTRATION_CONFLICT`;
an invalid ID returns `400 REGISTRATION_ID_INVALID`. A missing, expired, revoked,
invalid or spent code on a new attempt returns `400 INVITE_INVALID`.

Only active verified members can issue or revoke invites. Keep the separate
cancellation secret private. There is no issuer or recipient on the invitation,
no list and no redemption report. A sharing channel can still identify people.
Keep codes, links, cancellation secrets and request/response bodies out of logs.
Issuance is limited to 10 per member per hour; registration and claim attempts
share 60 per minute per connection address (`429 INVITE_RATE_LIMITED`). Clients
behind one proxy may share a bucket. `403 ACCOUNT_INACTIVE` means refresh
access, not that a token expired or the account moved.

For authenticated account and relay calls, send
`Authorization: Bearer <token>`. Sign the ASCII
`base64url(header).base64url(payload)` with the account's XEdDSA identity and
append `.` plus the hex signature. Use `alg=XEdDSA`, `typ=JWT`, `sub` (account
UUID), `iat` and `exp` (epoch seconds). Relative to server time, `iat` may be
at most 60 seconds ahead and `exp` must be within the next 15 minutes.

For legacy registration and `/account/add_onetimes`, send keys and signatures
as hex: 64 characters for `identityKey`, `preKey` and
`oneTimeCurveKey`, 3136 for `kemKey` and `oneTimeKemKey`, 128 per signature.
For `preKeySignature`, `keyKemSignature` and `oneTimeKemSignature`, sign the
**decoded bytes** of `preKey`, `kemKey` and `oneTimeKemKey`, respectively, not the hex text.

## Protocol relay

For protocol registration, send `username`, `inviteCode` and `registrationId` alongside the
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
  and `recipientDeviceId`. Include the `recipientIdentityKey` the message was encrypted for,
  also on retries: `409 IDENTITY_CHANGED` means the old session cannot be used. `content`
  encodes version 1 protocol JSON in UTF-8.
- `GET /messages` returns up to 50 pending envelopes for the caller.
  `DELETE /messages/{id}` acknowledges and removes one from that inbox.

The legacy `POST /messages/send` and `POST /messages/get` still return HTTP 501.

### Private photo transfers

The normal inbox carries the encrypted **description** of a photo, not the image. Do not remove an `INITIAL` or `RATCHET` envelope because its associated photo expired. It can still establish or advance a recipient's session. The photo queue holds only client-encrypted bytes, with a separate transfer ID and receipt. All routes require the same bearer authentication as the inbox; do not log bodies or receipt proofs.

| Request | Purpose |
| --- | --- |
| `PUT /photos/capability` | Advertise that this installation understands photo messages. |
| `PUT /photos/{transferId}?recipient={userId}` | Upload `application/octet-stream` ciphertext with `X-Recipient-Identity-Key` (the pinned bundle identity) and `X-Receipt-Hash` (lowercase hex SHA-256 of the 32 raw receipt-proof bytes). A successful response gives the transfer state and `expiresAt` in epoch milliseconds. |
| `GET /photos/{transferId}` | Fetch the bytes as the intended recipient. Fetch does not acknowledge delivery. |
| `PUT /photos/{transferId}/receipt` | Recipient submits `{"receipt":"<hex proof>"}` only after verifying and saving the picture. |
| `GET /photos/{transferId}/status` | Sender checks `QUEUED`, `DELIVERED` or `EXPIRED` and verifies any delivery proof. |

Use the same recipient identity for the binary PUT, descriptor envelope and their retries. The binary PUT requires the canonical Base64 protocol identity (33 decoded bytes, `0x05` prefix). A missing or malformed pin is a bad request; a stale pin returns `409 IDENTITY_CHANGED`, even on a retry. Stop the old job rather than substituting a new pin. A matching retry returns the original transfer metadata without another charge.

During an account transfer, new photo uploads (including retries) in either direction and capability changes return `423 ACCOUNT_TRANSFER_IN_PROGRESS`. The old phone can still download and acknowledge its inbox. Approval returns `409 PENDING_MESSAGES` until inbound envelopes are drained and inbound photo bytes are acknowledged or expire. A photo uploaded without a usable descriptor may have to expire; canceling the transfer allows message delivery to resume. Canceling, timeout or failed completion does not clear opt-in.

A completed move requires fresh photo opt-in. The replacement phone cannot inherit downloads, acknowledgments or sender receipts from its predecessor. Previously accepted outgoing bytes remain available to the original recipient until acknowledgment or expiry; the account's quota does not reset on a move. The photo blob itself uses a per-photo key; the identity-bound protocol envelope carries the key and proof.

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

Stop all old writers before cutover. Rehearse on the managed or V1-baselined
copy. Verify Flyway history through [V14](src/main/resources/db/migration/V14__invite_only_access.sql),
row counts, readiness and real client-signed `GET /account/status` and
`GET /account/access` calls before routing traffic.

V14 seals setup if **any** accounts exist. Only pending accounts present at
cutover get seven days of continued app use. They cannot issue invitations
but can claim a member invitation during or after grace. Restarting does not
extend the deadline. All new signups require an invitation immediately.

If no account is verified, independently confirm one trusted existing pending
UUID. With writers stopped, run this once from a private operator `psql`
session connected to the migrated database:

```sql
\prompt 'Trusted existing account UUID: ' member_id
BEGIN;
UPDATE account SET status = 1, legacy_pending = FALSE
WHERE uuid = :'member_id' AND status = 0 AND legacy_pending AND NOT suspended
  AND NOT EXISTS (SELECT 1 FROM account WHERE status = 1);
```

Run `COMMIT;` only for `UPDATE 1`; otherwise `ROLLBACK;` and investigate.
Verify that member's signed access before inviting anyone else. Never reset
the installation row or bulk-approve pending accounts.

For an individual suspension use `\prompt 'Account UUID: ' member_id` in
`psql`, then `UPDATE account SET suspended = TRUE WHERE uuid = :'member_id' AND status <> 2;`.
Check that exactly one row changed. Use `FALSE` to lift it. The previous status,
keys and queued data are preserved. Suspension stops new invitations but cannot
identify or cancel anonymous links already shared.

For rollback, keep traffic closed until a compatible build enforces admission
and suspensions. Restore a verified backup to a separate database if needed;
reconcile restrictions and consumed invitations before reopening. Never run
the old open-registration build against the migrated database.

## Production

There is no automatic deployment: [CI](.github/workflows/maven.yml) only builds and
tests. Production is deployed by hand on the server, from a checkout of the commit
to deploy:

1. Copy `Dockerfile`, `compose.yml`, `pom.xml`, `mvnw`, `.mvn/` and `src/` into the
   deployment directory. Keep the server-only `.env` (`DB_USER`, `DB_PASSWORD`,
   `D5_APP_SIGNUP_URL`) and
   `compose.override.yml` there.
2. Run `docker compose build app`, then `docker compose up -d --no-build --wait app`,
   which waits for the readiness healthcheck.

**Do not cut over** until the compatible client and device/web checks in
[Frontend #64](https://github.com/Digital-5/Frontend/issues/64) are complete.
For existing data, [back up and migrate an isolated restore](#upgrade-an-existing-database).
Do not deploy against an unreconciled schema.

Keep PostgreSQL private. Terminate HTTPS at a reverse proxy on the host, forwarding
`/api/v1` unchanged to the loopback binding. Keep the readiness endpoint internal.
