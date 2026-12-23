# Digital5 Backend

Digital5 clients use this Spring Boot API to exchange prekey bundles and relay
encrypted messages. Signup requires a one-time invitation code, not approval
from an administrator. The first member has the same rights as every other
verified member. There is no referral tree.

An invitation grants account access, not permission to send to a protected
inbox. Each recipient decides whether to protect their inbox and whose
delivery requests to accept.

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

For a fresh database, use Docker Compose v2 with `--wait` and set `DB_USER` and
`DB_PASSWORD` in the environment. [Upgrade existing data](#upgrade-an-existing-database) first.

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
The console shows a **one-time code** on its own line and its UTC expiry.
Open signup in the app and paste just the code within 15 minutes. No website
or redirect is needed.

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
- `POST /account/invites` returns `{inviteCode, expiresAt, revocationSecret}` once.
  Share only `inviteCode`. The recipient pastes it directly into signup or the
  existing-account claim screen. Each code works once and expires in seven
  days; `expiresAt` is in epoch milliseconds.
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
Keep codes, cancellation secrets and request/response bodies out of logs.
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

### Move an account with encrypted chat history

Use JSON under `/api/v1/account/transfer`. The old phone starts with authenticated
`POST /challenge` and gets `{transferId, nonce, expiresAt}`. The account is locked
for up to ten minutes from that challenge. Drain and acknowledge incoming messages
and accepted photos before approval (`409 PENDING_MESSAGES`).

1. **Old phone, authenticated:** `POST /approve-history` with
   `{transferId, newIdentityKey, signature, ciphertext, receiptHash}` returns `204`.
   Use canonical standard Base64 for the new protocol identity, signature and
   encrypted archive (73–8,388,680 decoded bytes). Generate a fresh 32-byte random
   receipt, include it inside the encrypted archive and retain it locally.
   `receiptHash` is lowercase hex SHA-256 of those raw bytes. Sign the following
   UTF-8 fields with the current identity, separated by single LF bytes with no
   trailing LF: `D5-ACCOUNT-TRANSFER-v2`, `userId`, `transferId`, `nonce`,
   `newIdentityKey`, `receiptHash`, lowercase hex SHA-256 of the **decoded** ciphertext.
2. **New phone, anonymous:** `POST /history` with `{identityKey}` returns
   `{userId, username, transferId, ciphertext}` for that active history approval,
   otherwise `404`. Fetch does not consume the archive. Anyone with that public
   key can fetch the encrypted bytes and account metadata. Never send the decryption key.
3. **New phone, anonymous:** only after verifying and saving the history, send
   `POST /complete-history` with `{upload, receipt, transferId}`. `upload` is a
   [`KeyUpload`](src/main/java/com/digital5/data/models/ProtocolWire.java) for the
   approved identity; `receipt` is the 64-character lowercase hex proof. Success
   returns `{userId, username}`, rotates keys and removes the archive.
4. **Either phone, anonymous:** `POST /receipt` with `{transferId}` returns
   `{receipt}` for 24 hours after successful history completion, otherwise `404`.
   Compare the returned proof to the locally held receipt before clearing old data
   or recovering a lost completion response. Authentication failure alone is not proof.

History and receipt responses use `Cache-Control: no-store`. The live database
holds at most one archive per account. Another challenge or authenticated
`DELETE /account/transfer` removes it. Expiry blocks access immediately; a
minute sweep deletes expired transfers and completion proofs. Only the hash is
stored before completion. The separate proof table has no account or identity.
Backups and WAL have independent retention. Keep request and response bodies
out of logs. Allow up to 11,189,004 request bytes for `/approve-history` at the
proxy, 512 KiB for `/complete-history` and 4 KiB for `/history` and `/receipt`.

Legacy pairing uses `/approve` and `/complete` without history. The two
completion routes are not interchangeable. Upgrade all serving instances
before enabling history transfers; older builds do not enforce the proof.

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
  encodes version 1 protocol JSON in UTF-8. Success is **201** with the queued
  envelope, including its positive ID. An empty 2xx response is not confirmation.
- `GET /messages` returns up to 50 pending envelopes for the caller.
  `DELETE /messages/{id}` acknowledges and removes one from that inbox.
  Fetching does not free space. Each recipient may queue up to `text.queue.recipient-count`
  envelopes (default 128) and `text.queue.recipient-bytes` stored base64 content bytes
  (default 4 MiB). New enqueues exceeding either limit return HTTP 429 `INBOX_FULL`;
  accepted envelopes are not expired or evicted, even when a limit is lowered.
- `GET /messages/{id}/sender-identity` returns only `{"identityKey":"…"}` with
  `Cache-Control: no-store` for the caller’s own pending `INITIAL`. Compare this **current**
  key with the incoming identity before accepting a new pin. This read needs no reverse grant,
  consumes no prekeys, and grants no permission to send. Other recipients’ envelopes,
  `RATCHET` envelopes and acknowledged IDs return 404.

The legacy `POST /messages/send` and `POST /messages/get` still return HTTP 501.

### Retrying a text POST

Authenticated `GET /messages/capabilities` returns `{"idempotentText":true,"retryWindowSeconds":86400}`.
Only opt in when the relay advertises it. Send `Idempotency-Key` (a canonical lowercase UUID v4) and
`X-Message-Created-At` (decimal Unix epoch milliseconds) together. Omitting both retains the original
non-idempotent POST. Missing, duplicate or malformed headers, or a clock more than 60 seconds ahead, return 400.

Keep the original headers, recipient, identity pin, type and exact Base64 content. An authorized retry returns
the original 201 envelope even after ACK, without queueing mail or triggering another push. The sender-scoped ID
cannot be rebound during the retry window (`409 IDEMPOTENCY_CONFLICT`); a stale recipient pin still returns
`409 IDENTITY_CHANGED`. The deadline is 24 hours from creation or first acceptance, whichever comes first.
At or after the deadline, an unchanged request returns `410 RETRY_WINDOW_EXPIRED`, even after receipt cleanup.
Report uncertain delivery; do not change the timestamp, send ID or ciphertext to retry.

Receipt lookup checks the current grant, identity generations and recipient pin under the same account locks as new sends. A revoked sender cannot replay. A matching, still-authorized retry does not need free quota, even after ACK or when the inbox is full.

`429 INBOX_FULL` rejects a new enqueue. Wait for the recipient to free space, then retry the same operation within its original window. Do not start the clock while waiting for permission to fetch the first bundle.

ACK deletes the queued ciphertext. The separate receipt retains only a request digest and result metadata;
expiry never removes unread envelopes. The sweeper deletes at most 256 eligible receipts per pass
(`text.retry.sweep-delay-ms`, default 1000). A receipt for a fast client clock remains until the original
creation timestamp is too old for first admission, but this does not extend its replay deadline.

### Who can send to an inbox

Account access is required regardless of inbox settings. Existing and new inboxes start in legacy mode: no grant is inferred from history, and a client without request management can keep fetching keys and exchanging mail with other legacy inboxes. Only the recipient can opt in. Routes use the normal bearer token and canonical lowercase account UUIDs.

| Route | Success |
|---|---|
| `GET /delivery-grants/settings` | 200 `{"protectedInbox":false}` or `true` in the same object. |
| `PUT /delivery-grants/settings` with JSON `{"protectedInbox":true}` | 200 `{"protectedInbox":true}`. Idempotent, no downgrade; `false` is rejected. |
| `POST /delivery-requests/{recipientId}` | Empty body, no query parameters. 204 is not evidence of consent. No message or prekey is sent. |
| `GET /delivery-requests` | 200 array of incoming `{"senderId":"uuid","username":"name","requestId":"uuid"}` records. |
| `GET /delivery-requests/blocked` | 200 array of blocked `{"senderId":"uuid","username":"name"}` records. |
| `PUT /delivery-requests/{senderId}/accept/{requestId}` | 204. Accept only the listed pending request. |
| `PUT /delivery-grants/{senderId}` | 204. Explicit profile grant, removing any pending request or block. One way only. |
| `GET /delivery-grants/{senderId}` | 200 `{"allowed":true}` or `false` in the same object: explicit inbound permission. |
| `DELETE /delivery-requests/{senderId}` | 204. Decline without blocking or granting. |
| `PUT /delivery-requests/{senderId}/block` | 204. Remove any grant, suppress future requests and stop new admissions, including in legacy mode. |
| `DELETE /delivery-requests/{senderId}/block` | 204. Remove a block without granting permission; future contact requests are admitted again. |
| `DELETE /delivery-grants/{senderId}` | 204. Revoke permission; do not remove a block. |

Repeated requests keep their ID while pending. A replacement request has a new ID, even for the same sender. After acceptance, decline, block or a phone move, an old approval returns `409 STALE_DELIVERY_REQUEST`. Refresh the list and require a fresh decision. Never retry an approval as a profile grant.

Requests from senders without app access are hidden and cannot be accepted. Suspension alone does not remove a request or change its ID. A recipient can still decline, block, unblock or revoke permission for an inactive sender.

Requests carry no text or attachment. Repeated, blocked, already granted or legacy-target requests return the same empty success within budget. The sender can make 10 valid-target attempts per hour across recipients, including repeats. A protected inbox holds at most 64 pending requests; excess work gets 429, without evicting requests. Declining does not refund a sender's budget. No push event is sent for a contact request.

For a protected recipient, an unapproved sender gets 403 before consuming a prekey, enqueuing an envelope or admitting a new photo. Photo capability and identity pins remain separate requirements. A block or revocation does not recall pending messages or prevent fetch, ACK, or a matching retry of an accepted photo. A completed move invalidates all grants and pending requests involving either replaced identity; opt-in and blocks remain with the account. A new identity requires fresh permission, not a history-based re-grant. These account-ID relationships are visible to the relay, not anonymous delivery.

**Loopback release smoke:** With Java 21, offline Maven 3.9, Node ≥20.19 and the built sibling `SignalProtocolReactLib` (`e241545`), run `python3 scripts/run-delivery-smoke.py` from Backend. For a non-default cache, pass `--maven-repo DIR` and, if needed, `--maven-settings FILE` pointing to credential-free mirror settings. `SIGNAL_LIB_DIR` can override the sibling. Only `PASS delivery-smoke` counts: it requires both the real Node client verdict and one unskipped JUnit test against disposable H2. No live relay or application configuration is used.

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

New clients send `X-Photo-Staged: true` on the binary PUT. The bytes count against quota but cannot be downloaded or acknowledged until the encrypted descriptor is queued. Send `X-Photo-Transfer-Id: <transferId>` on the descriptor's `POST /messages` and every retry, **without** text retry headers. The relay can correlate this ID with the upload, not read the encrypted descriptor. Admission commits both changes together. A rejected descriptor leaves a staged upload private; a repeated PUT never changes its original staging mode.

During a move, photo uploads (including retries) in either direction and capability changes return `423 ACCOUNT_TRANSFER_IN_PROGRESS`. The old phone can still download and acknowledge its inbox. Approval returns `409 PENDING_MESSAGES` until inbound envelopes are drained and accepted inbound photos are acknowledged or expire. Unlinked staged uploads do not block approval. Completion releases their bytes in both directions; cancellation or timeout does not. Legacy uploads without the staging header are immediately accepted and can still block a move until expiry if the descriptor is missing.

A completed move requires fresh photo opt-in. The replacement phone cannot inherit downloads, acknowledgments or sender receipts from its predecessor. Previously accepted outgoing bytes remain available to the original recipient until acknowledgment or expiry; the account's quota does not reset on a move. The photo blob itself uses a per-photo key; the identity-bound protocol envelope carries the key and proof.

The maximum encrypted body is 2 MiB including encryption overhead. Pending ciphertext across the service is capped at **100 GiB** (107,374,182,400 bytes). Reject new work at capacity rather than evicting accepted transfers. The quota is not a filesystem size guarantee: provision separate headroom for indexes, database overhead, WAL and backups. Pictures expire **14 days from the first successful upload**; neither a retry nor descriptor admission extends the deadline. Acknowledgment or expiry releases the live payload, not copies in historical backups. Define backup retention separately and use HTTPS, including at the reverse proxy.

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
copy. Start the new app there and verify Flyway history through
[V15](src/main/resources/db/migration/V15__account_transfer_history.sql):

- V8 adds delivery grants and V9 adds text retry receipts. **There is no V10.**
- V11 adds protected inboxes, requests and blocks. V12 assigns existing
  requests distinct IDs and preserves blocks.
- V13 adds staged photo uploads. Existing uploads remain accepted.
- V14 enforces invitation-only admission and adds suspension controls.
- V15 adds temporary encrypted account history and completion receipts.

If importing a V8-only deployment that enforced grants for every inbox, keep
writes stopped and mark **all** its existing inboxes protected before resuming
delivery. V8 has no per-account opt-in marker.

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
identify or cancel anonymous codes already shared.

**Before routing traffic**, check row counts, readiness and real client-signed
`GET /account/status` and `GET /account/access` calls. Deploy the enforcing
backend to every instance before enabling the new client. Forward both
`X-Photo-Staged` and `X-Photo-Transfer-Id`. Never route staged transfers to a
build that ignores either header.

**Rollback:** Stop new writes, including registration, prekey bundle issuance,
sends and uploads. Keep authenticated fetch and ACK available for accepted
mail only through a schema-compatible build that enforces account access,
suspensions and inbox policy on every serving instance. If none is available,
keep traffic closed. Never run the old open-registration build against the
migrated database or downgrade to a pre-grants relay after any inbox opts in.

If needed, restore the verified backup to a separate database. Reconcile
account restrictions, sealed setup, consumed or revoked invitations and
delivery permissions before reopening. Do not overwrite current inbox opt-ins
or blocks with older policy data.

## Production

There is no automatic deployment: [CI](.github/workflows/maven.yml) only builds and
tests. Production is deployed by hand on the server, from a checkout of the commit
to deploy:

1. Copy `Dockerfile`, `compose.yml`, `pom.xml`, `mvnw`, `.mvn/` and `src/` into the
   deployment directory. Keep the server-only `.env` (`DB_USER`, `DB_PASSWORD`) and
   `compose.override.yml` there.
2. Run `docker compose build app`, then `docker compose up -d --no-build --wait app`,
   which waits for the readiness healthcheck.

**Do not cut over** until the compatible client and device/web checks in
[Frontend #64](https://github.com/Digital-5/Frontend/issues/64) are complete.
For existing data, [back up and migrate an isolated restore](#upgrade-an-existing-database).
Do not deploy against an unreconciled schema.

Keep PostgreSQL private. Terminate HTTPS at a reverse proxy on the host, forwarding
`/api/v1` unchanged to the loopback binding. Keep the readiness endpoint internal.
