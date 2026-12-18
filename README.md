# Digital5 Backend

Clients use this Spring Boot API to register accounts and public keys, check status
and upload one-time keys. Account approval and messaging are not implemented.

## Test and run locally

With JDK 21, run `sh mvnw verify` (Windows: `.\mvnw.cmd verify`). Tests use
in-memory H2 by default. CI also runs against disposable PostgreSQL 17.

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

All paths below use the `/api/v1` prefix. Send JSON request bodies and
`Accept: text/plain` for unquoted UUIDs and status codes.

- `POST /account/register` (public) takes `username` (4 to 30 alphanumeric characters)
  and signed key material. It returns the account UUID.
- `GET /account/status` returns the caller's numeric status (initially `0`, unverified).
- `POST /account/add_onetimes` stores one-time public keys and returns the record UUID.

For the last two calls, send `Authorization: Bearer <token>`. Sign the ASCII
`base64url(header).base64url(payload)` with the account's XEdDSA identity and
append `.` plus the hex signature. Use `alg=XEdDSA`, `typ=JWT`, `sub` (account
UUID), `iat` and `exp` (epoch seconds; expiry at most 24 hours from now).

Send keys and signatures as hex: 64 characters for `identityKey`, `preKey` and
`oneTimeCurveKey`, 3136 for `kemKey` and `oneTimeKemKey`, 128 per signature.
For `preKeySignature`, `keyKemSignature` and `oneTimeKemSignature`, sign the
**decoded bytes** of `preKey`, `kemKey` and `oneTimeKemKey`, respectively, not the hex text.

## Upgrade an existing database

Flyway applies [V1 and V2](src/main/resources/db/migration) automatically to an
empty database. Hibernate validates the schema. Flyway will not automatically
baseline a nonempty schema without migration history.

1. **Freeze writes, back up the database and verify a restore before stopping
   the old app.** Its `create-drop` setting can erase data on shutdown.
   Never connect the old image to the restored database.
2. On the isolated restore, compare the `b041a94` tables, columns, types and
   constraints with [V1](src/main/resources/db/migration/V1__initial_schema.sql).
   Stop on any mismatch. `bda2004` needs separate reconciliation before V1.
3. Only for an exact match without Flyway history, point the Flyway CLI's
   `FLYWAY_URL`, `FLYWAY_USER` and `FLYWAY_PASSWORD` at the restored copy.
   Run `flyway -baselineVersion=1 baseline` there. Keep automatic baselining off.
4. Start the new app on that copy. V2 widens both KEM columns. Verify migration
   history, row counts, readiness and a real client-signed `GET /account/status`
   before routing traffic. For rollback, use a schema-compatible app and, if
   needed, restore the verified backup to a separate database.

## Production

Every push to `main`, including a merge, automatically deploys to production
after [CI](.github/workflows/maven.yml) passes. To retry, manually dispatch the
workflow on `main`; CI runs again. Pull requests, tags and other branches run CI only.

**Before merging or pushing the upgrade from `create-drop`**, freeze writes,
back up the database, verify a restore and [migrate the restored copy](#upgrade-an-existing-database).
Confirm Compose will use that copy. The old app can drop tables on shutdown.

The self-hosted runner uses the `production` environment's `DB_USER` and
`DB_PASSWORD` secrets, builds the app before replacing it and waits up to
180 seconds for readiness. Keep PostgreSQL private. Terminate HTTPS at a
reverse proxy on the host, forwarding `/api/v1` unchanged to the loopback
binding. Keep the readiness endpoint internal.
