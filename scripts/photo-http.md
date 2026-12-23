# Staged photo HTTP test

Run the single JUnit method below, **not** `spring-boot:run` or a running Compose instance. It starts its own Spring server on a random IPv4 loopback port, migrates an in-memory H2 database (PostgreSQL mode), disables push, and launches the Node client. `SIGNAL_LIB_DIR` alone does not enable this test. A successful run has `Tests run: 1, Failures: 0, Errors: 0, Skipped: 0`; a skipped test is not a pass.

## Run

Prerequisites: Java 21, Node ≥20.19 on the Java process's PATH, a built `SignalProtocolReactLib` (`dist/index.js` and its runtime dependencies), and the frontend's dependencies including its platform-native esbuild. No account, DB URL, production config or Docker is needed. Run from the directory containing the three matching checkouts:

```sh
set -eu
root=$PWD
front="$root/Frontend"
export SIGNAL_LIB_DIR="$root/SignalProtocolReactLib"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
export D5_PHOTO_CODEC="$stage/photo-codec.cjs" D5_PHOTO_INTEROP=1
"$front/node_modules/.bin/esbuild" "$front/src/service/PhotoProtocol.ts" \
  --bundle --platform=node --format=cjs --outfile="$D5_PHOTO_CODEC"
cd "$root/Backend"
sh mvnw '-Dtest=ProtocolInteropTest#stagedPhotoLifecycleOverHttp' test
```

If the native JDK and Node are on **Windows** and the shell is WSL, bundle on the side where the frontend dependencies are installed. Then replace the final `sh mvnw ...` command with:

```sh
export SIGNAL_LIB_DIR="$(wslpath -w "$SIGNAL_LIB_DIR")"
export D5_PHOTO_CODEC="$(wslpath -w "$D5_PHOTO_CODEC")"
export WSLENV="${WSLENV:+$WSLENV:}SIGNAL_LIB_DIR:D5_PHOTO_CODEC:D5_PHOTO_INTEROP"
cmd.exe /d /c mvnw.cmd -o -Dtest=ProtocolInteropTest#stagedPhotoLifecycleOverHttp test
```

`-o` uses the existing Maven cache; omit it on a clean machine. If the frontend install omitted esbuild's optional native executable, use the matching esbuild CLI on the bundling platform (0.25.12 in this checkout). The standalone CJS bundle has no runtime dependency on the mobile environment. Do not use a handwritten codec or mock responses.

## What passes the gate

- JUnit supplies Alice's single-use invite code on standard input. Alice obtains two more codes with authenticated `POST /account/invites` requests. All three clients send an `inviteCode` and a fresh UUID v4 `registrationId` to `POST /account/register` with generated identity keys, real signed prekeys and last-resort KEM keys. Authenticated requests use five-minute XEdDSA tokens.
- Every account advertises photo capability (Bob sends Android's one-byte `0x00` body) before Alice uploads a synthetic 1×1 JPEG sealed by the actual frontend codec.
- Photo capability alone does not open a protected mailbox. Bob grants delivery before Alice uploads with `X-Photo-Staged: true`. Download still fails. Revoking before the descriptor POST leaves the inbox empty and the bytes inaccessible. After a fresh grant, the descriptor POST carries `X-Photo-Transfer-Id` and releases the bytes. Revoking again does not recall the accepted delivery, but a new transfer is refused.
- The binary upload carries the recipient identity from the session bundle and the lowercase SHA-256 commitment, independently recomputed over the 32 raw proof bytes. The descriptor envelope pins that same identity, including on retries. The descriptor, key and proof travel in PQXDH/ratchet ciphertext; the test checks both the outer JSON and the base64-decoded protocol JSON for accidental disclosure.
- Alice re-POSTs the same encrypted descriptor and sends another encrypted text before Bob fetches any messages. If the relay gives the retry a second inbox ID, Bob recognizes the original sender/ciphertext pair, acknowledges the duplicate without resetting the session, and still decrypts the text.
- The sender and an unrelated account cannot download or acknowledge the transfer; Bob and the unrelated account cannot read sender status. Download alone leaves the transfer `QUEUED` with no receipt. A damaged ciphertext cannot produce a local file. The intact download authenticates and passes the frontend JPEG checks; its known bytes must match after a file sync, close, and fresh read.
- Only then is the receipt submitted. A wrong proof must fail without changing state. The correct one must give the sender `DELIVERED` with the exact proof, leave the original expiry unchanged, make the live blob unavailable, and leave the inbox empty after its own acknowledgments. The private temporary output directory is removed in `finally`.

This is a foreground HTTP/crypto integration check, not a native picker, app process-death, backup-erasure, 14-day scheduler, or PostgreSQL restart test. It does not contact an existing service or log invite codes, revocation secrets, message bodies, proofs, tokens or keys.
