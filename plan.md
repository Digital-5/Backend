# Plan: Replace hand-copied Ed25519 math with native Java crypto for XEdDSA verification

## Goal

Remove the copied Ed25519 math package (`src/main/java/com/digital5/crypto/math/**`, ~3,500 lines,
copied from the unmaintained str4d/wso2 ed25519-java) and reimplement `XEdDsaVerifier.verify(...)`
using the JDK's built-in Ed25519 (`java.security`, available since Java 15; project uses Java 21).

All endpoints must behave identically. No new dependencies.

## Background

- XEdDSA (Signal spec: https://signal.org/docs/specifications/xeddsa/xeddsa.pdf) signs with an
  X25519 key. Verification = convert the X25519 public key (Montgomery `u`) to an Ed25519 public
  key (`y = (u - 1) / (u + 1) mod p`, sign bit = 0), then run a standard Ed25519 verify.
  The Ed25519 challenge hash is `SHA-512(R || A || M)` — identical to what the JDK computes.
- The conversion is already implemented with plain `BigInteger` in
  `XEdDsaVerifier.convertMontgomeryToEdwards` and does not use `crypto/math`.
- The only consumer of `com.digital5.crypto.math` is
  `src/main/java/com/digital5/crypto/xeddsa/XEdDsaVerifier.java` (verified via grep).
- Callers of the verifier: `PublicKeyService` (registration signatures, one-time key signatures,
  and JWT signatures via `JWTService`). They must not need changes.

## Constraints

- Work on a feature branch (e.g. `refactor/native-xeddsa`), not `main`. Pushing to `main` deploys
  to production via `.github/workflows/maven.yml`.
- Keep the public contract of `XEdDsaVerifier` unchanged:
  - Still a Spring `@Component`.
  - `public boolean verify(byte[] x25519PublicKey, byte[] message, byte[] signature) throws SignatureVerificationException`
  - Same input validation exceptions (null / wrong-length key, wrong-length signature, null message
    → `SignatureVerificationException`).
  - Keep package-private `byte[] convertMontgomeryToEdwards(byte[])` — tests call it directly.
- Do not add BouncyCastle (or anything else) as a main dependency. BouncyCastle stays `test` scope.
- Do not modify existing test assertions in `XEdDsaVerifierTest` or `JWTServiceTest`.

## Steps

1. **Baseline:** run the test suite before changing anything and record the result
   (`mvnw.cmd test` on Windows, `./mvnw test` elsewhere). The tests use H2, no Postgres needed.
   If anything fails before the change, stop and report.

2. **Rewrite `XEdDsaVerifier`** (`src/main/java/com/digital5/crypto/xeddsa/XEdDsaVerifier.java`):
   - Keep: `FIELD_PRIME`, `CURVE_ORDER`, `KEY_LENGTH`, `SIGNATURE_LENGTH`, `validateInputs`,
     `convertMontgomeryToEdwards`, `littleEndianToBigInteger`, `bigIntegerToLittleEndian`.
   - Remove: all imports from `com.digital5.crypto.math.*`, `ED25519_FIELD`, `ED25519_CURVE`,
     `BASE_POINT`, `SCALAR_OPS`, the `curve`/`basePoint`/`scalarOps` aliases, `hasSmallOrder`,
     `concatenate`.
   - New `verify` flow:
     1. `validateInputs(...)` (unchanged).
     2. Reject if `u >= p` → `return false` (existing check, keep).
     3. Reject if `u` is a small-order / degenerate X25519 point → `return false` (replaces
        `hasSmallOrder` and the identity check). Canonical values (`u < p`), 32-byte little-endian hex:
        - `0000000000000000000000000000000000000000000000000000000000000000` (u = 0)
        - `0100000000000000000000000000000000000000000000000000000000000000` (u = 1)
        - `e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800`
        - `5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157`
        - `ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f` (u = p - 1; conversion
          divides by zero)

        These come from libsodium's X25519 small-order blocklist; cross-check them against the
        libsodium source before relying on them. Compare the raw 32 input bytes (no masking);
        non-canonical inputs (`u >= p`) are already rejected in step 2.
     4. Reject if `s >= q` (signature bytes 32..63, little-endian) → `return false` (existing check,
        keep — do not rely on the JDK for this).
     5. `y = convertMontgomeryToEdwards(key)`; then build the JDK key:
        ```java
        BigInteger y = littleEndianToBigInteger(edwardsKey); // sign bit is already 0
        EdECPublicKeySpec spec = new EdECPublicKeySpec(NamedParameterSpec.ED25519, new EdECPoint(false, y));
        PublicKey publicKey = KeyFactory.getInstance("Ed25519").generatePublic(spec);
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update(message);
        return verifier.verify(signature);
        ```
        `EdECPoint(false, y)` = sign bit 0, which XEdDSA mandates.
     6. Error handling:
        - `NoSuchAlgorithmException` → throw `SignatureVerificationException` (same as today).
        - `InvalidKeySpecException`, `InvalidKeyException`, `SignatureException`,
          `ArithmeticException`, `IllegalArgumentException` → `return false` (invalid point /
          malformed signature = invalid signature, never a 500).
   - Optional: cache `KeyFactory` is fine, but `Signature` instances are not thread-safe — create
     one per call (the bean is a singleton used concurrently).
   - Update the class Javadoc to say it delegates to the JDK Ed25519 implementation.

3. **Delete the math package:** remove the whole `src/main/java/com/digital5/crypto/math/`
   directory, including its `README.md` and the `ed25519/` subfolder.
   Keep `src/main/java/com/digital5/crypto/exception/SignatureVerificationException.java`.

4. **Add tests** to `src/test/java/com/digital5/crypto/xeddsa/XEdDsaVerifierTest.java`
   (same style as existing tests):
   - Each of the five blocklisted `u` values from step 2.3 with a random 64-byte signature
     (`s < q`) → `verify` returns `false` and does not throw.
   - A key that converts to a `y` with no valid point on the curve, or a signature whose `R` is
     not a valid point encoding → returns `false`, does not throw.
   - `XEdDsaTestHelper.generateCompatibleKeySet()` + `sign(...)` round-trip already exists via the
     existing tests; no new helper is needed.

5. **Verify:** run the full suite again. Required: all existing tests pass unchanged, especially
   `XEdDsaVerifierTest.tsSignaturesVerifyInJava` (signatures produced by the TypeScript client —
   this is the real compatibility check) and `JWTServiceTest`. Also run `mvnw.cmd package` to
   make sure the Docker build step (`mvn -B package`) will succeed.

6. **Check nothing else referenced the math package:** grep `src` for `crypto.math` — must be
   zero hits.

## Done criteria

- `crypto/math/**` deleted; `XEdDsaVerifier` has no imports from it.
- No changes to `pom.xml`, `PublicKeyService`, `JWTService`, controllers, or existing test assertions.
- Full test suite and `package` pass; new edge-case tests pass.
- Changes committed on a feature branch and opened as a PR (not pushed to `main`).

## Known risk

The JDK and the old code may differ in how they reject *malicious/malformed* signatures (for
example a non-canonical `R` encoding). Valid signatures from the client verify identically, since
the maths is the same. Explicit pre-checks for `u >= p`, `s >= q`, and the small-order blocklist
keep the security-relevant checks independent of JDK behaviour.
