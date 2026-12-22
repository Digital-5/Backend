package com.digital5.service;

import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.logger.LogLevel;
import com.digital5.logger.Logger;
import org.springframework.context.annotation.Lazy;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;

/**
 * Service for verifying XEdDSA-signed JWTs.
 * <p>
 * JWT format: base64url(header).base64url(payload).hex(signature)
 * The signature covers the ASCII bytes of "base64url(header).base64url(payload)".
 */
@Service
public class JWTService {

    private static final long JWT_MAX_AGE = 15;
    private static final long CLOCK_SKEW_SECONDS = 60;
    private static final ChronoUnit JWT_MAX_AGE_UNIT = ChronoUnit.MINUTES;
    private static final String EXPECTED_ALGORITHM = "XEdDSA";
    private static final String EXPECTED_TYPE = "JWT";

    private final ObjectMapper objectMapper;
    private final AccountService accountService;
    private final PublicKeyService publicKeyService;

    public JWTService(@Lazy AccountService accountService, PublicKeyService publicKeyService) {
        this.objectMapper = new ObjectMapper();
        this.accountService = accountService;
        this.publicKeyService = publicKeyService;
    }

    private static String decodeBase64url(String base64url) {
        byte[] decoded = Base64.getUrlDecoder().decode(base64url);
        return new String(decoded, StandardCharsets.UTF_8);
    }

    /**
     * Verifies a JWT token: validates structure, header, payload timestamps,
     * and XEdDSA signature against the user's stored identity key.
     *
     * @param token the full JWT string (header.payload.signature)
     * @return the authenticated account snapshot, including its photo generation
     */
    public AccountEntity verifyAccount(String token) throws DigitalException {
        try {
            if (token == null || token.isBlank()) {
                throw new DigitalException(HttpStatus.BAD_REQUEST, "JWT token is missing.");
            }

            String[] parts = token.split("\\.");
            if (parts.length != 3) {
                throw reject("structure");
            }

            // 1. Validate header structure (cheap, no I/O)
            if (!validateHeader(parts[0])) {
                throw reject("header");
            }

            // 2. Extract subject from payload without DB lookup
            String payloadJson = decodeBase64url(parts[1]);
            JsonNode payloadRoot = objectMapper.readTree(payloadJson);
            if (!payloadRoot.has("sub")) {
                throw reject("missing subject");
            }
            String uuid = payloadRoot.path("sub").asString(null);
            if (uuid == null) throw reject("missing subject");

            // Capture the account generation BEFORE checking the stored signing key. A request
            // already in flight at rollover must never acquire the replacement phone's authority.
            AccountEntity account = accountService.getUserFromUUID(uuid);
            // 3. Verify signature against the stored identity
            String signedData = parts[0] + "." + parts[1];
            if (!publicKeyService.verifySignature(uuid, signedData, parts[2])) {
                throw reject("signature");
            }

            // 4. Check timestamps against the same payload and account snapshot.
            if (!validatePayload(payloadRoot, account)) {
                throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid JWT token format.");
            }

            return account;
        } catch (DigitalException e) {
            throw e;
        } catch (IllegalArgumentException e) {
            Logger.log(LogLevel.WARN, "JWT rejected: encoding");
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid JWT token.");
        }
    }

    // Logs a fixed category (never claims, tokens or exception messages) and returns the generic client-facing error.
    private static DigitalException reject(String reason) {
        Logger.log(LogLevel.WARN, "JWT rejected: " + reason);
        return new DigitalException(HttpStatus.BAD_REQUEST, "Invalid JWT token format.");
    }

    private boolean validateHeader(String headerBase64url) {
        try {
            String headerJson = decodeBase64url(headerBase64url);
            JsonNode root = objectMapper.readTree(headerJson);

            String alg = root.path("alg").asString();
            String typ = root.path("typ").asString();

            return EXPECTED_TYPE.equals(typ) && EXPECTED_ALGORITHM.equals(alg);

        } catch (Exception e) {
            return false;
        }
    }

    private boolean validatePayload(JsonNode root, AccountEntity account) throws DigitalException {
        try {
            if (account == null) {
                Logger.log(LogLevel.WARN, "JWT rejected: account");
                return false;
            }

            Instant now = Instant.now();

            // Validate iat (issued at): must be present and in the past
            if (!root.has("iat")) {
                Logger.log(LogLevel.WARN, "JWT rejected: missing issue time");
                return false;
            }
            Instant issuedAt = Instant.ofEpochSecond(root.get("iat").asLong());
            if (issuedAt.isAfter(now.plusSeconds(CLOCK_SKEW_SECONDS))) {
                Logger.log(LogLevel.WARN, "JWT rejected: future issue time");
                return false;
            }

            // Validate exp (expires at): must be present and in the future
            if (!root.has("exp")) {
                Logger.log(LogLevel.WARN, "JWT rejected: missing expiry");
                return false;
            }
            Instant expiresAt = Instant.ofEpochSecond(root.get("exp").asLong());
            if (expiresAt.isBefore(now)) {
                Logger.log(LogLevel.WARN, "JWT rejected: expired");
                return false;
            }

            // Reject tokens with unreasonably long validity
            Instant maxExpiry = now.plus(JWT_MAX_AGE, JWT_MAX_AGE_UNIT);
            if (expiresAt.isAfter(maxExpiry)) {
                Logger.log(LogLevel.WARN, "JWT rejected: excessive validity");
                return false;
            }

            return true;
        } catch (AssertionError e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid Authentication");
        }
    }

}
