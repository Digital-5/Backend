package com.digital5.service;

import com.digital5.data.models.RegisterModel;
import com.digital5.exception.DigitalException;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import tools.jackson.databind.json.JsonMapper;

import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
class RegistrationReceipts {
    private static final Pattern UUID_V4 = Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", Pattern.CASE_INSENSITIVE);
    private final JdbcTemplate jdbc;
    private final JsonMapper json;

    private record Receipt(String fingerprint, String accountId) {}

    Optional<String> reserve(RegisterModel model, String username, String newAccountId) throws DigitalException {
        String id = model.getRegistrationId();
        if (id == null || !UUID_V4.matcher(id).matches()) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "REGISTRATION_ID_INVALID", "Expected a random UUID v4.");
        }
        UUID attempt = UUID.fromString(id);
        // Hash the typed public fields in a stable order, never the raw request or invite.
        String fingerprint = InviteSecrets.digest(json.writeValueAsBytes(new Object[] {
                username, model.getIdentityKey(), model.getPreKey(), model.getPreKeySignature(),
                model.getKemKey(), model.getKeyKemSignature(), model.getSignedPreKey(), model.getKemPreKey(),
                model.getOneTimePreKeys(), model.getOneTimeKemPreKeys()
        }));
        // A concurrent attempt waits for the winning transaction to commit or roll back.
        int inserted = jdbc.update("""
                INSERT INTO registration_receipt (registration_id, request_fingerprint, account_id)
                VALUES (?, ?, ?) ON CONFLICT DO NOTHING
                """, attempt, fingerprint, newAccountId);
        if (inserted == 1) return Optional.empty();

        Receipt previous = jdbc.queryForObject("""
                SELECT request_fingerprint, account_id FROM registration_receipt WHERE registration_id = ?
                """, (rs, n) -> new Receipt(rs.getString(1), rs.getString(2)), attempt);
        if (!previous.fingerprint().equals(fingerprint)) {
            throw new DigitalException(HttpStatus.CONFLICT, "REGISTRATION_CONFLICT",
                    "This registration attempt used different account data.");
        }
        return Optional.of(previous.accountId());
    }
}
