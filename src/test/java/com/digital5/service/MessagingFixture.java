package com.digital5.service;

import com.digital5.data.models.ProtocolWire.MessageType;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
import com.digital5.entity.AccountEntity;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.ObjectMapper;

import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static com.digital5.data.AccountStatus.VERIFIED;

public abstract class MessagingFixture {
    public static final String FIXTURE_IDENTITY = "BQ" + "A".repeat(42); // Base64(0x05 || 32 zero bytes).
    @Autowired protected JdbcTemplate jdbc;
    @Autowired protected ObjectMapper json;

    protected static AccountEntity actor(String user) {
        // Fresh test accounts are at generation zero (the JWT filter supplies this snapshot in production).
        return new AccountEntity(user, user, VERIFIED.toShort(), 1L);
    }

    protected void addAccount(String user, boolean device) {
        jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, ?, 1)", user, user, VERIFIED.toShort());
        if (device) jdbc.update("""
                INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key,
                    signed_key_signature, kem_key_id, kem_key, kem_key_signature)
                VALUES (?, ?, 1, 'signed', 'sig', 1, 'kem', 'sig')
                """, user, FIXTURE_IDENTITY);
    }

    protected AccountEntity newMessagingAccount() {
        String id = UUID.randomUUID().toString();
        addAccount(id, true);
        return actor(id);
    }

    protected SendEnvelope envelope(String to, MessageType type) {
        return envelope(to, type, FIXTURE_IDENTITY, 28);
    }

    // Syntactically valid wire messages; real encrypted payloads are exercised by the signed clients.
    protected SendEnvelope envelope(String to, MessageType type, String pin, int ciphertextBytes) {
        var header = zeros(82);
        var ciphertext = zeros(ciphertextBytes);
        var body = type == MessageType.RATCHET
                ? Map.of("v", 1, "type", "ratchet-message", "header", header, "ciphertext", ciphertext)
                : Map.of("v", 1, "type", "initial-message", "identityKey", zeros(32), "ephemeralKey", zeros(32),
                        "kemCiphertext", zeros(1568), "signedPreKeyId", 1, "kemPreKeyId", 1,
                        "message", Map.of("header", header, "ciphertext", ciphertext));
        return new SendEnvelope(to, 1, type, Base64.getEncoder().encodeToString(json.writeValueAsBytes(body)), pin);
    }

    private static String zeros(int size) { return Base64.getEncoder().encodeToString(new byte[size]); }
}
