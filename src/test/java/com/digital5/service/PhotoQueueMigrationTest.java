package com.digital5.service;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PhotoQueueMigrationTest {
    @Test
    void upgradePreservesAcceptedPhotosWithoutInferringGrantsFromDeliveryHistory() {
        try (var db = new SingleConnectionDataSource(
                "jdbc:h2:mem:delivery_upgrade;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE", true)) {
            var jdbc = new JdbcTemplate(db);
            Flyway.configure().dataSource(db).target("7").load().migrate();
            String from = java.util.UUID.randomUUID().toString(), to = java.util.UUID.randomUUID().toString();
            for (String user : new String[]{from, to}) {
                jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, 0, 1)", user, user);
                jdbc.update("""
                        INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key, signed_key_signature,
                            kem_key_id, kem_key, kem_key_signature, photo_enabled)
                        VALUES (?, 'identity', 1, 'signed', 'sig', 1, 'kem', 'sig', TRUE)
                        """, user);
            }
            jdbc.update("INSERT INTO protocol_envelope (sender_user_id, recipient_user_id, type, content) VALUES (?, ?, 'RATCHET', 'fixture')",
                    from, to);
            jdbc.update("""
                    INSERT INTO photo_transfer (transfer_id, sender_id, recipient_id, sender_generation, recipient_generation,
                        expires_at, receipt_hash, ciphertext_hash, state, ciphertext)
                    VALUES (?, ?, ?, 0, 0, 1234, 'proof', 'digest', 'QUEUED', ?)
                    """, java.util.UUID.randomUUID(), from, to, new byte[]{1});

            Flyway.configure().dataSource(db).load().migrate();

            assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM delivery_grant", Integer.class));
            assertEquals(2, jdbc.queryForObject("SELECT COUNT(*) FROM protocol_device WHERE photo_enabled", Integer.class));
            assertEquals(1, jdbc.queryForObject(
                    "SELECT COUNT(ciphertext) FROM photo_transfer WHERE NOT staged AND state = 'QUEUED'", Integer.class));
            assertEquals("fixture", jdbc.queryForObject(
                    "SELECT content FROM protocol_envelope WHERE sender_user_id = ? AND recipient_user_id = ?", String.class, from, to));
        }
    }

    @Test
    void existingAndNewDevicesMustExplicitlyOptIn() {
        try (var db = new SingleConnectionDataSource(
                "jdbc:h2:mem:photo_upgrade;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE", true)) {
            var jdbc = new JdbcTemplate(db);
            Flyway.configure().dataSource(db).target("5").load().migrate();
            String insertDevice = """
                    INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key,
                        signed_key_signature, kem_key_id, kem_key, kem_key_signature)
                    VALUES (?, 'identity', 1, 'signed', 'sig', 1, 'kem', 'sig')
                    """;
            jdbc.update(insertDevice, "old");
            jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES ('old', 'old', 0, 1)");
            jdbc.update("""
                    INSERT INTO account_transfer (user_id, transfer_id, nonce, new_identity_key, expires_at)
                    VALUES ('old', 'transfer', 'nonce', 'approved', 1234)
                    """);
            Flyway.configure().dataSource(db).load().migrate();
            jdbc.update(insertDevice, "new");
            assertEquals(0L, jdbc.queryForObject("SELECT photo_generation FROM account WHERE uuid = 'old'", Long.class));
            assertEquals("approved", jdbc.queryForObject("""
                    SELECT new_identity_key FROM account_transfer
                    WHERE user_id = 'old' AND transfer_id = 'transfer' AND nonce = 'nonce' AND expires_at = 1234
                    """, String.class));
            assertEquals(2, jdbc.queryForObject(
                    "SELECT COUNT(*) FROM protocol_device WHERE photo_enabled = FALSE", Integer.class));
        }
    }
}
