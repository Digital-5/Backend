package com.digital5.service;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

class PhotoQueueMigrationTest {
    @Test
    void existingAndNewDevicesMustExplicitlyOptIn() {
        try (var db = new SingleConnectionDataSource(
                "jdbc:h2:mem:photo_upgrade;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE", true)) {
            var jdbc = new JdbcTemplate(db);
            Flyway.configure().dataSource(db).target("4").load().migrate();
            String insertDevice = """
                    INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key,
                        signed_key_signature, kem_key_id, kem_key, kem_key_signature)
                    VALUES (?, 'identity', 1, 'signed', 'sig', 1, 'kem', 'sig')
                    """;
            jdbc.update(insertDevice, "old");
            Flyway.configure().dataSource(db).load().migrate();
            jdbc.update(insertDevice, "new");
            assertEquals(2, jdbc.queryForObject(
                    "SELECT COUNT(*) FROM protocol_device WHERE photo_enabled = FALSE", Integer.class));
        }
    }
}
