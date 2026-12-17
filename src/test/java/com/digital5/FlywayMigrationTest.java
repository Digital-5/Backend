package com.digital5;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FlywayMigrationTest {

    @Test
    void upgradePreservesExistingKeysAndAllowsFullLengthKemKeys() {
        try (var dataSource = new SingleConnectionDataSource(
                "jdbc:h2:mem:kem_migration;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE", true)) {
            var jdbc = new JdbcTemplate(dataSource);
            String legacyKey = "ab".repeat(127);
            String fullKey = "cd".repeat(1568);

            Flyway.configure().dataSource(dataSource).target("1").load().migrate();
            insertKeys(jdbc, "01", legacyKey);

            Flyway.configure().dataSource(dataSource).load().migrate();
            insertKeys(jdbc, "02", fullKey);

            assertEquals(List.of(legacyKey, fullKey),
                    jdbc.queryForList("SELECT kemkey FROM keys ORDER BY uuid", String.class));
            assertEquals(List.of(legacyKey, fullKey),
                    jdbc.queryForList("SELECT onetimekem FROM onetimes ORDER BY id", String.class));
        }
    }

    private void insertKeys(JdbcTemplate jdbc, String id, String kemKey) {
        jdbc.update("""
                INSERT INTO keys (uuid, identity_key, prekey, prekey_signature, kemkey, kemkey_signature)
                VALUES (?, ?, '01', '02', ?, '03')
                """, id, id, kemKey);
        jdbc.update("""
                INSERT INTO onetimes (id, uuid, onetimecurve, onetimekem, kem_signature)
                VALUES (?, ?, '04', ?, '05')
                """, id, id, kemKey);
    }
}
