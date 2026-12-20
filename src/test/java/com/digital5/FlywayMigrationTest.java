package com.digital5;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FlywayMigrationTest {

    @Test
    void upgradePreservesExistingKeysAndAllowsFullLengthKemKeys() {
        try (var dataSource = database("kem_migration")) {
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

    @Test
    void protocolUpgradeKeepsExistingAccountsAndInitializesBundleCounters() {
        try (var dataSource = database("protocol_migration")) {
            var jdbc = new JdbcTemplate(dataSource);
            Flyway.configure().dataSource(dataSource).target("2").load().migrate();
            jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES ('01', 'testuser', 0, 1)");

            Flyway.configure().dataSource(dataSource).load().migrate();

            var account = jdbc.queryForMap("""
                    SELECT username, bundle_window, requested_bundles, issued_bundles
                    FROM account WHERE uuid = '01'
                    """);
            assertEquals(Map.of("username", "testuser", "bundle_window", 0L,
                    "requested_bundles", 0, "issued_bundles", 0), account);
        }
    }

    @Test
    void pushTokenUpgradePreservesDevicesAndEnforcesTokenUniqueness() {
        try (var dataSource = database("push_token_migration")) {
            var jdbc = new JdbcTemplate(dataSource);
            Flyway.configure().dataSource(dataSource).target("3").load().migrate();
            String insert = """
                    INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key,
                        signed_key_signature, kem_key_id, kem_key, kem_key_signature)
                    VALUES (?, '01', 1, '02', '03', 1, '04', '05')
                    """;
            jdbc.update(insert, "01");
            jdbc.update(insert, "02");

            Flyway.configure().dataSource(dataSource).load().migrate();

            assertEquals(List.of("01", "02"), jdbc.queryForList(
                    "SELECT user_id FROM protocol_device WHERE push_token IS NULL ORDER BY user_id", String.class));
            String register = "UPDATE protocol_device SET push_token = ? WHERE user_id = ?";
            jdbc.update(register, "x".repeat(512), "01");
            assertThrows(DuplicateKeyException.class, () -> jdbc.update(register, "x".repeat(512), "02"));
        }
    }

    @Test
    void oneTimeKeyIdsAreUniqueWithinAnAccountAndKeyKind() {
        try (var dataSource = database("protocol_keys")) {
            Flyway.configure().dataSource(dataSource).load().migrate();
            var jdbc = new JdbcTemplate(dataSource);
            String insert = """
                    INSERT INTO protocol_one_time_key (user_id, kind, key_id, public_key)
                    VALUES (?, ?, 4294967295, ?)
                    """;
            jdbc.update(insert, "01", "EC", "a".repeat(44));
            jdbc.update(insert, "01", "KEM", "b".repeat(2092));
            jdbc.update(insert, "02", "KEM", "c".repeat(2092));
            assertThrows(DuplicateKeyException.class, () -> jdbc.update(insert, "01", "KEM", "d".repeat(2092)));
        }
    }

    @Test
    void privateGroupsV5MigrationCreatesTablesAndCascadeDeletesMembers() {
        try (var dataSource = database("private_groups_v5")) {
            Flyway.configure().dataSource(dataSource).load().migrate();
            var jdbc = new JdbcTemplate(dataSource);
            byte[] pk = new byte[32];
            byte[] uidCt = new byte[64];
            byte[] commit = new byte[128];
            jdbc.update("INSERT INTO profile_key_commitment (user_id, version, commitment, created_at) VALUES ('u1', 'v1', ?, 1)", commit);
            jdbc.update("INSERT INTO private_group (group_id, public_params, revision, created_at) VALUES ('g1', ?, 0, 1)", pk);
            jdbc.update("INSERT INTO private_group_member (group_id, uid_ciphertext, profile_key_ciphertext, role) VALUES ('g1', ?, NULL, 'ADMIN')", uidCt);
            assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM private_group_member WHERE group_id = 'g1'", Integer.class));
            jdbc.update("DELETE FROM private_group WHERE group_id = 'g1'");
            assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM private_group_member WHERE group_id = 'g1'", Integer.class));
        }
    }

    private static SingleConnectionDataSource database(String name) {
        return new SingleConnectionDataSource("jdbc:h2:mem:" + name + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE", true);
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
