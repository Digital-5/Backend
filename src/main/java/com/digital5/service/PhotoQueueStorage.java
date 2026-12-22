package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;

/** Used only inside the service transaction, under the singleton DB row lock. */
final class PhotoQueueStorage {
    private static final long HARD_LIMIT = 100L << 30;
    private static final long USER_HARD_LIMIT = 10L << 30;
    private final JdbcTemplate jdbc;
    private final boolean postgres;
    private final long globalBytes, userBytes, recipientCount, recipientBytes, pairCount, pairBytes;

    PhotoQueueStorage(JdbcTemplate jdbc, Environment config) {
        this.jdbc = jdbc;
        // PostgreSQL CURRENT_TIMESTAMP is fixed at transaction start (before a lock wait).
        // Use its wall clock instead, so all app instances observe the same deadline.
        String database = jdbc.execute((ConnectionCallback<String>)
                connection -> connection.getMetaData().getDatabaseProductName());
        postgres = "PostgreSQL".equals(database);
        globalBytes = limit(config, "global-bytes", HARD_LIMIT);
        if (globalBytes > HARD_LIMIT) throw new IllegalArgumentException("Photo quota exceeds the server hard limit");
        userBytes = limit(config, "user-bytes", USER_HARD_LIMIT);
        if (userBytes > USER_HARD_LIMIT) throw new IllegalArgumentException("Photo quota exceeds the per-user hard limit");
        recipientCount = limit(config, "recipient-count", 96);
        recipientBytes = limit(config, "recipient-bytes", 64L << 20);
        pairCount = limit(config, "pair-count", 32);
        pairBytes = limit(config, "pair-bytes", 32L << 20);
    }

    private static long limit(Environment config, String key, long fallback) {
        long value = config.getProperty("photo.queue." + key, Long.class, fallback);
        if (value < 0) throw new IllegalArgumentException("Negative photo queue limit: " + key);
        return value;
    }

    long now() {
        // Embedded H2 shares the JVM clock and has no clock_timestamp() equivalent.
        return postgres ? jdbc.queryForObject("SELECT clock_timestamp()", (rs, n) -> rs.getTimestamp(1).getTime())
                : System.currentTimeMillis();
    }

    long lockUsage() {
        return jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1 FOR UPDATE", Long.class);
    }

    void adjustUsage(long delta) {
        if (delta != 0) jdbc.update("UPDATE photo_queue_usage SET pending_bytes = pending_bytes + ? WHERE id = 1", delta);
    }

    long reclaimExpired(long now) {
        return reclaim("expires_at <= ?", now);
    }

    void reclaimStagedFor(String account) {
        reclaim("staged AND (sender_id = ? OR recipient_id = ?)", account, account);
    }

    private long reclaim(String condition, Object... parameters) {
        String where = " WHERE state = 'QUEUED' AND " + condition;
        long bytes = jdbc.queryForObject(
                "SELECT COALESCE(SUM(OCTET_LENGTH(ciphertext)), 0) FROM photo_transfer" + where, Long.class, parameters);
        if (bytes != 0) {
            jdbc.update("UPDATE photo_transfer SET ciphertext = NULL, state = 'EXPIRED'" + where, parameters);
            adjustUsage(-bytes);
        }
        return bytes;
    }

    void checkAdmission(long pending, String sender, String recipient, int added) throws DigitalException {
        if (added > globalBytes - pending) {
            throw new DigitalException(HttpStatus.INSUFFICIENT_STORAGE, "Photo queue is full.");
        }
        // No user's usage can exceed the global pending bytes. Only query individual
        // participants when they could actually reach their limit. lockUsage() is still held.
        if (added > userBytes - pending && (accountIsFull(sender, added)
                || (!sender.equals(recipient) && accountIsFull(recipient, added)))) {
            throw new DigitalException(HttpStatus.TOO_MANY_REQUESTS, "Photo mailbox is full.");
        }
        boolean full = jdbc.queryForObject("""
                SELECT COUNT(*), COALESCE(SUM(OCTET_LENGTH(ciphertext)), 0),
                       COUNT(CASE WHEN sender_id = ? THEN 1 END),
                       COALESCE(SUM(CASE WHEN sender_id = ? THEN OCTET_LENGTH(ciphertext) ELSE 0 END), 0)
                FROM photo_transfer WHERE recipient_id = ? AND state = 'QUEUED'
                """, (rs, n) -> rs.getLong(1) >= recipientCount || added > recipientBytes - rs.getLong(2)
                || rs.getLong(3) >= pairCount || added > pairBytes - rs.getLong(4), sender, sender, recipient);
        if (full) throw new DigitalException(HttpStatus.TOO_MANY_REQUESTS, "Photo mailbox is full.");
    }

    private boolean accountIsFull(String user, int added) {
        // One transfer is one row, even when this account is both sender and recipient.
        long used = jdbc.queryForObject("""
                SELECT COALESCE(SUM(OCTET_LENGTH(ciphertext)), 0) FROM photo_transfer
                WHERE state = 'QUEUED' AND (sender_id = ? OR recipient_id = ?)
                """, Long.class, user, user);
        return added > userBytes - used;
    }
}