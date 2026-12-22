package com.digital5.service;

import com.digital5.data.models.ProtocolWire.Envelope;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

import static com.digital5.data.models.ProtocolWire.DEVICE_ID;

/** The send transaction owns both account locks through receipt lookup, queue insert and receipt insert. */
@Component
class TextReceipts {
    private final JdbcTemplate jdbc;
    private final boolean postgres;

    TextReceipts(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        this.postgres = "PostgreSQL".equals(jdbc.execute((ConnectionCallback<String>)
                connection -> connection.getMetaData().getDatabaseProductName()));
    }

    private long now() {
        // One authority across relay instances. PostgreSQL's transaction timestamp predates lock waits.
        return postgres ? jdbc.queryForObject("SELECT clock_timestamp()", (rs, n) -> rs.getTimestamp(1).getTime())
                : System.currentTimeMillis(); // Embedded H2.
    }

    @Scheduled(fixedDelayString = "${text.retry.sweep-delay-ms:1000}", initialDelayString = "${text.retry.sweep-delay-ms:1000}")
    void purgeExpired() {
        // One indexed, bounded statement. Never touch queued mail or acquire participant locks here.
        jdbc.update("""
                DELETE FROM text_retry_receipt WHERE envelope_id IN (
                    SELECT envelope_id FROM text_retry_receipt WHERE purge_after <= ?
                    ORDER BY purge_after, envelope_id LIMIT 256)
                """, now());
    }

    private record Generations(long sender, long recipient) {}

    String bind(AccountEntity actor, SendEnvelope envelope, String senderPin, TextRetry retry) throws DigitalException {
        // V6 already advances this epoch on every identity replacement. Read fresh scalars, never a cached principal.
        var epoch = jdbc.queryForObject("""
                SELECT s.photo_generation, r.photo_generation FROM account s CROSS JOIN account r
                WHERE s.uuid = ? AND r.uuid = ?
                """, (rs, n) -> new Generations(rs.getLong(1), rs.getLong(2)), actor.getUuid(), envelope.recipientUserId());
        if (epoch.sender != actor.getPhotoGeneration()) {
            throw new DigitalException(HttpStatus.FORBIDDEN, "Account identity has changed. Authenticate again.");
        }
        return digest("D5-text-retry-v1", actor.getUuid(), senderPin, Long.toString(epoch.sender),
                envelope.recipientUserId(), envelope.recipientIdentityKey(), Long.toString(epoch.recipient),
                envelope.recipientDeviceId().toString(), envelope.type().name(), Long.toString(retry.createdAt()),
                envelope.content());
    }

    private static String digest(String... fields) {
        try {
            MessageDigest hash = MessageDigest.getInstance("SHA-256");
            // Length-prefix fields: no ambiguities even if a later wire format permits separators.
            for (String field : fields) {
                byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
                hash.update(ByteBuffer.allocate(Integer.BYTES).putInt(bytes.length).array());
                hash.update(bytes);
            }
            return HexFormat.of().formatHex(hash.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private record Receipt(long id, String username, String digest, long expiresAt) {}

    Envelope replay(String sender, SendEnvelope envelope, TextRetry retry, String digest) throws DigitalException {
        var rows = jdbc.query("""
                SELECT envelope_id, sender_username, request_digest, expires_at FROM text_retry_receipt
                WHERE sender_id = ? AND send_key = ?
                """, (rs, n) -> new Receipt(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getLong(4)), sender, retry.key());
        long now = now(); // If cleanup removed the row before the SELECT, its original timestamp is already too old.
        retry.requireOpen(now);
        if (rows.isEmpty()) return null;
        Receipt receipt = rows.getFirst();
        if (now >= receipt.expiresAt) throw TextRetry.expired();
        if (!receipt.digest.equals(digest)) {
            throw new DigitalException(HttpStatus.CONFLICT, "IDEMPOTENCY_CONFLICT", "Send ID is bound to a different request.");
        }
        return new Envelope(receipt.id, sender, DEVICE_ID, envelope.recipientUserId(), envelope.recipientDeviceId(),
                envelope.type(), envelope.content(), receipt.username);
    }

    void save(Envelope result, TextRetry retry, String digest) throws DigitalException {
        long accepted = now();
        retry.requireOpen(accepted);
        long purgeAfter = retry.createdAt() + TextRetry.WINDOW.toMillis();
        // An ahead-of-server clock must not extend replay past 24h after first acceptance.
        // Keep the digest until the submitted timestamp is itself too old for a first admission.
        long expiresAt = Math.min(accepted + TextRetry.WINDOW.toMillis(), purgeAfter);
        jdbc.update("""
                INSERT INTO text_retry_receipt (envelope_id, sender_id, send_key, request_digest, sender_username,
                    expires_at, purge_after) VALUES (?, ?, ?, ?, ?, ?, ?)
                """, result.id(), result.senderUserId(), retry.key(), digest, result.senderUsername(), expiresAt, purgeAfter);
    }
}
