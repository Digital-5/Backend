package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.UUID;
import java.util.regex.Pattern;

/** The actor argument is the authenticated account ID, not a caller-supplied claim. */
@Service
@Transactional(isolation = Isolation.READ_COMMITTED, noRollbackFor = DigitalException.class)
public class PhotoQueueService {
    private static final long TTL = Duration.ofDays(14).toMillis();
    private static final Pattern HEX_32 = Pattern.compile("[0-9a-f]{64}");
    private static final HexFormat HEX = HexFormat.of();
    private final JdbcTemplate jdbc;
    private final PhotoQueueStorage storage;

    public PhotoQueueService(JdbcTemplate jdbc, Environment config) {
        this.jdbc = jdbc;
        storage = new PhotoQueueStorage(jdbc, config);
    }

    public record Status(long expiresAt, String state, String receipt) {}
    private record Binding(String sender, String recipient, String hash, String proofHash, Status status) {}
    private record Proof(String hash, int pendingBytes) {}
    private record Payload(long expiresAt, byte[] bytes) {}

    public void enable(String user) throws DigitalException {
        if (jdbc.update("""
                UPDATE protocol_device SET photo_enabled = TRUE WHERE user_id = ?
                AND EXISTS (SELECT 1 FROM account WHERE uuid = ?)
                """, user, user) == 0) throw notFound();
    }

    public Status upload(String sender, String recipient, UUID transfer, byte[] ciphertext, String receiptHash)
            throws DigitalException {
        requireHex(receiptHash);
        if (ciphertext == null || ciphertext.length == 0 || transfer == null) throw invalid();
        if (ciphertext.length > 2 * 1024 * 1024) {
            throw new DigitalException(HttpStatus.PAYLOAD_TOO_LARGE, "Photo exceeds 2 MiB.");
        }
        String digest = HEX.formatHex(sha256(ciphertext));
        // Every byte-changing transaction acquires this lock first. Retries, quota tests,
        // payload changes and ledger updates are serialized across application instances.
        long pending = storage.lockUsage();
        long now = storage.now(); // One as-of instant for expiry, admission and the new deadline.
        pending -= storage.reclaimExpired(now);
        var existing = jdbc.query("""
                SELECT sender_id, recipient_id, ciphertext_hash, receipt_hash, expires_at, state, receipt
                FROM photo_transfer WHERE transfer_id = ?
                """, (rs, n) -> new Binding(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                new Status(rs.getLong(5), rs.getString(6), rs.getString(7))), transfer);
        if (!existing.isEmpty()) {
            Binding b = existing.getFirst();
            if (!b.sender.equals(sender) || !b.recipient.equals(recipient) || !b.hash.equals(digest)
                    || !b.proofHash.equals(receiptHash)) {
                throw new DigitalException(HttpStatus.CONFLICT, "Transfer ID is already in use.");
            }
            return b.status;
        }
        requireParticipants(sender, recipient);
        storage.checkAdmission(pending, sender, recipient, ciphertext.length);
        long deadline = now + TTL;
        jdbc.update("""
                INSERT INTO photo_transfer (transfer_id, sender_id, recipient_id, expires_at, receipt_hash,
                    ciphertext_hash, state, ciphertext) VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', ?)
                """, transfer, sender, recipient, deadline, receiptHash, digest, ciphertext);
        storage.adjustUsage(ciphertext.length);
        return new Status(deadline, "QUEUED", null);
    }

    private void requireParticipants(String sender, String recipient) throws DigitalException {
        if (!jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM account WHERE uuid = ?)", Boolean.class, sender)) {
            throw notFound();
        }
        boolean enabled = jdbc.query("""
                SELECT photo_enabled FROM protocol_device JOIN account ON uuid = user_id WHERE user_id = ?
                """, (rs, n) -> rs.getBoolean(1), recipient).stream().findFirst().orElseThrow(PhotoQueueService::notFound);
        if (!enabled) throw new DigitalException(HttpStatus.CONFLICT, "Recipient has not enabled photo transfers.");
    }

    public Status status(String sender, UUID transfer) throws DigitalException {
        Status status = senderStatus(sender, transfer);
        if (status.state.equals("QUEUED") && storage.now() >= status.expiresAt) {
            reclaimExpired();
            return senderStatus(sender, transfer); // A valid concurrent receipt may have won the lock.
        }
        return status;
    }

    private Status senderStatus(String sender, UUID transfer) throws DigitalException {
        return jdbc.query("SELECT expires_at, state, receipt FROM photo_transfer WHERE transfer_id = ? AND sender_id = ?",
                (rs, n) -> new Status(rs.getLong(1), rs.getString(2), rs.getString(3)), transfer, sender)
                .stream().findFirst().orElseThrow(PhotoQueueService::notFound);
    }

    public byte[] download(String recipient, UUID transfer) throws DigitalException {
        var payload = jdbc.query("SELECT expires_at, ciphertext FROM photo_transfer WHERE transfer_id = ? AND recipient_id = ?",
                (rs, n) -> new Payload(rs.getLong(1), rs.getBytes(2)), transfer, recipient)
                .stream().findFirst().orElseThrow(PhotoQueueService::notFound);
        if (payload.bytes != null) {
            if (storage.now() < payload.expiresAt) return payload.bytes;
            reclaimExpired();
        }
        // Commit any housekeeping even though the request is denied (checked DigitalException).
        throw new DigitalException(HttpStatus.GONE, "Photo is no longer available.");
    }

    public void acknowledge(String recipient, UUID transfer, String receipt) throws DigitalException {
        requireHex(receipt);
        storage.lockUsage();
        Proof proof = jdbc.query("""
                SELECT receipt_hash, COALESCE(OCTET_LENGTH(ciphertext), 0) FROM photo_transfer
                WHERE transfer_id = ? AND recipient_id = ?
                """, (rs, n) -> new Proof(rs.getString(1), rs.getInt(2)), transfer, recipient)
                .stream().findFirst().orElseThrow(PhotoQueueService::notFound);
        if (!MessageDigest.isEqual(HEX.parseHex(proof.hash), sha256(HEX.parseHex(receipt)))) throw invalid();
        jdbc.update("""
                UPDATE photo_transfer SET state = 'DELIVERED', receipt = ?, ciphertext = NULL
                WHERE transfer_id = ? AND state <> 'DELIVERED'
                """, receipt, transfer);
        storage.adjustUsage(-proof.pendingBytes);
    }

    void reclaimExpired() {
        storage.lockUsage();
        storage.reclaimExpired(storage.now());
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void requireHex(String value) throws DigitalException {
        if (value == null || !HEX_32.matcher(value).matches()) throw invalid();
    }

    private static DigitalException notFound() {
        return new DigitalException(HttpStatus.NOT_FOUND, "Photo or messaging account not found.");
    }

    private static DigitalException invalid() {
        return new DigitalException(HttpStatus.BAD_REQUEST, "Invalid photo transfer or receipt.");
    }
}