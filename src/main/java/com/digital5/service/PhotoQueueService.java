package com.digital5.service;

import com.digital5.entity.AccountEntity;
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

/** The actor is the account snapshot authenticated by the filter, never a caller-supplied claim. */
@Service
@Transactional(isolation = Isolation.READ_COMMITTED, noRollbackFor = DigitalException.class)
public class PhotoQueueService {
    private static final long TTL = Duration.ofDays(14).toMillis();
    private static final Pattern HEX_32 = Pattern.compile("[0-9a-f]{64}");
    private static final HexFormat HEX = HexFormat.of();
    private final JdbcTemplate jdbc;
    private final PhotoQueueStorage storage;
    private final TransferLock transfers;
    private final DatabaseClock clock;
    private final AccountAccessPolicy access;

    public PhotoQueueService(JdbcTemplate jdbc, Environment config, TransferLock transfers, DatabaseClock clock,
                             AccountAccessPolicy access) {
        this.transfers = transfers;
        this.jdbc = jdbc;
        this.clock = clock;
        this.access = access;
        storage = new PhotoQueueStorage(jdbc, config);
    }

    public record Status(long expiresAt, String state, String receipt) {}
    private record Binding(String sender, String recipient, String hash, String proofHash,
                           long senderGeneration, long recipientGeneration) {}
    private record RecipientDevice(String identityKey, boolean enabled) {}
    private record Proof(String hash, int pendingBytes) {}
    private record Payload(long expiresAt, byte[] bytes) {}
    private record LockedAccount(long generation, short status, boolean suspended, boolean legacyPending) {}

    public void enable(AccountEntity actor) throws DigitalException {
        String user = actor.getUuid();
        lockActor(actor);
        transfers.requireUnlocked(user);
        if (jdbc.update("""
                UPDATE protocol_device SET photo_enabled = TRUE WHERE user_id = ?
                """, user) == 0) throw notFound();
    }

    public Status upload(AccountEntity actor, String recipient, String recipientIdentityKey, UUID transfer,
                         byte[] ciphertext, String receiptHash) throws DigitalException {
        return upload(actor, recipient, recipientIdentityKey, transfer, ciphertext, receiptHash, false);
    }

    public Status upload(AccountEntity actor, String recipient, String recipientIdentityKey, UUID transfer,
                         byte[] ciphertext, String receiptHash, boolean staged) throws DigitalException {
        requireHex(receiptHash);
        if (ciphertext == null || ciphertext.length == 0 || transfer == null) throw invalid();
        if (ciphertext.length > 2 * 1024 * 1024) {
            throw new DigitalException(HttpStatus.PAYLOAD_TOO_LARGE, "Photo exceeds 2 MiB.");
        }
        String digest = HEX.formatHex(sha256(ciphertext));
        String sender = actor.getUuid();
        // Same account-lock order as protocol sends/bundle requests. Never acquire an
        // account lock while holding the usage lock (the sweeper needs only usage).
        long recipientGeneration;
        if (sender.compareTo(recipient) <= 0) {
            lockActor(actor);
            recipientGeneration = sender.equals(recipient) ? actor.getPhotoGeneration() : lockGeneration(recipient, false);
        } else {
            recipientGeneration = lockGeneration(recipient, false);
            lockActor(actor);
        }
        transfers.requireUnlocked(sender, recipient);
        // Check the sender's pin before returning even an existing binding or changing any bytes.
        var device = jdbc.query("SELECT identity_key, photo_enabled FROM protocol_device WHERE user_id = ?",
                (rs, n) -> new RecipientDevice(rs.getString(1), rs.getBoolean(2)), recipient)
                .stream().findFirst().orElseThrow(PhotoQueueService::notFound);
        ProtocolEncoding.requireRecipientIdentity(recipientIdentityKey, device.identityKey());
        long pending = storage.lockUsage();
        long now = clock.now(); // One as-of instant for expiry, admission and the new deadline.
        var existing = jdbc.query("""
                SELECT sender_id, recipient_id, ciphertext_hash, receipt_hash,
                       sender_generation, recipient_generation
                FROM photo_transfer WHERE transfer_id = ?
                """, (rs, n) -> new Binding(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getLong(5), rs.getLong(6)), transfer);
        if (!existing.isEmpty()) {
            Binding b = existing.getFirst();
            if (!b.sender.equals(sender) || !b.recipient.equals(recipient) || !b.hash.equals(digest)
                    || b.senderGeneration != actor.getPhotoGeneration() || b.recipientGeneration != recipientGeneration
                    || !b.proofHash.equals(receiptHash)) {
                throw new DigitalException(HttpStatus.CONFLICT, "Transfer ID is already in use.");
            }
            // An exact retry observes the existing transfer, not a new admission.
            return status(actor, transfer);
        }
        DeliveryGrantService.requireForAdmission(jdbc, actor, recipient);
        if (!device.enabled()) throw new DigitalException(HttpStatus.CONFLICT, "Recipient has not enabled photo transfers.");
        pending -= storage.reclaimExpired(now);
        storage.checkAdmission(pending, sender, recipient, ciphertext.length);
        long deadline = now + TTL;
        jdbc.update("""
                INSERT INTO photo_transfer (transfer_id, sender_id, recipient_id, expires_at, receipt_hash,
                    ciphertext_hash, state, ciphertext, sender_generation, recipient_generation, staged)
                VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', ?, ?, ?, ?)
                """, transfer, sender, recipient, deadline, receiptHash, digest, ciphertext,
                actor.getPhotoGeneration(), recipientGeneration, staged);
        storage.adjustUsage(ciphertext.length);
        return new Status(deadline, "QUEUED", null);
    }

    /** Runs in the envelope transaction under both account locks. Never restore or extend the bytes. */
    void admitDescriptor(AccountEntity sender, String recipient, UUID transfer) throws DigitalException {
        // Match even legacy, already admitted and expired rows: a ratchet send can outlive the payload.
        if (jdbc.update("""
                UPDATE photo_transfer SET staged = FALSE
                WHERE transfer_id = ? AND sender_id = ? AND recipient_id = ?
                  AND sender_generation = ?
                  AND sender_generation = (SELECT photo_generation FROM account WHERE uuid = sender_id)
                  AND recipient_generation = (SELECT photo_generation FROM account WHERE uuid = recipient_id)
                """, transfer, sender.getUuid(), recipient, sender.getPhotoGeneration()) == 0) throw notFound();
    }

    private long lockGeneration(String user, boolean actor) throws DigitalException {
        var account = jdbc.query("""
                SELECT photo_generation, status, suspended, legacy_pending FROM account WHERE uuid = ? FOR UPDATE
                """, (rs, n) -> new LockedAccount(rs.getLong(1), rs.getShort(2), rs.getBoolean(3), rs.getBoolean(4)),
                user).stream().findFirst().orElseThrow(PhotoQueueService::notFound);
        if (!access.canUseApp(account.status(), account.suspended(), account.legacyPending())) {
            throw actor ? AccountAccessPolicy.denied() : notFound();
        }
        return account.generation();
    }

    private void lockActor(AccountEntity actor) throws DigitalException {
        if (lockGeneration(actor.getUuid(), true) != actor.getPhotoGeneration()) {
            throw new DigitalException(HttpStatus.UNAUTHORIZED, "Photo authorization is no longer current.");
        }
    }

    public Status status(AccountEntity sender, UUID transfer) throws DigitalException {
        lockActor(sender);
        Status status = senderStatus(sender, transfer);
        if (status.state.equals("QUEUED") && clock.now() >= status.expiresAt) {
            reclaimExpired();
            return senderStatus(sender, transfer); // A valid concurrent receipt may have won the lock.
        }
        return status;
    }

    private Status senderStatus(AccountEntity sender, UUID transfer) throws DigitalException {
        return jdbc.query("""
                SELECT expires_at, state, receipt FROM photo_transfer
                WHERE transfer_id = ? AND sender_id = ? AND sender_generation = ?
                """,
                (rs, n) -> new Status(rs.getLong(1), rs.getString(2), rs.getString(3)), transfer, sender.getUuid(), sender.getPhotoGeneration())
                .stream().findFirst().orElseThrow(PhotoQueueService::notFound);
    }

    public byte[] download(AccountEntity recipient, UUID transfer) throws DigitalException {
        lockActor(recipient);
        var payload = jdbc.query("""
                SELECT expires_at, ciphertext FROM photo_transfer
                WHERE transfer_id = ? AND recipient_id = ? AND recipient_generation = ? AND NOT staged
                """,
                (rs, n) -> new Payload(rs.getLong(1), rs.getBytes(2)), transfer, recipient.getUuid(), recipient.getPhotoGeneration())
                .stream().findFirst().orElseThrow(PhotoQueueService::notFound);
        if (payload.bytes != null) {
            if (clock.now() < payload.expiresAt) return payload.bytes;
            reclaimExpired();
        }
        // Commit any housekeeping even though the request is denied (checked DigitalException).
        throw new DigitalException(HttpStatus.GONE, "Photo is no longer available.");
    }

    public void acknowledge(AccountEntity recipient, UUID transfer, String receipt) throws DigitalException {
        lockActor(recipient);
        requireHex(receipt);
        storage.lockUsage();
        Proof proof = jdbc.query("""
                SELECT receipt_hash, COALESCE(OCTET_LENGTH(ciphertext), 0) FROM photo_transfer
                WHERE transfer_id = ? AND recipient_id = ? AND recipient_generation = ? AND NOT staged
                """, (rs, n) -> new Proof(rs.getString(1), rs.getInt(2)), transfer, recipient.getUuid(), recipient.getPhotoGeneration())
                .stream().findFirst().orElseThrow(PhotoQueueService::notFound);
        if (!MessageDigest.isEqual(HEX.parseHex(proof.hash), sha256(HEX.parseHex(receipt)))) throw invalid();
        jdbc.update("""
                UPDATE photo_transfer SET state = 'DELIVERED', receipt = ?, ciphertext = NULL
                WHERE transfer_id = ? AND state <> 'DELIVERED'
                """, receipt, transfer);
        storage.adjustUsage(-proof.pendingBytes);
    }

    /** Called only under the recipient account lock, so new admissions cannot race approval. */
    boolean hasPendingIncoming(String recipient) {
        // Resolve expiry under the ledger lock before the single pending-state read.
        reclaimExpired();
        return jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM photo_transfer WHERE recipient_id = ? AND state = 'QUEUED' AND NOT staged)
                """, Boolean.class, recipient);
    }

    void expireStagedFor(String account) {
        storage.lockUsage();
        storage.reclaimStagedFor(account);
    }

    void reclaimExpired() {
        storage.lockUsage();
        storage.reclaimExpired(clock.now());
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