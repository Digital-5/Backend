package com.digital5.service;

import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Transactional(isolation = Isolation.READ_COMMITTED)
public class DeliveryGrantService {
    private static final int REQUESTS_PER_HOUR = 10;
    private static final int MAX_INCOMING = 64;
    private final JdbcTemplate jdbc;
    private final AccountAccessPolicy access;

    public record Incoming(String senderId, String username, String requestId) {}

    public record Blocked(String senderId, String username) {}

    private record Participant(long generation, short status, boolean suspended, boolean legacyPending) {
        boolean active(AccountAccessPolicy policy) {
            return policy.canUseApp(status, suspended, legacyPending);
        }

        void requireCurrent(AccountEntity actor, AccountAccessPolicy policy) throws DigitalException {
            if (generation != actor.getIdentityGeneration()) throw identityChanged();
            if (!active(policy)) throw AccountAccessPolicy.denied();
        }
    }

    private static final RowMapper<Participant> PARTICIPANT = (rs, n) ->
            new Participant(rs.getLong(1), rs.getShort(2), rs.getBoolean(3), rs.getBoolean(4));

    public List<Incoming> incoming(AccountEntity recipient) throws DigitalException {
        lockForGrant(recipient, recipient.getUuid());
        var policy = access.snapshot();
        var visible = new ArrayList<Incoming>();
        jdbc.query("""
                SELECT r.sender_id, a.username, r.request_id, a.status, a.suspended, a.legacy_pending
                FROM delivery_request r JOIN account a ON a.uuid = r.sender_id
                JOIN protocol_device d ON d.user_id = r.sender_id
                WHERE r.recipient_id = ? AND NOT r.blocked ORDER BY a.username, r.sender_id
                """, rs -> {
            if (policy.canUseApp(rs.getShort(4), rs.getBoolean(5), rs.getBoolean(6))) {
                visible.add(new Incoming(rs.getString(1), rs.getString(2), rs.getString(3)));
            }
        }, recipient.getUuid());
        return visible;
    }

    public List<Blocked> blocked(AccountEntity recipient) throws DigitalException {
        lockForGrant(recipient, recipient.getUuid());
        return jdbc.query("""
                SELECT r.sender_id, a.username
                FROM delivery_request r JOIN account a ON a.uuid = r.sender_id
                WHERE r.recipient_id = ? AND r.blocked ORDER BY a.username, r.sender_id
                """, (rs, n) -> new Blocked(rs.getString(1), rs.getString(2)), recipient.getUuid());
    }

    public void request(AccountEntity sender, String recipient) throws DigitalException {
        String from = sender.getUuid();
        if (from.equals(recipient)) throw ProtocolEncoding.invalid("request recipient");
        lockForGrant(sender, recipient);
        // Charge even duplicate and suppressed POSTs; declining/revoking cannot reset a sender's budget.
        long now = System.currentTimeMillis();
        int charged = jdbc.update("""
                UPDATE account SET request_count = CASE WHEN request_window_end <= ? THEN 1 ELSE request_count + 1 END,
                    request_window_end = CASE WHEN request_window_end <= ? THEN ? ELSE request_window_end END
                WHERE uuid = ? AND (request_window_end <= ? OR request_count < ?)
                """, now, now, now + Duration.ofHours(1).toMillis(), from, now, REQUESTS_PER_HOUR);
        if (charged == 0) throw limited();
        if (!isProtected(jdbc, recipient) || hasGrant(jdbc, recipient, from) || jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM delivery_request WHERE recipient_id = ? AND sender_id = ?)
                """, Boolean.class, recipient, from)) return;
        if (jdbc.queryForObject("SELECT COUNT(*) FROM delivery_request WHERE recipient_id = ? AND NOT blocked",
                Long.class, recipient) >= MAX_INCOMING) throw limited();
        jdbc.update("INSERT INTO delivery_request (recipient_id, sender_id, blocked) VALUES (?, ?, FALSE)", recipient, from);
    }

    private static DigitalException limited() {
        return new DigitalException(HttpStatus.TOO_MANY_REQUESTS, "Contact request limit reached. Try later.");
    }

    public void accept(AccountEntity recipient, String sender, String requestId) throws DigitalException {
        UUID version = requireUuid(requestId);
        lockForGrant(recipient, sender);
        String owner = recipient.getUuid();
        int consumed = jdbc.update("""
                DELETE FROM delivery_request
                WHERE recipient_id = ? AND sender_id = ? AND request_id = ? AND NOT blocked
                """, owner, sender, version);
        if (consumed != 1) {
            throw new DigitalException(HttpStatus.CONFLICT, "STALE_DELIVERY_REQUEST", "This request is no longer pending.");
        }
        grantLocked(owner, sender);
    }

    public void decline(AccountEntity recipient, String sender) throws DigitalException {
        lockParticipants(recipient, sender);
        jdbc.update("DELETE FROM delivery_request WHERE recipient_id = ? AND sender_id = ? AND NOT blocked", recipient.getUuid(), sender);
    }

    public void block(AccountEntity recipient, String sender) throws DigitalException {
        String owner = recipient.getUuid();
        lockParticipants(recipient, sender);
        jdbc.update("DELETE FROM delivery_grant WHERE recipient_id = ? AND sender_id = ?", owner, sender);
        if (jdbc.update("UPDATE delivery_request SET blocked = TRUE WHERE recipient_id = ? AND sender_id = ?", owner, sender) == 0) {
            jdbc.update("INSERT INTO delivery_request (recipient_id, sender_id, blocked) VALUES (?, ?, TRUE)", owner, sender);
        }
    }

    public void unblock(AccountEntity recipient, String sender) throws DigitalException {
        lockParticipants(recipient, sender);
        jdbc.update("DELETE FROM delivery_request WHERE recipient_id = ? AND sender_id = ? AND blocked",
                recipient.getUuid(), sender);
    }

    public boolean protectedInbox(AccountEntity recipient) throws DigitalException {
        lockForGrant(recipient, recipient.getUuid());
        return isProtected(jdbc, recipient.getUuid());
    }

    public void protect(AccountEntity recipient) throws DigitalException {
        lockForGrant(recipient, recipient.getUuid());
        jdbc.update("UPDATE account SET protected_inbox = TRUE WHERE uuid = ?", recipient.getUuid());
    }

    private static boolean isProtected(JdbcTemplate jdbc, String recipient) {
        return jdbc.queryForObject("SELECT protected_inbox FROM account WHERE uuid = ?", Boolean.class, recipient);
    }

    public boolean allowed(AccountEntity recipient, String sender) throws DigitalException {
        lockForGrant(recipient, sender);
        return hasGrant(jdbc, recipient.getUuid(), sender);
    }

    public void grant(AccountEntity recipient, String sender) throws DigitalException {
        lockForGrant(recipient, sender);
        jdbc.update("DELETE FROM delivery_request WHERE recipient_id = ? AND sender_id = ?", recipient.getUuid(), sender);
        grantLocked(recipient.getUuid(), sender);
    }

    private void grantLocked(String recipient, String sender) {
        if (!hasGrant(jdbc, recipient, sender)) {
            jdbc.update("INSERT INTO delivery_grant (recipient_id, sender_id) VALUES (?, ?)", recipient, sender);
        }
    }

    public void revoke(AccountEntity recipient, String sender) throws DigitalException {
        lockParticipants(recipient, sender);
        jdbc.update("DELETE FROM delivery_grant WHERE recipient_id = ? AND sender_id = ?", recipient.getUuid(), sender);
    }

    /** Call only inside successful transfer completion, under its account lock, never on ordinary prekey rotation. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void identityReplaced(String accountId) {
        if (jdbc.update("UPDATE account SET identity_generation = identity_generation + 1 WHERE uuid = ?", accountId) != 1) {
            throw new IllegalStateException("Replaced account missing");
        }
        jdbc.update("DELETE FROM delivery_grant WHERE recipient_id = ? OR sender_id = ?", accountId, accountId);
        // Pending contact is identity-bound; retain account blocks and opt-in across either participant's move.
        jdbc.update("DELETE FROM delivery_request WHERE (recipient_id = ? OR sender_id = ?) AND NOT blocked", accountId, accountId);
    }

    private void lockForGrant(AccountEntity actor, String peer) throws DigitalException {
        var participant = lockParticipants(actor, peer);
        if (!actor.getUuid().equals(peer) && !participant.active(access)) throw notFound();
    }

    // Caller holds both stable account rows in UUID order through commit. Read the generation from
    // SQL, never a JPA first-level cache that may contain the earlier authenticated snapshot.
    static void requireForAdmission(JdbcTemplate jdbc, AccountEntity sender, String recipient) throws DigitalException {
        long generation = jdbc.queryForObject("SELECT identity_generation FROM account WHERE uuid = ?", Long.class, sender.getUuid());
        if (generation != sender.getIdentityGeneration()) throw identityChanged();
        boolean blocked = jdbc.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM delivery_request WHERE recipient_id = ? AND sender_id = ? AND blocked)
                """, Boolean.class, recipient, sender.getUuid());
        if (blocked || (isProtected(jdbc, recipient) && !hasGrant(jdbc, recipient, sender.getUuid()))) {
            throw new DigitalException(HttpStatus.FORBIDDEN, "Recipient has not granted delivery.");
        }
    }

    // Accepted mail needs a current, active recipient, not a live grant or an unlocked transfer.
    static void lockCurrentInbox(JdbcTemplate jdbc, AccountEntity actor, AccountAccessPolicy access) throws DigitalException {
        var current = jdbc.query("""
                SELECT identity_generation, status, suspended, legacy_pending FROM account WHERE uuid = ? FOR UPDATE
                """, PARTICIPANT, actor.getUuid()).stream().findFirst().orElseThrow(DeliveryGrantService::identityChanged);
        current.requireCurrent(actor, access);
    }

    private static boolean hasGrant(JdbcTemplate jdbc, String recipient, String sender) {
        return jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM delivery_grant WHERE recipient_id = ? AND sender_id = ?)",
                Boolean.class, recipient, sender);
    }

    // A recipient can still decline, revoke, block or unblock an inactive peer.
    private Participant lockParticipants(AccountEntity actor, String peer) throws DigitalException {
        // Lock stable account rows, not a possibly absent grant. Same UUID order as bundle and transfer checks.
        String id = actor.getUuid();
        requireUuid(id);
        requireUuid(peer);
        int order = id.compareTo(peer);
        var first = lockAccount(order <= 0 ? id : peer);
        var second = order == 0 ? first : lockAccount(order < 0 ? peer : id);
        (order <= 0 ? first : second).requireCurrent(actor, access);
        return order <= 0 ? second : first;
    }

    private Participant lockAccount(String id) throws DigitalException {
        return jdbc.query("""
                SELECT identity_generation, status, suspended, legacy_pending FROM account WHERE uuid = ?
                AND EXISTS (SELECT 1 FROM protocol_device WHERE user_id = account.uuid) FOR UPDATE
                """, PARTICIPANT, id).stream().findFirst().orElseThrow(DeliveryGrantService::notFound);
    }

    private static DigitalException notFound() {
        return new DigitalException(HttpStatus.NOT_FOUND, "Messaging account not found.");
    }

    private static DigitalException identityChanged() {
        return new DigitalException(HttpStatus.FORBIDDEN, "Account identity has changed. Authenticate again.");
    }

    private static UUID requireUuid(String value) throws DigitalException {
        if (value == null || value.length() != 36) throw ProtocolEncoding.invalid("UUID");
        try {
            UUID uuid = UUID.fromString(value);
            if (uuid.toString().equals(value)) return uuid;
        } catch (IllegalArgumentException ignored) {
            // Reject malformed and non-canonical UUIDs alike.
        }
        throw ProtocolEncoding.invalid("UUID");
    }
}
