package com.digital5.service;

import com.digital5.data.models.ProtocolWire.MessageType;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

@SpringBootTest(properties = {
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password=",
        "spring.datasource.url=jdbc:h2:mem:delivery_grants;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
        "D5_FIREBASE_PROJECT_ID="
})
class DeliveryGrantServiceTest extends MessagingFixture {
    @Autowired AccountRepository accounts;
    @Autowired TransactionTemplate tx;
    @Autowired AccountService auth;
    @Autowired ProtocolMessageService messages;
    @Autowired DeliveryGrantService grants;
    @Autowired PhotoQueueService photos;
    @MockitoBean PublicKeyService signatures;
    private AccountEntity sender, recipient;

    @BeforeEach
    void registerParticipants() throws Exception {
        sender = newMessagingAccount();
        recipient = newMessagingAccount();
        grants.protect(sender);
        grants.protect(recipient);
    }

    @Test
    void grantsAreOneWayIdempotentAndRequireRegisteredParticipants() throws Exception {
        String from = sender.getUuid(), to = recipient.getUuid();
        assertFalse(grants.allowed(recipient, from));
        grants.grant(recipient, from);
        grants.grant(recipient, from);
        assertTrue(grants.allowed(recipient, from));
        assertFalse(grants.allowed(sender, to));
        assertFalse(grants.allowed(recipient, to));
        grants.revoke(recipient, from);
        grants.revoke(recipient, from);
        assertFalse(grants.allowed(recipient, from));
        assertEquals(HttpStatus.BAD_REQUEST, assertThrows(DigitalException.class,
                () -> grants.grant(recipient, "1-2-3-4-5")).getStatusCode());
        jdbc.update("DELETE FROM protocol_device WHERE user_id = ?", from);
        assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                () -> grants.grant(recipient, from)).getStatusCode());
        assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                () -> grants.grant(sender, to)).getStatusCode());
    }

    @Test
    void replacementRequiresFreshGrantsAndRejectsRequestsAuthenticatedBeforeIt() throws Exception {
        String from = sender.getUuid(), to = recipient.getUuid();
        grants.grant(recipient, from);
        grants.grant(sender, to);
        grants.grant(sender, from);
        tx.executeWithoutResult(status -> {
            grants.identityReplaced(from);
            status.setRollbackOnly(); // Failed completion is not a committed replacement.
        });
        assertTrue(grants.allowed(sender, to));
        assertTrue(grants.allowed(recipient, from));
        assertTrue(grants.allowed(sender, from));

        // Completion will invoke the hook in the same transaction as replacing keys.
        tx.executeWithoutResult(status -> grants.identityReplaced(from));
        AccountEntity moved = accounts.findById(from).orElseThrow();
        assertFalse(grants.allowed(recipient, from));
        assertFalse(grants.allowed(moved, to));
        assertFalse(grants.allowed(moved, from));
        forbidden(() -> grants.grant(sender, to));
        grants.grant(moved, to);
        forbidden(() -> grants.revoke(sender, to));
        assertTrue(grants.allowed(moved, to));
        grants.grant(recipient, from); // Fresh consent must not allow an already-authenticated old request.
        forbidden(() -> messages.send(sender, envelope(to, MessageType.RATCHET), null, null));
        photos.enable(recipient);
        forbidden(() -> photos.upload(sender, to, FIXTURE_IDENTITY, UUID.randomUUID(), new byte[]{1}, "00".repeat(32)));
        messages.send(moved, envelope(to, MessageType.RATCHET), null, null);
    }

    @Test
    void verifyingAnOldSigningKeyCannotAuthenticateTheReplacementGeneration() throws Exception {
        String id = sender.getUuid();
        jdbc.update("""
                INSERT INTO keys (uuid, identity_key, prekey, prekey_signature, kemkey, kemkey_signature)
                VALUES (?, ?, 'signed', 'sig', 'kem', 'sig')
                """, id, id);
        try (var otherInstance = Executors.newSingleThreadExecutor()) {
            when(signatures.verifySignature(org.mockito.ArgumentMatchers.eq(id), org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString())).thenAnswer(call -> {
                // Pause at the point where verification has read the old signing key but the
                // filter hasn't received its principal. Completion uses a different DB connection.
                assertEquals(id, jdbc.queryForObject("SELECT identity_key FROM keys WHERE uuid = ?", String.class, id));
                otherInstance.submit(() -> tx.executeWithoutResult(status -> {
                    grants.identityReplaced(id);
                    jdbc.update("UPDATE keys SET identity_key = ? WHERE uuid = ?", "new-" + id, id);
                })).get(5, TimeUnit.SECONDS);
                return true;
            });
            var enc = Base64.getUrlEncoder().withoutPadding();
            long now = System.currentTimeMillis() / 1000;
            var token = enc.encodeToString("{\"alg\":\"XEdDSA\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8)) + "."
                    + enc.encodeToString(("{\"sub\":\"%s\",\"iat\":%d,\"exp\":%d}".formatted(id, now, now + 60)).getBytes(StandardCharsets.UTF_8)) + ".aa";
            var oldRequest = auth.authenticateUser(token);
            forbidden(() -> grants.grant(oldRequest, recipient.getUuid()));
        }
    }

    @Test
    void moveClearsIncomingAndOutgoingRequestsButRetainsBlocksAndPolicy() throws Exception {
        AccountEntity blocked = newMessagingAccount();
        grants.block(recipient, blocked.getUuid());
        grants.request(sender, recipient.getUuid());
        grants.request(recipient, sender.getUuid());
        assertEquals(1, grants.incoming(recipient).size());
        assertEquals(1, grants.incoming(sender).size());
        tx.executeWithoutResult(status -> grants.identityReplaced(recipient.getUuid()));
        var moved = accounts.findById(recipient.getUuid()).orElseThrow();
        assertTrue(grants.protectedInbox(moved));
        assertTrue(grants.incoming(moved).isEmpty());
        assertTrue(grants.incoming(sender).isEmpty());
        assertEquals(List.of(new DeliveryGrantService.Blocked(blocked.getUuid(), blocked.getUsername())),
                grants.blocked(moved));
        forbidden(() -> grants.protect(recipient));
        forbidden(() -> grants.request(recipient, sender.getUuid()));
        forbidden(() -> grants.block(recipient, sender.getUuid()));
        forbidden(() -> grants.blocked(recipient));
        forbidden(() -> grants.unblock(recipient, blocked.getUuid()));
        grants.request(blocked, moved.getUuid());
        assertTrue(grants.incoming(moved).isEmpty());
    }

    @Test
    @Transactional
    void graceExpiryHidesOnlyIneligibleRequestSenders() throws Exception {
        String to = recipient.getUuid();
        grants.request(sender, to);
        var verified = grants.incoming(recipient);
        var legacy = newMessagingAccount();
        jdbc.update("UPDATE account SET status = 0, legacy_pending = TRUE WHERE uuid = ?", legacy.getUuid());
        jdbc.update("UPDATE admission_state SET grace_until = ? WHERE id = 1", Long.MAX_VALUE);
        grants.request(legacy, to);
        assertEquals(2, grants.incoming(recipient).size());

        jdbc.update("UPDATE admission_state SET grace_until = 0 WHERE id = 1");
        assertEquals(verified, grants.incoming(recipient));
    }

    @Test
    void approvalFromBeforeASenderMoveCannotConsumeTheReplacementRequest() throws Exception {
        String from = sender.getUuid(), to = recipient.getUuid();
        grants.request(sender, to);
        String original = grants.incoming(recipient).getFirst().requestId();
        tx.executeWithoutResult(status -> grants.identityReplaced(from));
        stale(() -> grants.accept(recipient, from, original));
        assertFalse(grants.allowed(recipient, from));

        grants.request(accounts.findById(from).orElseThrow(), to);
        var fresh = grants.incoming(recipient).getFirst();
        assertNotEquals(original, fresh.requestId());
        stale(() -> grants.accept(recipient, from, original));
        assertFalse(grants.allowed(recipient, from));
        assertEquals(List.of(fresh), grants.incoming(recipient));

        grants.accept(recipient, from, fresh.requestId());
        assertTrue(grants.allowed(recipient, from));
        assertTrue(grants.incoming(recipient).isEmpty());
    }

    @Test
    void duplicateApprovalCannotUndoRevocationOrOverrideABlock() throws Exception {
        String from = sender.getUuid(), to = recipient.getUuid();
        grants.request(sender, to);
        String accepted = grants.incoming(recipient).getFirst().requestId();
        grants.accept(recipient, from, accepted);
        stale(() -> grants.accept(recipient, from, accepted));
        assertTrue(grants.allowed(recipient, from));
        grants.revoke(recipient, from);
        stale(() -> grants.accept(recipient, from, accepted));
        assertFalse(grants.allowed(recipient, from));

        grants.request(sender, to);
        String blocked = grants.incoming(recipient).getFirst().requestId();
        grants.block(recipient, from);
        stale(() -> grants.accept(recipient, from, blocked));
        assertFalse(grants.allowed(recipient, from));
        grants.request(sender, to);
        assertTrue(grants.incoming(recipient).isEmpty());
    }

    @Test
    void upgradeAssignsDistinctIdsToPendingV11RequestsAndPreservesBlocks() {
        try (var db = new SingleConnectionDataSource(
                "jdbc:h2:mem:delivery_request_upgrade;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE", true)) {
            var legacy = new JdbcTemplate(db);
            Flyway.configure().dataSource(db).target("11").load().migrate();
            String from = sender.getUuid(), to = recipient.getUuid(), blocked = UUID.randomUUID().toString();
            for (String id : List.of(from, to, blocked)) {
                legacy.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, 0, 1)", id, id);
            }
            legacy.update("""
                    INSERT INTO delivery_request (recipient_id, sender_id, blocked)
                    VALUES (?, ?, FALSE), (?, ?, FALSE), (?, ?, TRUE)
                    """, to, from, from, to, to, blocked);

            Flyway.configure().dataSource(db).target("12").load().migrate();
            assertEquals(2, legacy.queryForObject(
                    "SELECT COUNT(DISTINCT request_id) FROM delivery_request WHERE NOT blocked", Integer.class));
            assertTrue(legacy.queryForObject("SELECT blocked FROM delivery_request WHERE recipient_id = ? AND sender_id = ?",
                    Boolean.class, to, blocked));
        }
    }

    @Test
    void fullRequestInboxRefusesNewSendersWithoutEvictingOthers() throws Exception {
        for (int i = 0; i < 64; i++) grants.request(newMessagingAccount(), recipient.getUuid());
        var before = grants.incoming(recipient);
        assertEquals(64, before.size());
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, assertThrows(DigitalException.class,
                () -> grants.request(sender, recipient.getUuid())).getStatusCode());
        assertEquals(before, grants.incoming(recipient));
        grants.decline(recipient, before.getFirst().senderId());
        grants.request(sender, recipient.getUuid());
        assertTrue(grants.incoming(recipient).stream().anyMatch(r -> r.senderId().equals(sender.getUuid())));
    }

    @Test
    void listBlockedReturnsOnlyBlockedSendersOrderedByUsername() throws Exception {
        assertTrue(grants.blocked(recipient).isEmpty());
        String first = UUID.randomUUID().toString(), second = UUID.randomUUID().toString();
        String lowId = first.compareTo(second) < 0 ? first : second;
        String highId = first.compareTo(second) < 0 ? second : first;
        addAccount(lowId, true);
        addAccount(highId, true);
        String zulu = "zulu-" + lowId, alpha = "alpha-" + highId;
        jdbc.update("UPDATE account SET username = ? WHERE uuid = ?", zulu, lowId);
        jdbc.update("UPDATE account SET username = ? WHERE uuid = ?", alpha, highId);

        AccountEntity granted = newMessagingAccount();
        grants.grant(recipient, granted.getUuid());
        grants.request(sender, recipient.getUuid());
        grants.block(sender, recipient.getUuid()); // Reverse block belongs to sender, not recipient.

        grants.block(recipient, lowId);
        grants.block(recipient, highId);
        assertEquals(List.of(
                new DeliveryGrantService.Blocked(highId, alpha),
                new DeliveryGrantService.Blocked(lowId, zulu)
        ), grants.blocked(recipient));

        grants.grant(recipient, highId);
        assertEquals(List.of(new DeliveryGrantService.Blocked(lowId, zulu)), grants.blocked(recipient));
    }

    @Test
    void unblockRemovesBlockWithoutGrantingAndAllowsFreshContactRequests() throws Exception {
        String from = sender.getUuid(), to = recipient.getUuid();
        grants.request(sender, to);
        String original = grants.incoming(recipient).getFirst().requestId();
        grants.block(recipient, from);
        assertEquals(List.of(new DeliveryGrantService.Blocked(from, sender.getUsername())), grants.blocked(recipient));
        assertTrue(grants.incoming(recipient).isEmpty());
        assertFalse(grants.allowed(recipient, from));

        grants.request(sender, to); // Suppressed while blocked.
        assertTrue(grants.incoming(recipient).isEmpty());

        grants.unblock(recipient, from);
        assertTrue(grants.blocked(recipient).isEmpty());
        assertFalse(grants.allowed(recipient, from));
        assertEquals(0, jdbc.queryForObject(
                "SELECT COUNT(*) FROM delivery_grant WHERE recipient_id = ? AND sender_id = ?",
                Integer.class, to, from));
        forbidden(() -> messages.send(sender, envelope(to, MessageType.RATCHET), null, null));

        // Unblock is idempotent when already unblocked or never blocked.
        grants.unblock(recipient, from);
        AccountEntity neverBlocked = newMessagingAccount();
        grants.unblock(recipient, neverBlocked.getUuid());
        assertFalse(grants.allowed(recipient, from));
        assertFalse(grants.allowed(recipient, neverBlocked.getUuid()));

        // Post-unblock contact request is re-admitted with a fresh request ID.
        grants.request(sender, to);
        var pending = grants.incoming(recipient);
        assertEquals(1, pending.size());
        var fresh = pending.getFirst();
        assertEquals(from, fresh.senderId());
        assertNotEquals(original, fresh.requestId());
        stale(() -> grants.accept(recipient, from, original));

        // Unblock does not disturb a pending non-blocked request or create a grant.
        grants.unblock(recipient, from);
        assertEquals(List.of(fresh), grants.incoming(recipient));
        assertFalse(grants.allowed(recipient, from));

        grants.accept(recipient, from, fresh.requestId());
        assertTrue(grants.allowed(recipient, from));
        messages.send(sender, envelope(to, MessageType.RATCHET), null, null);
    }

    @Test
    void unblockHandlesInactivePeersAndValidatesParticipants() throws Exception {
        AccountEntity suspended = newMessagingAccount();
        grants.block(recipient, suspended.getUuid());
        jdbc.update("UPDATE account SET suspended = TRUE WHERE uuid = ?", suspended.getUuid());
        assertEquals(List.of(new DeliveryGrantService.Blocked(suspended.getUuid(), suspended.getUsername())),
                grants.blocked(recipient));
        grants.unblock(recipient, suspended.getUuid());
        grants.unblock(recipient, suspended.getUuid());
        assertTrue(grants.blocked(recipient).isEmpty());
        assertEquals(0, jdbc.queryForObject(
                "SELECT COUNT(*) FROM delivery_grant WHERE recipient_id = ? AND sender_id = ?",
                Integer.class, recipient.getUuid(), suspended.getUuid()));

        AccountEntity legacy = newMessagingAccount();
        grants.block(recipient, legacy.getUuid());
        jdbc.update("UPDATE account SET status = 0, legacy_pending = TRUE WHERE uuid = ?", legacy.getUuid());
        assertEquals(List.of(new DeliveryGrantService.Blocked(legacy.getUuid(), legacy.getUsername())),
                grants.blocked(recipient));
        grants.unblock(recipient, legacy.getUuid());
        assertTrue(grants.blocked(recipient).isEmpty());

        // Sender cannot clear a block placed by the recipient.
        grants.block(recipient, sender.getUuid());
        grants.unblock(sender, recipient.getUuid());
        assertEquals(List.of(new DeliveryGrantService.Blocked(sender.getUuid(), sender.getUsername())),
                grants.blocked(recipient));

        assertEquals(HttpStatus.BAD_REQUEST, assertThrows(DigitalException.class,
                () -> grants.unblock(recipient, "1-2-3-4-5")).getStatusCode());
        assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                () -> grants.unblock(recipient, UUID.randomUUID().toString())).getStatusCode());
        AccountEntity noDevice = newMessagingAccount();
        jdbc.update("DELETE FROM protocol_device WHERE user_id = ?", noDevice.getUuid());
        assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                () -> grants.unblock(recipient, noDevice.getUuid())).getStatusCode());
    }

    private static void forbidden(Executable call) {
        assertEquals(HttpStatus.FORBIDDEN, assertThrows(DigitalException.class, call).getStatusCode());
    }

    private static void stale(Executable call) {
        var error = assertThrows(DigitalException.class, call);
        assertEquals(HttpStatus.CONFLICT, error.getStatusCode());
        assertEquals("STALE_DELIVERY_REQUEST", error.getCode());
    }
}
