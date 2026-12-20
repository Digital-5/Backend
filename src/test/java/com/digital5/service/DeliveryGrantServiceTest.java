package com.digital5.service;

import com.digital5.data.models.ProtocolWire.MessageType;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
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
        forbidden(() -> messages.send(sender, envelope(to, MessageType.RATCHET)));
        photos.enable(recipient);
        forbidden(() -> photos.upload(sender, to, FIXTURE_IDENTITY, UUID.randomUUID(), new byte[]{1}, "00".repeat(32)));
        messages.send(moved, envelope(to, MessageType.RATCHET));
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
        forbidden(() -> grants.protect(recipient));
        forbidden(() -> grants.request(recipient, sender.getUuid()));
        forbidden(() -> grants.block(recipient, sender.getUuid()));
        grants.request(blocked, moved.getUuid());
        assertTrue(grants.incoming(moved).isEmpty());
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

    private static void forbidden(Executable call) {
        assertEquals(HttpStatus.FORBIDDEN, assertThrows(DigitalException.class, call).getStatusCode());
    }
}
