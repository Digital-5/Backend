package com.digital5.service;

import com.digital5.data.models.ProtocolWire.MessageType;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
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
        "spring.datasource.url=jdbc:h2:mem:delivery_grants;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
        "D5_FIREBASE_PROJECT_ID="
})
@RecordApplicationEvents
class DeliveryGrantServiceTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired AccountRepository accounts;
    @Autowired TransactionTemplate tx;
    @Autowired AccountService auth;
    @Autowired ProtocolMessageService messages;
    @Autowired DeliveryGrantService grants;
    @Autowired PhotoQueueService photos;
    @Autowired ApplicationEvents events;
    @MockitoBean PublicKeyService signatures;
    private AccountEntity sender, recipient;

    @BeforeEach
    void registerParticipants() throws Exception {
        sender = participant();
        recipient = participant();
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

    @ParameterizedTest
    @EnumSource(MessageType.class)
    void revokeStopsNewEnvelopesAndPushButNotRetrievalOrAck(MessageType type) throws Exception {
        String to = recipient.getUuid(), from = sender.getUuid();
        var envelope = envelope(to, type);
        forbidden(() -> messages.send(sender, envelope));
        forbidden(() -> messages.send(sender, envelope(from, type)));
        assertEquals(0, events.stream(PushNotifications.MessageQueued.class).count());
        assertTrue(messages.pending(recipient).isEmpty());
        grants.grant(recipient, from);
        var accepted = messages.send(sender, envelope);
        grants.revoke(recipient, from);
        forbidden(() -> messages.send(sender, envelope));
        assertEquals(1, events.stream(PushNotifications.MessageQueued.class).count());
        assertEquals(List.of(accepted), messages.pending(recipient));
        messages.acknowledge(recipient, accepted.id());
        assertTrue(messages.pending(recipient).isEmpty());
    }

    @Test
    void photoGrantIsAdditionalToCapabilityAndRevocationDoesNotBreakRetriesOrReceipts() throws Exception {
        String to = recipient.getUuid(), from = sender.getUuid();
        UUID id = UUID.randomUUID();
        byte[] payload = {1, 2, 3};
        String proof = "00".repeat(32);
        String hash = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(new byte[32]));
        forbidden(() -> photos.upload(sender, to, PhotoQueueFixture.FIXTURE_IDENTITY, id, payload, hash));
        grants.grant(recipient, from);
        assertEquals(HttpStatus.CONFLICT, assertThrows(DigitalException.class,
                () -> photos.upload(sender, to, PhotoQueueFixture.FIXTURE_IDENTITY, id, payload, hash)).getStatusCode());
        photos.enable(recipient);
        var queued = photos.upload(sender, to, PhotoQueueFixture.FIXTURE_IDENTITY, id, payload, hash);
        grants.revoke(recipient, from);
        UUID refused = UUID.randomUUID();
        forbidden(() -> photos.upload(sender, to, PhotoQueueFixture.FIXTURE_IDENTITY, refused, payload, hash));
        assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                () -> photos.status(sender, refused)).getStatusCode());
        assertEquals(queued, photos.upload(sender, to, PhotoQueueFixture.FIXTURE_IDENTITY, id, payload.clone(), hash));
        assertArrayEquals(payload, photos.download(recipient, id));
        photos.acknowledge(recipient, id, proof);
        assertEquals(proof, photos.status(sender, id).receipt());
        assertEquals(photos.status(sender, id), photos.upload(sender, to, PhotoQueueFixture.FIXTURE_IDENTITY, id, payload, hash));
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
        forbidden(() -> photos.upload(sender, to, PhotoQueueFixture.FIXTURE_IDENTITY, UUID.randomUUID(), new byte[]{1}, "00".repeat(32)));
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
        AccountEntity blocked = participant();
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
        for (int i = 0; i < 64; i++) grants.request(participant(), recipient.getUuid());
        var before = grants.incoming(recipient);
        assertEquals(64, before.size());
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, assertThrows(DigitalException.class,
                () -> grants.request(sender, recipient.getUuid())).getStatusCode());
        assertEquals(before, grants.incoming(recipient));
        grants.decline(recipient, before.getFirst().senderId());
        grants.request(sender, recipient.getUuid());
        assertTrue(grants.incoming(recipient).stream().anyMatch(r -> r.senderId().equals(sender.getUuid())));
    }

    private static SendEnvelope envelope(String to, MessageType type) {
        var b64 = Base64.getEncoder();
        String fields = "\"header\":\"%s\",\"ciphertext\":\"%s\"".formatted(
                b64.encodeToString(new byte[82]), b64.encodeToString(new byte[28]));
        String json = type == MessageType.RATCHET ? "{\"v\":1,\"type\":\"ratchet-message\"," + fields + "}"
                : """
                  {"v":1,"type":"initial-message","identityKey":"%s","ephemeralKey":"%s",
                   "kemCiphertext":"%s","signedPreKeyId":1,"kemPreKeyId":1,"message":{%s}}
                  """.formatted(b64.encodeToString(new byte[32]), b64.encodeToString(new byte[32]),
                          b64.encodeToString(new byte[1568]), fields);
        return new SendEnvelope(to, 1, type, b64.encodeToString(json.getBytes(StandardCharsets.UTF_8)), PhotoQueueFixture.FIXTURE_IDENTITY);
    }

    private static void forbidden(Executable call) {
        assertEquals(HttpStatus.FORBIDDEN, assertThrows(DigitalException.class, call).getStatusCode());
    }

    private AccountEntity participant() {
        String id = UUID.randomUUID().toString();
        jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, 0, 1)", id, id);
        byte[] taggedIdentity = new byte[33];
        taggedIdentity[0] = 5;
        jdbc.update("""
                INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key,
                    signed_key_signature, kem_key_id, kem_key, kem_key_signature)
                VALUES (?, ?, 1, 'signed', 'sig', 1, 'kem', 'sig')
                """, id, Base64.getEncoder().encodeToString(taggedIdentity));
        return accounts.findById(id).orElseThrow();
    }

}