package com.digital5.service;

import com.digital5.data.models.ProtocolWire.MessageType;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties = {
        "spring.datasource.driver-class-name=",
        "spring.datasource.username=${photo.test.username:sa}", "spring.datasource.password=${photo.test.password:}",
        "spring.datasource.url=${photo.test.database:jdbc:h2:mem:photo_service;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE}",
        "D5_FIREBASE_PROJECT_ID=", "photo.queue.sweep-delay-ms=100"
})
class PhotoQueueServiceTest extends PhotoQueueFixture {
    @Test
    void onlyACommittedEnvelopeForTheBoundPairReleasesStagedBytes(
            @Autowired ProtocolMessageService messages, @Autowired TransactionTemplate transactions) throws Exception {
        queue.enable(actor(recipient));
        queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash, true);
        var descriptor = envelope(recipient, MessageType.RATCHET);
        denied(HttpStatus.NOT_FOUND, () -> messages.send(actor(recipient), descriptor, null, id));
        denied(HttpStatus.NOT_FOUND, () -> messages.send(actor(sender), envelope(sender, MessageType.RATCHET), null, id));
        transactions.executeWithoutResult(tx -> {
            assertDoesNotThrow(() -> messages.send(actor(sender), descriptor, null, id));
            tx.setRollbackOnly();
        });
        assertTrue(messages.pending(actor(recipient)).isEmpty());
        denied(HttpStatus.NOT_FOUND, () -> queue.download(actor(recipient), id));
        messages.send(actor(sender), descriptor, null, id);
        assertArrayEquals(bytes, queue.download(actor(recipient), id));
        queue.acknowledge(actor(recipient), id, receipt);
    }

    @Test
    void idleQueueReclaimsExpiredCiphertextWithoutAClientRequest() throws Exception {
        queue.enable(actor(recipient));
        queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash);
        jdbc.update("UPDATE photo_transfer SET expires_at = 1 WHERE transfer_id = ?", id);
        long until = System.nanoTime() + Duration.ofSeconds(5).toNanos();
        do {
            if (jdbc.queryForObject("SELECT COUNT(*) FROM photo_transfer WHERE transfer_id = ? AND state = 'EXPIRED' AND ciphertext IS NULL",
                    Integer.class, id) == 1) return;
            Thread.sleep(25);
        } while (System.nanoTime() < until);
        fail("Idle sweeper did not release the committed payload");
    }

    @Test
    void sameIdCannotChangeParticipantsBytesProofOrDeadlineEvenAfterDelivery() throws Exception {
        queue.enable(actor(recipient));
        var queued = queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash);
        assertEquals(queued, queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes.clone(), hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, new byte[]{9}, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, "aa".repeat(32)));
        denied(HttpStatus.CONFLICT, () -> queue.upload(actor(sender), sender, FIXTURE_IDENTITY, id, bytes, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(actor(recipient), recipient, FIXTURE_IDENTITY, id, bytes, hash));
        queue.acknowledge(actor(recipient), id, receipt);
        assertEquals(queue.status(actor(sender), id), queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, new byte[]{9}, hash));
    }

    @Test
    void expiryDeniesGetDropsBytesAndAcceptsDelayedProofWithoutResurrection() throws Exception {
        queue.enable(actor(recipient));
        queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash);
        long deadline = System.currentTimeMillis();
        jdbc.update("UPDATE photo_transfer SET expires_at = ? WHERE transfer_id = ?", deadline, id);
        denied(HttpStatus.GONE, () -> queue.download(actor(recipient), id));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(ciphertext) FROM photo_transfer WHERE transfer_id = ?", Integer.class, id));
        var expired = new PhotoQueueService.Status(deadline, "EXPIRED", null);
        assertEquals(expired, queue.status(actor(sender), id));
        assertEquals(expired, queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, new byte[]{9}, hash));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(actor(recipient), id, "55".repeat(32)));
        queue.acknowledge(actor(recipient), id, receipt);
        assertEquals(new PhotoQueueService.Status(deadline, "DELIVERED", receipt), queue.status(actor(sender), id));
        denied(HttpStatus.GONE, () -> queue.download(actor(recipient), id));
    }

    @Test
    void deviceAndAccountAreBothRequiredForCapabilityAndNewTransfers() throws Exception {
        String legacy = UUID.randomUUID().toString();
        addAccount(legacy, false);
        denied(HttpStatus.NOT_FOUND, () -> queue.enable(actor(legacy)));
        denied(HttpStatus.NOT_FOUND, () -> queue.enable(actor("absent")));
        denied(HttpStatus.NOT_FOUND, () -> queue.upload(actor(sender), legacy, FIXTURE_IDENTITY, id, bytes, hash));
        queue.enable(actor(recipient));
        denied(HttpStatus.NOT_FOUND, () -> queue.upload(actor("absent"), recipient, FIXTURE_IDENTITY, id, bytes, hash));
    }

    @Test
    void rejectsInvalidProofEncodingsAndBoundsTheEntireCiphertext() throws Exception {
        queue.enable(actor(recipient));
        denied(HttpStatus.BAD_REQUEST, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, "A".repeat(64)));
        denied(HttpStatus.BAD_REQUEST, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, new byte[0], hash));
        denied(HttpStatus.PAYLOAD_TOO_LARGE, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, new byte[(2 << 20) + 1], hash));
        byte[] full = new byte[2 << 20];
        queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, full, hash);
        assertArrayEquals(full, queue.download(actor(recipient), id));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(actor(recipient), id, "A".repeat(64)));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(actor(recipient), id, hash.substring(1)));
        queue.acknowledge(actor(recipient), id, receipt);
    }

    @Test
    void roundTripRequiresOptInAndReturnsOnlyVerifiedRecipientProofToSender() throws Exception {
        denied(HttpStatus.CONFLICT, () -> queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash));
        queue.enable(actor(recipient));
        queue.enable(actor(recipient));
        long start = System.currentTimeMillis();
        var queued = queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash);
        long accepted = queued.expiresAt() - Duration.ofDays(14).toMillis();
        assertTrue(start <= accepted && accepted <= System.currentTimeMillis());
        assertEquals("QUEUED", queued.state());
        assertNull(queued.receipt());
        assertArrayEquals(bytes, queue.download(actor(recipient), id));
        assertEquals(queued, queue.status(actor(sender), id));
        denied(HttpStatus.NOT_FOUND, () -> queue.status(actor(recipient), id));
        denied(HttpStatus.NOT_FOUND, () -> queue.download(actor(sender), id));
        denied(HttpStatus.NOT_FOUND, () -> queue.acknowledge(actor(sender), id, receipt));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(actor(recipient), id, "00".repeat(32)));
        assertArrayEquals(bytes, queue.download(actor(recipient), id));
        queue.acknowledge(actor(recipient), id, receipt);
        queue.acknowledge(actor(recipient), id, receipt);
        assertEquals(new PhotoQueueService.Status(queued.expiresAt(), "DELIVERED", receipt), queue.status(actor(sender), id));
        denied(HttpStatus.GONE, () -> queue.download(actor(recipient), id));
    }
}