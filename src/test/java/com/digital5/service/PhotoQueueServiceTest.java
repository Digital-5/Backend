package com.digital5.service;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;

import java.time.Duration;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties = {
        "spring.datasource.url=${photo.test.database:jdbc:h2:mem:photo_service;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE}",
        "D5_FIREBASE_PROJECT_ID=", "photo.queue.sweep-delay-ms=100"
})
class PhotoQueueServiceTest extends PhotoQueueFixture {
    @Test
    void idleQueueReclaimsExpiredCiphertextWithoutAClientRequest() throws Exception {
        queue.enable(recipient);
        queue.upload(sender, recipient, id, bytes, hash);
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
        queue.enable(recipient);
        var queued = queue.upload(sender, recipient, id, bytes, hash);
        assertEquals(queued, queue.upload(sender, recipient, id, bytes.clone(), hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(sender, recipient, id, new byte[]{9}, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(sender, recipient, id, bytes, "aa".repeat(32)));
        denied(HttpStatus.CONFLICT, () -> queue.upload(sender, sender, id, bytes, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(recipient, recipient, id, bytes, hash));
        queue.acknowledge(recipient, id, receipt);
        assertEquals(queue.status(sender, id), queue.upload(sender, recipient, id, bytes, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(sender, recipient, id, new byte[]{9}, hash));
    }

    @Test
    void expiryDeniesGetDropsBytesAndAcceptsDelayedProofWithoutResurrection() throws Exception {
        queue.enable(recipient);
        queue.upload(sender, recipient, id, bytes, hash);
        long deadline = System.currentTimeMillis();
        jdbc.update("UPDATE photo_transfer SET expires_at = ? WHERE transfer_id = ?", deadline, id);
        denied(HttpStatus.GONE, () -> queue.download(recipient, id));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(ciphertext) FROM photo_transfer WHERE transfer_id = ?", Integer.class, id));
        var expired = new PhotoQueueService.Status(deadline, "EXPIRED", null);
        assertEquals(expired, queue.status(sender, id));
        assertEquals(expired, queue.upload(sender, recipient, id, bytes, hash));
        denied(HttpStatus.CONFLICT, () -> queue.upload(sender, recipient, id, new byte[]{9}, hash));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(recipient, id, "55".repeat(32)));
        queue.acknowledge(recipient, id, receipt);
        assertEquals(new PhotoQueueService.Status(deadline, "DELIVERED", receipt), queue.status(sender, id));
        denied(HttpStatus.GONE, () -> queue.download(recipient, id));
    }

    @Test
    void deviceAndAccountAreBothRequiredForCapabilityAndNewTransfers() throws Exception {
        String legacy = UUID.randomUUID().toString();
        addAccount(legacy, false);
        denied(HttpStatus.NOT_FOUND, () -> queue.enable(legacy));
        denied(HttpStatus.NOT_FOUND, () -> queue.enable("absent"));
        denied(HttpStatus.NOT_FOUND, () -> queue.upload(sender, legacy, id, bytes, hash));
        queue.enable(recipient);
        denied(HttpStatus.NOT_FOUND, () -> queue.upload("absent", recipient, id, bytes, hash));
    }

    @Test
    void rejectsInvalidProofEncodingsAndBoundsTheEntireCiphertext() throws Exception {
        queue.enable(recipient);
        denied(HttpStatus.BAD_REQUEST, () -> queue.upload(sender, recipient, id, bytes, "A".repeat(64)));
        denied(HttpStatus.BAD_REQUEST, () -> queue.upload(sender, recipient, id, new byte[0], hash));
        denied(HttpStatus.PAYLOAD_TOO_LARGE, () -> queue.upload(sender, recipient, id, new byte[(2 << 20) + 1], hash));
        byte[] full = new byte[2 << 20];
        queue.upload(sender, recipient, id, full, hash);
        assertArrayEquals(full, queue.download(recipient, id));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(recipient, id, "A".repeat(64)));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(recipient, id, hash.substring(1)));
        queue.acknowledge(recipient, id, receipt);
    }

    @Test
    void roundTripRequiresOptInAndReturnsOnlyVerifiedRecipientProofToSender() throws Exception {
        denied(HttpStatus.CONFLICT, () -> queue.upload(sender, recipient, id, bytes, hash));
        queue.enable(recipient);
        queue.enable(recipient);
        long start = System.currentTimeMillis();
        var queued = queue.upload(sender, recipient, id, bytes, hash);
        long accepted = queued.expiresAt() - Duration.ofDays(14).toMillis();
        assertTrue(start <= accepted && accepted <= System.currentTimeMillis());
        assertEquals("QUEUED", queued.state());
        assertNull(queued.receipt());
        assertArrayEquals(bytes, queue.download(recipient, id));
        assertEquals(queued, queue.status(sender, id));
        denied(HttpStatus.NOT_FOUND, () -> queue.status(recipient, id));
        denied(HttpStatus.NOT_FOUND, () -> queue.download(sender, id));
        denied(HttpStatus.NOT_FOUND, () -> queue.acknowledge(sender, id, receipt));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(recipient, id, "00".repeat(32)));
        assertArrayEquals(bytes, queue.download(recipient, id));
        queue.acknowledge(recipient, id, receipt);
        queue.acknowledge(recipient, id, receipt);
        assertEquals(new PhotoQueueService.Status(queued.expiresAt(), "DELIVERED", receipt), queue.status(sender, id));
        denied(HttpStatus.GONE, () -> queue.download(recipient, id));
    }
}