package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(properties = {
        "spring.datasource.driver-class-name=",
        "spring.datasource.username=${photo.test.username:sa}", "spring.datasource.password=${photo.test.password:}",
        "spring.datasource.url=${photo.test.quota-database:jdbc:h2:mem:photo_quota;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE}",
        "D5_FIREBASE_PROJECT_ID=", "photo.queue.global-bytes=16",
        "photo.queue.recipient-count=3", "photo.queue.recipient-bytes=10",
        "photo.queue.pair-count=2", "photo.queue.pair-bytes=6"
})
class PhotoQueueQuotaTest extends PhotoQueueFixture {
    @Autowired PlatformTransactionManager transactionManager;

    @AfterEach
    void clearQueue() {
        jdbc.update("DELETE FROM photo_transfer");
        // This database is dedicated to quota tests; reset the aggregate along with payloads.
        jdbc.update("UPDATE photo_queue_usage SET pending_bytes = 0");
    }

    UUID send(String from, String to, int size) throws Exception {
        UUID transfer = UUID.randomUUID();
        queue.upload(actor(from), to, FIXTURE_IDENTITY, transfer, new byte[size], hash);
        return transfer;
    }

    String participant() throws Exception {
        String user = UUID.randomUUID().toString();
        addAccount(user, true);
        queue.enable(actor(user));
        return user;
    }

    @Test
    void mailboxAndPairByteCapsAreInclusiveAndDuplicatesNeverSpendCapacity() throws Exception {
        queue.enable(actor(recipient));
        var first = send(sender, recipient, 6);
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> send(sender, recipient, 1)); // pair bytes
        String other = participant();
        var second = send(other, recipient, 4);
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> send(other, recipient, 1)); // mailbox bytes
        assertEquals(queue.status(actor(sender), first), queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, first, new byte[6], hash));
        queue.acknowledge(actor(recipient), second, receipt);
        send(other, recipient, 4);
        assertArrayEquals(new byte[6], queue.download(actor(recipient), first));
    }

    @Test
    void pairCountLeavesRoomForOtherSendersAndExpiredRowsFreeSlotsBeforeAdmission() throws Exception {
        queue.enable(actor(recipient));
        UUID old = send(sender, recipient, 1);
        send(sender, recipient, 1);
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> send(sender, recipient, 1));
        String other = participant();
        send(other, recipient, 1);
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> send(other, recipient, 1));
        jdbc.update("UPDATE photo_transfer SET expires_at = 1 WHERE transfer_id = ?", old);
        send(sender, recipient, 1);
        assertEquals("EXPIRED", queue.status(actor(sender), old).state());
    }

    @Test
    void admissionUsesTimeAtTheDecisionNotTheBeginningOfTheTransaction() throws Exception {
        queue.enable(actor(recipient));
        UUID expiring = send(sender, recipient, 6); // pair byte limit
        // Model a transaction that started before the deadline but cannot admit until after it.
        // Both PG and H2 can freeze CURRENT_TIMESTAMP at transaction start.
        var transaction = new TransactionTemplate(transactionManager);
        transaction.executeWithoutResult(ignored -> {
            long start = jdbc.queryForObject("SELECT CURRENT_TIMESTAMP", (rs, n) -> rs.getTimestamp(1).getTime());
            long deadline = start + 25;
            jdbc.update("UPDATE photo_transfer SET expires_at = ? WHERE transfer_id = ?", deadline, expiring);
            assertDoesNotThrow(() -> Thread.sleep(30));
            assertDoesNotThrow(() -> send(sender, recipient, 6));
            assertEquals("EXPIRED", assertDoesNotThrow(() -> queue.status(actor(sender), expiring)).state());
        });
    }

    @Test
    void independentTransactionsCompetingForLastGlobalBytesCannotBothWin() throws Exception {
        String a = participant(), b = participant(), c = participant();
        UUID first = send(sender, a, 6);
        send(sender, b, 6);
        var barrier = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            // Distinct recipients: no overlapping mailbox limits.
            String d = participant();
            var x = pool.submit(() -> compete(barrier, c));
            var y = pool.submit(() -> compete(barrier, d));
            assertEquals(List.of(200, 507), Stream.of(
                    x.get(10, TimeUnit.SECONDS), y.get(10, TimeUnit.SECONDS)).sorted().toList());
        }
        assertEquals(queue.status(actor(sender), first), queue.upload(actor(sender), a, FIXTURE_IDENTITY, first, new byte[6], hash));
        queue.acknowledge(actor(a), first, receipt);
        queue.acknowledge(actor(a), first, receipt);
        send(sender, a, 6);
        denied(HttpStatus.INSUFFICIENT_STORAGE, () -> send(sender, participant(), 1));
    }

    private int compete(CyclicBarrier start, String to) throws Exception {
        start.await(5, TimeUnit.SECONDS);
        try {
            send(sender, to, 4);
            return 200;
        } catch (DigitalException e) {
            return e.getStatusCode().value();
        }
    }
}
