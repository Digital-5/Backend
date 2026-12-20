package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.mock.env.MockEnvironment;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;

@SpringBootTest(properties = {
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password=",
        "spring.datasource.url=jdbc:h2:mem:photo_user_limit;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
        "D5_FIREBASE_PROJECT_ID=", "photo.queue.user-bytes=8"
})
class PhotoUserLimitTest extends PhotoQueueFixture {
    private UUID upload(String from, String to, int n) throws DigitalException {
        UUID transfer = UUID.randomUUID();
        queue.upload(actor(from), to, FIXTURE_IDENTITY, transfer, new byte[n], hash);
        return transfer;
    }

    private String peer() throws Exception {
        String user = UUID.randomUUID().toString();
        addAccount(user, true);
        queue.enable(actor(user));
        return user;
    }

    @Test
    void bothDirectionsAndAllPeersShareOneBudgetButOtherAccountsRemainIndependent() throws Exception {
        queue.enable(actor(sender));
        queue.enable(actor(recipient));
        String other = peer(), fresh = peer();
        UUID outgoing = upload(sender, recipient, 5);
        UUID incoming = upload(other, sender, 3); // exact cap for sender
        UUID refused = UUID.randomUUID();
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> queue.upload(actor(sender), fresh, FIXTURE_IDENTITY, refused, new byte[1], hash));
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> upload(fresh, sender, 1));
        denied(HttpStatus.NOT_FOUND, () -> queue.status(actor(sender), refused));
        assertEquals(queue.status(actor(sender), outgoing), queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, outgoing, new byte[5], hash));
        assertArrayEquals(new byte[3], queue.download(actor(sender), incoming));
        upload(recipient, other, 3); // unrelated to the full account
    }

    @Test
    void selfTransferCountsOnceAndAnAcknowledgmentReleasesSpaceOnlyOnce() throws Exception {
        queue.enable(actor(sender));
        queue.enable(actor(recipient));
        UUID self = upload(sender, sender, 4);
        upload(sender, recipient, 4);
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> upload(sender, sender, 1));
        denied(HttpStatus.BAD_REQUEST, () -> queue.acknowledge(actor(sender), self, "not-a-proof"));
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> upload(recipient, sender, 1));
        queue.acknowledge(actor(sender), self, receipt);
        upload(recipient, sender, 4);
        queue.acknowledge(actor(sender), self, receipt);
        assertEquals("DELIVERED", queue.upload(actor(sender), sender, FIXTURE_IDENTITY, self, new byte[4], hash).state());
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> upload(sender, sender, 1));
    }

    @Test
    void expiryReleasesBothAccountsAndALateReceiptCannotFreeOtherTransfers() throws Exception {
        queue.enable(actor(sender));
        queue.enable(actor(recipient));
        UUID first = upload(sender, recipient, 8);
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> upload(recipient, sender, 1));
        jdbc.update("UPDATE photo_transfer SET expires_at = 1 WHERE transfer_id = ?", first);
        UUID next = upload(recipient, sender, 8);
        assertEquals("EXPIRED", queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, first, new byte[8], hash).state());
        queue.acknowledge(actor(recipient), first, receipt);
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> upload(sender, peer(), 1));
        assertArrayEquals(new byte[8], queue.download(actor(sender), next));
    }

    @Test
    void operatorCanLowerTheLimitButCannotRaiseItAboveTenGibibytes() {
        assertDoesNotThrow(() -> new PhotoQueueStorage(jdbc, new MockEnvironment()
                .withProperty("photo.queue.user-bytes", "10737418240")));
        for (String invalid : new String[]{"10737418241", "-1", Long.toString(Long.MAX_VALUE)}) {
            assertThrows(IllegalArgumentException.class, () -> new PhotoQueueStorage(jdbc, new MockEnvironment()
                    .withProperty("photo.queue.user-bytes", invalid)));
        }
    }

    @Test
    void defaultAdmissionAcceptsExactlyTenGibibytesAndRejectsTheNextByte() {
        // The PostgreSQL tests cover real SUMs and locking. Here only the large
        // aggregate is synthetic, so CI never has to allocate ten GiB of photos.
        var aggregate = spy(jdbc);
        long tenGiB = 10_737_418_240L;
        var defaults = new PhotoQueueStorage(aggregate, new MockEnvironment());
        doReturn(tenGiB - 1).when(aggregate).queryForObject(anyString(), eq(Long.class), eq(sender), eq(sender));
        // An unrelated live transfer means the account decision cannot use the global fast path.
        assertDoesNotThrow(() -> defaults.checkAdmission(tenGiB + 128, sender, recipient, 1));
        doReturn(tenGiB).when(aggregate).queryForObject(anyString(), eq(Long.class), eq(sender), eq(sender));
        denied(HttpStatus.TOO_MANY_REQUESTS, () -> defaults.checkAdmission(tenGiB + 129, sender, recipient, 1));
    }
}
