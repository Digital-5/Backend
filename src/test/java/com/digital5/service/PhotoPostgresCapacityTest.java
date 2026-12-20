package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.support.JdbcTransactionManager;
import org.springframework.test.context.support.TestPropertySourceUtils;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.digital5.service.PhotoQueueFixture.FIXTURE_IDENTITY;
import static com.digital5.service.PhotoQueueFixture.actor;
import static org.junit.jupiter.api.Assertions.*;

/**
 * From Backend: D5_PHOTO_PG_BIN=/absolute/path/to/pg17/bin sh mvnw -Dtest=PhotoPostgresCapacityTest test
 * Run as a non-root user with initdb and pg_ctl. No JDBC URL, existing cluster, or application config is used.
 */
@EnabledIfEnvironmentVariable(named = "D5_PHOTO_PG_BIN", matches = ".+")
class PhotoPostgresCapacityTest {
    @TempDir Path tmp;

    private static final String PROOF = "00".repeat(32); // Synthetic receipt, never used outside this database.
    // SHA-256 of the 32 raw proof bytes, not of their hex representation.
    private static final String HASH = "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925";

    @Test
    void restartKeepsCommittedBytesAndTheFirstAcceptanceDeadline() throws Exception {
        var photo = transfer(new byte[]{42, 0, -1, 99});
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            PhotoQueueService.Status accepted;
            try (var ctx = serviceContext(db)) {
                var queue = ctx.getBean(PhotoQueueService.class);
                register(ctx, photo.sender, photo.recipient);
                long earliest = System.currentTimeMillis() + Duration.ofDays(14).toMillis();
                accepted = photo.upload(queue);
                assertTrue(earliest <= accepted.expiresAt()
                        && accepted.expiresAt() <= System.currentTimeMillis() + Duration.ofDays(14).toMillis());
            }
            db.close();
            db.start(); // Same PGDATA, new postmaster, new Spring proxy and JDBC connections. No migrations/reseeding.
            try (var ctx = serviceContext(db)) {
                var queue = ctx.getBean(PhotoQueueService.class);
                photo.assertQueued(queue, accepted);
                assertEquals(accepted, photo.upload(queue)); // An identical retry is not a new acceptance.
                photo.assertQueued(queue, accepted);
            }
        }
    }

    @Test
    void competingSendersCannotBothSpendTheLastFourBytesOrEvictEarlierWork() throws Exception {
        var old = transfer(new byte[]{0, -1, 7, 11});
        var a = transfer(new byte[]{4, 3, 2, 1});
        var b = transfer(new byte[]{9, 8, 7, 6});
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            try (var ctx = serviceContext(db)) {
                var queue = ctx.getBean(PhotoQueueService.class);
                register(ctx, old.sender, old.recipient, a.sender, a.recipient, b.sender, b.recipient);
                var before = old.upload(queue);

                var winner = race(db, queue, a, b, HttpStatus.INSUFFICIENT_STORAGE);
                var loser = winner == a ? b : a;
                old.assertQueued(queue, before);
                assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                        () -> queue.status(actor(loser.sender), loser.id)).getStatusCode());

                // The refused transaction must not have leaked a reservation or an unusable transfer ID.
                queue.acknowledge(actor(winner.recipient), winner.id, PROOF);
                loser.assertQueued(queue, loser.upload(queue));
                old.assertQueued(queue, before);
            }
        }
    }

    @Test
    void oppositeRolesShareOneAccountBudget() throws Exception {
        String hub = user(), priorPeer = user(), from = user(), to = user();
        var prior = new Transfer(priorPeer, hub, UUID.randomUUID(), new byte[]{3, 0, -1});
        var incoming = new Transfer(from, hub, UUID.randomUUID(), new byte[]{1, 2, 3, 4});
        var outgoing = new Transfer(hub, to, UUID.randomUUID(), new byte[]{5, 6, 7, 8});
        var unrelated = transfer(new byte[7]);
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            try (var ctx = accountQuotaContext(db)) {
                var queue = ctx.getBean(PhotoQueueService.class);
                register(ctx, hub, priorPeer, from, to, unrelated.sender, unrelated.recipient);
                var before = prior.upload(queue);
                var winner = race(db, queue, incoming, outgoing, HttpStatus.TOO_MANY_REQUESTS);
                var loser = winner == incoming ? outgoing : incoming;
                assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                        () -> queue.status(actor(loser.sender), loser.id)).getStatusCode());
                assertAccountFull(queue, from, hub);
                assertAccountFull(queue, hub, to);
                unrelated.assertQueued(queue, unrelated.upload(queue));
                prior.assertQueued(queue, before);
                queue.acknowledge(actor(winner.recipient), winner.id, PROOF);
                loser.assertQueued(queue, loser.upload(queue));
            }
        }
    }

    @Test
    void selfTransferRetryRestartAndReleaseChargeExactlyOnce() throws Exception {
        String hub = user(), peer = user(), other = user();
        var self = new Transfer(hub, hub, UUID.randomUUID(), new byte[]{0, -1, 9});
        var incoming = new Transfer(peer, hub, UUID.randomUUID(), new byte[]{1, 2, 3, 4});
        var replacement = new Transfer(hub, other, UUID.randomUUID(), new byte[]{5, 6, 7});
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            PhotoQueueService.Status original, prior;
            try (var ctx = accountQuotaContext(db)) {
                var queue = ctx.getBean(PhotoQueueService.class);
                register(ctx, hub, peer, other);
                original = self.upload(queue);
                assertEquals(original, self.upload(queue));
                prior = incoming.upload(queue); // 3 self bytes (not 6) + 4 incoming = exactly 7.
                assertAccountFull(queue, hub, other);
            }
            db.close();
            db.start();
            try (var ctx = accountQuotaContext(db)) {
                var queue = ctx.getBean(PhotoQueueService.class);
                self.assertQueued(queue, original);
                incoming.assertQueued(queue, prior);
                assertEquals(original, self.upload(queue));
                assertAccountFull(queue, hub, other);
                queue.acknowledge(actor(hub), self.id, PROOF);
                queue.acknowledge(actor(hub), self.id, PROOF);
                replacement.assertQueued(queue, replacement.upload(queue));
                assertAccountFull(queue, other, hub); // Duplicate acknowledgment did not release 6 bytes.
                incoming.assertQueued(queue, prior);
            }
        }
    }

    @Test
    void uploadsWaitingOnEitherAccountObserveTheCommittedTransferLock() throws Exception {
        String moving = user(), peer = user();
        var incoming = new Transfer(peer, moving, UUID.randomUUID(), new byte[]{1});
        var outgoing = new Transfer(moving, peer, UUID.randomUUID(), new byte[]{2});
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            try (var ctx = serviceContext(db); var workers = Executors.newFixedThreadPool(2)) {
                var queue = ctx.getBean(PhotoQueueService.class);
                var jdbc = ctx.getBean(JdbcTemplate.class);
                register(ctx, moving, peer);
                Future<?> first, second;
                try (Connection challenge = db.dataSource().getConnection()) {
                    challenge.setAutoCommit(false);
                    try (var lock = challenge.prepareStatement("SELECT uuid FROM account WHERE uuid = ? FOR UPDATE")) {
                        lock.setString(1, moving);
                        lock.executeQuery().close();
                    }
                    first = workers.submit(() -> incoming.attempt(queue, HttpStatus.LOCKED));
                    second = workers.submit(() -> outgoing.attempt(queue, HttpStatus.LOCKED));
                    awaitBlocked(jdbc, 2);
                    try (var insert = challenge.prepareStatement("""
                            INSERT INTO account_transfer (user_id, transfer_id, nonce, expires_at) VALUES (?, ?, 'fixture', ?)
                            """)) {
                        insert.setString(1, moving);
                        insert.setString(2, UUID.randomUUID().toString());
                        insert.setLong(3, System.currentTimeMillis() + 60_000);
                        insert.executeUpdate();
                    }
                    challenge.commit();
                }
                assertNull(first.get(10, TimeUnit.SECONDS));
                assertNull(second.get(10, TimeUnit.SECONDS));
                assertEquals(0L, jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1", Long.class));
                assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM photo_transfer", Integer.class));
                jdbc.update("DELETE FROM account_transfer WHERE user_id = ?", moving);
                incoming.assertQueued(queue, incoming.upload(queue));
                outgoing.assertQueued(queue, outgoing.upload(queue));
            }
        }
    }

    @Test
    void uploaderWaitingForRecipientLockComparesThePinAfterTheMoveCommits() throws Exception {
        var photo = transfer(new byte[]{42});
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            try (var ctx = serviceContext(db); var worker = Executors.newSingleThreadExecutor()) {
                var queue = ctx.getBean(PhotoQueueService.class);
                var jdbc = ctx.getBean(JdbcTemplate.class);
                register(ctx, photo.sender, photo.recipient);
                Future<DigitalException> result;
                try (Connection move = db.dataSource().getConnection()) {
                    move.setAutoCommit(false);
                    // Hold the same account row as completion. Leave opt-in true to isolate the pin check.
                    try (var account = move.prepareStatement("UPDATE account SET photo_generation = photo_generation + 1 WHERE uuid = ?");
                         var device = move.prepareStatement("UPDATE protocol_device SET identity_key = ? WHERE user_id = ?")) {
                        account.setString(1, photo.recipient);
                        assertEquals(1, account.executeUpdate());
                        device.setString(1, "BQ" + "A".repeat(41) + "E");
                        device.setString(2, photo.recipient);
                        assertEquals(1, device.executeUpdate());
                    }
                    result = worker.submit(() -> assertThrows(DigitalException.class, () -> photo.upload(queue)));
                    awaitBlocked(jdbc, 1);
                    move.commit();
                }
                var denied = result.get(10, TimeUnit.SECONDS);
                assertEquals(HttpStatus.CONFLICT, denied.getStatusCode());
                assertEquals("IDENTITY_CHANGED", denied.getCode());
                assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM photo_transfer", Integer.class));
                assertEquals(0L, jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1", Long.class));
            }
        }
    }

    @Test
    void newUploadWaitsForPendingRevocationAndCannotCommitAfterIt() throws Exception {
        var photo = transfer(new byte[]{42});
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            try (var ctx = serviceContext(db); var pool = Executors.newSingleThreadExecutor()) {
                register(ctx, photo.sender, photo.recipient);
                var queue = ctx.getBean(PhotoQueueService.class);
                var grants = ctx.getBean(DeliveryGrantService.class);
                grants.protect(actor(photo.recipient));
                grants.grant(actor(photo.recipient), photo.sender);
                var jdbc = ctx.getBean(JdbcTemplate.class);
                // This context has no scheduled sweep. Rejected admissions must not even
                // reclaim a different transfer as a side effect of inspecting quota.
                var expired = new Transfer(photo.sender, photo.recipient, UUID.randomUUID(), new byte[]{1, 2});
                expired.upload(queue);
                jdbc.update("UPDATE photo_transfer SET expires_at = 1 WHERE transfer_id = ?", expired.id);
                var tx = new TransactionTemplate(ctx.getBean(JdbcTransactionManager.class));
                // Hold the real revoke uncommitted. A plain nonlocking admission check would
                // still see the old grant and incorrectly allow the upload to finish here.
                var admission = tx.execute(ignored -> {
                    assertDoesNotThrow(() -> grants.revoke(actor(photo.recipient), photo.sender));
                    var attempt = pool.submit(() -> photo.attempt(queue, HttpStatus.FORBIDDEN));
                    assertDoesNotThrow(() -> awaitBlocked(new JdbcTemplate(db.dataSource()), 1));
                    return attempt;
                }); // commit the revoke before waiting for the admission result
                assertNull(admission.get(10, TimeUnit.SECONDS));
                assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                        () -> queue.status(actor(photo.sender), photo.id)).getStatusCode());
                assertArrayEquals(expired.bytes, jdbc.queryForObject("SELECT ciphertext FROM photo_transfer WHERE transfer_id = ?",
                        byte[].class, expired.id));
                assertEquals((long) expired.bytes.length,
                        jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1", Long.class));
                grants.grant(actor(photo.recipient), photo.sender);
                photo.assertQueued(queue, photo.upload(queue)); // no transfer ID or bytes reserved on denial
            }
        }
    }

    @Test
    void requestBudgetIsSerializedAcrossRecipientsAndSurvivesRestart() throws Exception {
        String from = user(), first = user(), second = user();
        try (var db = new Cluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            try (var ctx = serviceContext(db); var pool = Executors.newFixedThreadPool(2)) {
                register(ctx, from, first, second);
                var grants = ctx.getBean(DeliveryGrantService.class);
                grants.protect(actor(first));
                grants.protect(actor(second));
                for (int i = 0; i < 9; i++) {
                    grants.request(actor(from), first);
                    grants.decline(actor(first), from);
                }
                var jdbc = ctx.getBean(JdbcTemplate.class);
                Future<Boolean> a, b;
                try (var gate = db.dataSource().getConnection(); var stmt = gate.prepareStatement("SELECT uuid FROM account WHERE uuid = ? FOR UPDATE")) {
                    gate.setAutoCommit(false);
                    stmt.setString(1, from);
                    stmt.executeQuery().close();
                    a = pool.submit(() -> attemptRequest(grants, from, first));
                    b = pool.submit(() -> attemptRequest(grants, from, second));
                    awaitBlocked(jdbc, 2);
                    gate.commit();
                }
                assertNotEquals(a.get(10, TimeUnit.SECONDS), b.get(10, TimeUnit.SECONDS));
                assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM delivery_request", Integer.class));
            }
            db.close();
            db.start();
            try (var ctx = serviceContext(db)) {
                var grants = ctx.getBean(DeliveryGrantService.class);
                assertFalse(attemptRequest(grants, from, second));
                assertTrue(grants.protectedInbox(actor(first)));
                assertEquals(1, grants.incoming(actor(first)).size() + grants.incoming(actor(second)).size());
            }
        }
    }

    private static boolean attemptRequest(DeliveryGrantService grants, String sender, String recipient) throws DigitalException {
        try {
            grants.request(actor(sender), recipient);
            return true;
        } catch (DigitalException e) {
            assertEquals(HttpStatus.TOO_MANY_REQUESTS, e.getStatusCode());
            return false;
        }
    }

    private static void assertAccountFull(PhotoQueueService queue, String sender, String recipient) {
        var over = new Transfer(sender, recipient, UUID.randomUUID(), new byte[]{1});
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, assertThrows(DigitalException.class,
                () -> over.upload(queue)).getStatusCode());
    }

    private static Transfer race(Cluster db, PhotoQueueService queue, Transfer a, Transfer b, HttpStatus refusal)
            throws Exception {
        try (var pool = Executors.newFixedThreadPool(2)) {
            Future<PhotoQueueService.Status> first, second;
            try (Connection gate = db.dataSource().getConnection(); var lock = gate.createStatement()) {
                // SHARE permits reads but blocks INSERT. Neither transaction can finish before both overlap.
                gate.setAutoCommit(false);
                lock.execute("LOCK TABLE photo_transfer IN SHARE MODE");
                first = pool.submit(() -> a.attempt(queue, refusal));
                second = pool.submit(() -> b.attempt(queue, refusal));
                awaitBlocked(new JdbcTemplate(db.dataSource()), 2);
            }
            var acceptedA = first.get(10, TimeUnit.SECONDS);
            var acceptedB = second.get(10, TimeUnit.SECONDS);
            int admissions = (acceptedA == null ? 0 : 1) + (acceptedB == null ? 0 : 1);
            assertEquals(1, admissions, "exactly one admission and one capacity refusal");
            var winner = acceptedA != null ? a : b;
            winner.assertQueued(queue, acceptedA != null ? acceptedA : acceptedB);
            return winner;
        }
    }

    private static void awaitBlocked(JdbcTemplate jdbc, int workers) throws InterruptedException {
        long until = System.nanoTime() + Duration.ofSeconds(8).toNanos();
        do {
            // Only the independent service sessions can be waiting in this private database.
            int waiting = jdbc.queryForObject("""
                    SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
                    AND backend_type = 'client backend' AND cardinality(pg_blocking_pids(pid)) > 0
                    """, Integer.class);
            if (waiting == workers) return;
            Thread.sleep(10);
        } while (System.nanoTime() < until);
        fail("Expected upload transactions did not reach database lock contention");
    }

    private static Transfer transfer(byte[] bytes) {
        return new Transfer(user(), user(), UUID.randomUUID(), bytes);
    }

    private record Transfer(String sender, String recipient, UUID id, byte[] bytes) {
        PhotoQueueService.Status upload(PhotoQueueService queue) throws DigitalException {
            return queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, HASH);
        }

        PhotoQueueService.Status attempt(PhotoQueueService queue, HttpStatus expectedRefusal) {
            try {
                return upload(queue);
            } catch (DigitalException e) {
                assertEquals(expectedRefusal, e.getStatusCode());
                return null;
            }
        }

        void assertQueued(PhotoQueueService queue, PhotoQueueService.Status accepted) throws DigitalException {
            assertEquals("QUEUED", accepted.state());
            assertEquals(accepted, queue.status(actor(sender), id));
            assertArrayEquals(bytes, queue.download(actor(recipient), id));
        }
    }

    private static String user() { return UUID.randomUUID().toString(); }

    private static void register(AnnotationConfigApplicationContext ctx, String... users) throws DigitalException {
        var jdbc = ctx.getBean(JdbcTemplate.class);
        for (String user : users) {
            jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, 1, 1)", user, user);
            jdbc.update("""
                    INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key,
                        signed_key_signature, kem_key_id, kem_key, kem_key_signature)
                    VALUES (?, ?, 1, 'signed', 'signature', 1, 'kem', 'signature')
                    """, user, FIXTURE_IDENTITY);
            ctx.getBean(PhotoQueueService.class).enable(actor(user));
        }
    }

    private static AnnotationConfigApplicationContext serviceContext(Cluster db) {
        return serviceContext(db, "photo.queue.global-bytes=8");
    }

    private static AnnotationConfigApplicationContext accountQuotaContext(Cluster db) {
        // Leave global, mailbox and pair limits out of the way; only the per-account budget can bind.
        return serviceContext(db, "photo.queue.global-bytes=1024", "photo.queue.user-bytes=7");
    }

    private static AnnotationConfigApplicationContext serviceContext(Cluster db, String... properties) {
        var ctx = new AnnotationConfigApplicationContext();
        TestPropertySourceUtils.addInlinedPropertiesToEnvironment(ctx, properties);
        ctx.registerBean(DataSource.class, db::dataSource);
        ctx.register(JdbcConfig.class, TransferLock.class, PhotoQueueService.class, DeliveryGrantService.class);
        ctx.refresh();
        return ctx;
    }

    @TestConfiguration(proxyBeanMethods = false)
    @EnableTransactionManagement
    static class JdbcConfig {
        @Bean JdbcTemplate jdbc(DataSource ds) { return new JdbcTemplate(ds); }
        @Bean JdbcTransactionManager transactionManager(DataSource ds) { return new JdbcTransactionManager(ds); }
    }

    private static final class Cluster implements AutoCloseable {
        private final Path root;
        private final Path data;
        private final Path bin = Path.of(System.getenv("D5_PHOTO_PG_BIN")).toAbsolutePath();
        private final String role = "photo_" + UUID.randomUUID().toString().replace("-", "");
        private final int port;
        private boolean started;

        Cluster(Path root) throws Exception {
            this.root = root;
            data = root.resolve("pgdata"); // initdb must create it, never adopt an existing data directory
            assertFalse(Files.exists(data));
            try (var socket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                port = socket.getLocalPort();
            }
            command("initdb", "-D", data.toString(), "--username=" + role, "--auth=trust", "--no-locale", "--encoding=UTF8");
        }

        void start() throws Exception {
            command("pg_ctl", "-D", data.toString(), "-l", root.resolve("postgres.log").toString(), "-w", "-t", "15",
                    "-o", "-h 127.0.0.1 -p " + port + " -c unix_socket_directories=", "start");
            started = true;
            // Verify the identity of the listening cluster before Flyway or any fixture can write.
            var actual = new JdbcTemplate(dataSource()).queryForObject("SHOW data_directory", String.class);
            assertEquals(data.toRealPath(), Path.of(actual).toRealPath());
        }

        DriverManagerDataSource dataSource() {
            return new DriverManagerDataSource("jdbc:postgresql://127.0.0.1:" + port + "/postgres?connectTimeout=5&socketTimeout=20", role, "");
        }

        private void command(String... args) throws Exception {
            args[0] = bin.resolve(args[0]).toString();
            var pb = new ProcessBuilder(args).redirectErrorStream(true).redirectOutput(root.resolve("command.log").toFile());
            pb.environment().keySet().removeIf(k -> k.startsWith("PG"));
            var process = pb.start();
            try {
                assertTrue(process.waitFor(30, TimeUnit.SECONDS), "PostgreSQL command timed out: " + args[0]);
                assertEquals(0, process.exitValue(), () -> "Failed " + args[0] + ": " + diagnostic());
            } finally {
                process.destroyForcibly();
            }
        }

        private String diagnostic() {
            try {
                return Files.readString(root.resolve("command.log"));
            } catch (java.io.IOException e) {
                return e.toString();
            }
        }

        @Override public void close() throws Exception {
            if (started) {
                command("pg_ctl", "-D", data.toString(), "-m", "fast", "-w", "stop");
                started = false;
            }
        }
    }
}
