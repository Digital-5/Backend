package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password=",
        "spring.datasource.url=jdbc:h2:mem:bootstrap;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE", "D5_FIREBASE_PROJECT_ID="
})
class BootstrapServiceTest {
    private static final long START = 1_800_000_000_123L;
    @Autowired BootstrapService bootstrap;
    @Autowired JdbcTemplate jdbc;
    @Autowired PlatformTransactionManager manager;
    @MockitoBean DatabaseClock clock;
    private TransactionTemplate transaction;

    @BeforeEach
    void freshInstallation() {
        transaction = new TransactionTemplate(manager);
        when(clock.now()).thenReturn(START);
        jdbc.update("""
                UPDATE admission_state
                SET bootstrap_sealed = FALSE, bootstrap_digest = NULL, bootstrap_expires_at = NULL WHERE id = 1
                """);
    }

    @Test
    void committedBeforeReturnAndOnlyManualSetupCanReplaceAnExpiredCode() throws DigitalException {
        var first = transaction.execute(status -> {
            status.setRollbackOnly();
            return bootstrap.issue(false).orElseThrow();
        });
        assertEquals(START + 900_000, first.expiresAt());
        assertFalse(first.toString().contains(first.code()));
        var digest = InviteSecrets.codeDigest(first.code());
        assertTrue(digest.equals(jdbc.queryForObject("SELECT bootstrap_digest FROM admission_state", String.class)));
        when(clock.now()).thenReturn(first.expiresAt() - 1);
        assertTrue(bootstrap.issue(false).isEmpty());
        assertTrue(bootstrap.issue(true).isEmpty());
        transaction.executeWithoutResult(status -> {
            assertTrue(assertDoesNotThrow(() -> bootstrap.redeem(digest)));
            status.setRollbackOnly();
        });

        when(clock.now()).thenReturn(first.expiresAt());
        invalid(digest);
        assertTrue(bootstrap.issue(false).isEmpty());
        var next = bootstrap.issue(true).orElseThrow();
        assertEquals(first.expiresAt() + 900_000, next.expiresAt());
        invalid(digest);
        assertTrue(redeem(InviteSecrets.codeDigest(next.code())));
    }

    @Test
    void onlyACommittedFirstRegistrationSealsEvenWithNoAccountsLeft() throws DigitalException {
        invalid(null);
        var starter = bootstrap.issue(true).orElseThrow();
        var digest = InviteSecrets.codeDigest(starter.code());
        invalid(InviteSecrets.digest("unrelated"));
        assertThrows(IllegalTransactionStateException.class, () -> bootstrap.redeem(digest));
        transaction.executeWithoutResult(status -> {
            boolean accepted = assertDoesNotThrow(() -> bootstrap.redeem(digest));
            assertTrue(accepted);
            status.setRollbackOnly();
        });

        assertTrue(redeem(digest));
        assertFalse(redeem(digest));
        assertEquals(1, jdbc.queryForObject("""
                SELECT COUNT(*) FROM admission_state
                WHERE bootstrap_sealed AND bootstrap_digest IS NULL AND bootstrap_expires_at IS NULL
                """, Integer.class));
        when(clock.now()).thenReturn(starter.expiresAt());
        assertTrue(bootstrap.issue(false).isEmpty());
        assertTrue(bootstrap.issue(true).isEmpty());
    }

    @Test
    void concurrentStartsAndFirstRegistrationsEachHaveJustOneWinner() throws Exception {
        var starts = race(() -> bootstrap.issue(false), () -> bootstrap.issue(false));
        assertEquals(1, starts.stream().filter(Optional::isPresent).count());
        var starter = starts.stream().flatMap(Optional::stream).findFirst().orElseThrow();
        var digest = InviteSecrets.codeDigest(starter.code());
        var registrations = race(() -> redeem(digest), () -> redeem(digest));
        assertEquals(1, registrations.stream().filter(Boolean::booleanValue).count());
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "D5_PHOTO_PG_BIN", matches = ".+")
    void independentPostgresAppsIssueOnlyOneCodeAndKeepTheSealAcrossRestart(@TempDir Path tmp) throws Exception {
        try (var db = new PostgresCluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            Class<?>[] services = {BootstrapService.class};
            try (var first = db.context(services); var second = db.context(services)) {
                var a = first.getBean(BootstrapService.class);
                var b = second.getBean(BootstrapService.class);
                var starts = race(() -> a.issue(false), () -> b.issue(false));
                assertEquals(1, starts.stream().filter(Optional::isPresent).count());
                var starter = starts.stream().flatMap(Optional::stream).findFirst().orElseThrow();
                String digest = InviteSecrets.codeDigest(starter.code());
                var txA = new TransactionTemplate(first.getBean(PlatformTransactionManager.class));
                var txB = new TransactionTemplate(second.getBean(PlatformTransactionManager.class));
                var results = race(() -> txA.execute(s -> assertDoesNotThrow(() -> a.redeem(digest))),
                        () -> txB.execute(s -> assertDoesNotThrow(() -> b.redeem(digest))));
                assertEquals(1, results.stream().filter(Boolean::booleanValue).count());
            }
            db.close();
            db.start();
            try (var restarted = db.context(services)) {
                var service = restarted.getBean(BootstrapService.class);
                assertEquals(BootstrapService.Status.SEALED, service.status());
                assertTrue(service.issue(true).isEmpty());
            }
        }
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "D5_PHOTO_PG_BIN", matches = ".+")
    void postgresUpgradeGrantsOnlyTemporaryAccessAndNeverBootstraps(@TempDir Path tmp) throws Exception {
        try (var db = new PostgresCluster(tmp)) {
            db.start();
            Flyway.configure().dataSource(db.dataSource()).target("7").load().migrate();
            var sql = new JdbcTemplate(db.dataSource());
            sql.update("INSERT INTO account (uuid, username, status, created_at) VALUES ('previous', 'pending', 0, 1)");
            Flyway.configure().dataSource(db.dataSource()).load().migrate();
            try (var context = db.context(new Class<?>[]{BootstrapService.class, AccountAccessPolicy.class})) {
                assertTrue(context.getBean(BootstrapService.class).issue(true).isEmpty());
                var policy = context.getBean(AccountAccessPolicy.class);
                boolean eligible = sql.queryForObject("SELECT legacy_pending FROM account WHERE uuid = 'previous'",
                        Boolean.class);
                assertTrue(policy.canUseApp((short) 0, false, eligible));
                assertFalse(policy.canUseApp((short) 0, false, false));
                sql.update("UPDATE admission_state SET grace_until = cutover_at WHERE id = 1");
                assertFalse(policy.canUseApp((short) 0, false, eligible));
            }
        }
    }

    private void invalid(String digest) {
        transaction.executeWithoutResult(status -> {
            var error = assertThrows(DigitalException.class, () -> bootstrap.redeem(digest));
            assertEquals("INVITE_INVALID", error.getCode());
            status.setRollbackOnly();
        });
    }

    private boolean redeem(String digest) {
        return transaction.execute(status -> assertDoesNotThrow(() -> bootstrap.redeem(digest)));
    }

    private static <T> List<T> race(Callable<T> left, Callable<T> right) throws Exception {
        var barrier = new CyclicBarrier(2);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> {
                barrier.await(5, TimeUnit.SECONDS);
                return left.call();
            });
            var second = pool.submit(() -> {
                barrier.await(5, TimeUnit.SECONDS);
                return right.call();
            });
            return List.of(first.get(10, TimeUnit.SECONDS), second.get(10, TimeUnit.SECONDS));
        }
    }
}
