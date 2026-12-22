package com.digital5.service;

import com.digital5.data.models.AdmissionWire.Invite;
import com.digital5.exception.DigitalException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static com.digital5.data.AccountStatus.UNVERIFIED;
import static com.digital5.data.AccountStatus.VERIFIED;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

@SpringBootTest(properties = {
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password=",
        "spring.datasource.url=jdbc:h2:mem:member_invitations;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
        "D5_FIREBASE_PROJECT_ID="
})
class MemberInvitationsTest {
    private static final long NOW = 1_800_000_000_000L;
    @Autowired MemberInvitations invitations;
    @Autowired JdbcTemplate jdbc;
    @Autowired SignupUrl signup;
    @Autowired TransactionTemplate transactions;
    @MockitoBean DatabaseClock clock;
    private String member;

    @BeforeEach
    void setUp() {
        when(clock.now()).thenReturn(NOW);
        jdbc.update("DELETE FROM member_invite");
        jdbc.update("DELETE FROM invite_rate_limit");
        member = verifiedMember();
    }

    private String verifiedMember() {
        String id = UUID.randomUUID().toString();
        jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, ?, ?)",
                id, id, VERIFIED.toShort(), NOW);
        return id;
    }

    private String code(Invite invite) {
        String prefix = signup.value() + "#invite=";
        assertTrue(invite.inviteUrl().startsWith(prefix));
        return invite.inviteUrl().substring(prefix.length());
    }

    @Test
    void onlyDigestsAreStoredAndExpiryIsExclusiveEvenBeforeCleanup() throws Exception {
        Invite invite = invitations.issue(member);
        String code = code(invite);
        assertFalse(code.equals(invite.revocationSecret()));
        assertEquals(NOW + Duration.ofDays(7).toMillis(), invite.expiresAt());
        String digest = InviteSecrets.codeDigest(code);
        assertEquals(1, jdbc.queryForObject("""
                SELECT COUNT(*) FROM member_invite WHERE code_digest = ? AND revocation_digest = ? AND expires_at = ?
                """, Integer.class, digest, InviteSecrets.codeDigest(invite.revocationSecret()), invite.expiresAt()));

        when(clock.now()).thenReturn(invite.expiresAt());
        assertEquals("INVITE_INVALID", redeem(digest));
        Invite fresh = invitations.issue(verifiedMember());
        invitations.purgeExpired();
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM member_invite", Integer.class));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM invite_rate_limit", Integer.class));
        assertEquals("OK", redeem(InviteSecrets.codeDigest(code(fresh))));
    }

    @Test
    void bothActionsRecheckCurrentVerificationEvenDuringGrace() throws Exception {
        Invite invite = invitations.issue(member);
        jdbc.update("UPDATE admission_state SET grace_until = ? WHERE id = 1", NOW + 1);
        jdbc.update("UPDATE account SET status = ?, legacy_pending = TRUE WHERE uuid = ?", UNVERIFIED.toShort(), member);
        assertIneligible(invite);
        jdbc.update("UPDATE account SET status = ?, legacy_pending = FALSE, suspended = TRUE WHERE uuid = ?",
                VERIFIED.toShort(), member);
        assertIneligible(invite);
        jdbc.update("DELETE FROM account WHERE uuid = ?", member);
        assertIneligible(invite);
        assertEquals("OK", redeem(InviteSecrets.codeDigest(code(invite))));
    }

    private void assertIneligible(Invite invite) {
        assertEquals("ACCOUNT_INACTIVE", assertThrows(DigitalException.class, () -> invitations.issue(member)).getCode());
        assertEquals("ACCOUNT_INACTIVE", assertThrows(DigitalException.class,
                () -> invitations.revoke(member, invite.revocationSecret())).getCode());
    }

    @Test
    void onlyTheSeparateCapabilityRevokesAndRepeatedRevocationIsSilent() throws Exception {
        Invite invite = invitations.issue(member);
        String other = verifiedMember();
        invitations.revoke(other, null);
        invitations.revoke(other, "invalid");
        invitations.revoke(other, InviteSecrets.generate());
        invitations.revoke(other, code(invite));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM member_invite", Integer.class));
        invitations.revoke(other, invite.revocationSecret());
        invitations.revoke(other, invite.revocationSecret());
        assertEquals("INVITE_INVALID", redeem(InviteSecrets.codeDigest(code(invite))));
    }

    @Test
    void rollbackPreservesTheInviteAndOnlyOneConcurrentTransactionCanConsumeIt() throws Exception {
        Invite invite = invitations.issue(member);
        String digest = InviteSecrets.codeDigest(code(invite));
        when(clock.now()).thenReturn(invite.expiresAt() - 1);
        transactions.executeWithoutResult(status -> {
            assertDoesNotThrow(() -> invitations.redeem(digest));
            status.setRollbackOnly();
        });
        assertEquals(List.of("INVITE_INVALID", "OK"), race(() -> redeem(digest)));
        invitations.revoke(member, invite.revocationSecret());
    }

    private String redeem(String digest) {
        return transactions.execute(status -> {
            try {
                invitations.redeem(digest);
                return "OK";
            } catch (DigitalException failure) {
                status.setRollbackOnly();
                return failure.getCode();
            }
        });
    }

    @Test
    void issuanceLimitIsPerMemberAndRevocationDoesNotRefundIt() throws Exception {
        invitations.revoke(member, invitations.issue(member).revocationSecret());
        for (int i = 1; i < 10; i++) invitations.issue(member);
        assertLimited(() -> invitations.issue(member));
        invitations.issue(verifiedMember());
        when(clock.now()).thenReturn(NOW + Duration.ofHours(1).toMillis());
        invitations.issue(member);
    }

    @Test
    void addressChargesSurviveFailureAndSerializeConcurrentFirstAndLastAttempts() throws Exception {
        String address = "192.0.2.7";
        Callable<String> attempt = () -> {
            invitations.limitRedemption(address);
            return "OK";
        };
        assertEquals(List.of("OK", "OK"), race(attempt));
        transactions.executeWithoutResult(status -> {
            for (int i = 2; i < 59; i++) assertDoesNotThrow(() -> invitations.limitRedemption(address));
            status.setRollbackOnly();
        });
        assertEquals(List.of("INVITE_RATE_LIMITED", "OK"), race(attempt));
        assertLimited(() -> invitations.limitRedemption(address));
        invitations.limitRedemption("192.0.2.8");
        var keys = jdbc.queryForList("SELECT bucket FROM invite_rate_limit", String.class);
        assertEquals(2, keys.size());
        assertTrue(keys.stream().allMatch(key -> key.matches("[0-9a-f]{64}")));
        when(clock.now()).thenReturn(NOW + Duration.ofMinutes(1).toMillis());
        invitations.limitRedemption(address);
    }

    private static void assertLimited(Executable action) {
        DigitalException failure = assertThrows(DigitalException.class, action);
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, failure.getStatusCode());
        assertEquals("INVITE_RATE_LIMITED", failure.getCode());
    }

    private static List<String> race(Callable<String> action) throws Exception {
        var start = new CyclicBarrier(2);
        Callable<String> attempt = () -> {
            start.await(5, TimeUnit.SECONDS);
            try {
                return action.call();
            } catch (DigitalException failure) {
                return failure.getCode();
            }
        };
        try (var pool = Executors.newFixedThreadPool(2)) {
            var a = pool.submit(attempt);
            var b = pool.submit(attempt);
            return Stream.of(a.get(10, TimeUnit.SECONDS), b.get(10, TimeUnit.SECONDS)).sorted().toList();
        }
    }
}
