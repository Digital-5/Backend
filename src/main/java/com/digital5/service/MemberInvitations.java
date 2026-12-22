package com.digital5.service;

import com.digital5.data.models.AdmissionWire.Invite;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
@Transactional(isolation = Isolation.READ_COMMITTED, rollbackFor = DigitalException.class)
public class MemberInvitations {
    private static final long LIFETIME = Duration.ofDays(7).toMillis();
    private final AccountRepository accounts;
    private final AccountAccessPolicy access;
    private final JdbcTemplate jdbc;
    private final DatabaseClock clock;
    private final SignupUrl signup;

    public Invite issue(String userId) throws DigitalException {
        requireInviter(userId);
        charge("issue:" + userId, 10, Duration.ofHours(1));
        String code = InviteSecrets.generate();
        String secret;
        do {
            secret = InviteSecrets.generate();
        } while (secret.equals(code));
        long expiresAt = clock.now() + LIFETIME;
        jdbc.update("INSERT INTO member_invite (code_digest, revocation_digest, expires_at) VALUES (?, ?, ?)",
                InviteSecrets.digest(code), InviteSecrets.digest(secret), expiresAt);
        return new Invite(signup.value() + "#invite=" + code, expiresAt, secret);
    }

    public void revoke(String userId, String revocationSecret) throws DigitalException {
        requireInviter(userId);
        jdbc.update("DELETE FROM member_invite WHERE revocation_digest = ?",
                InviteSecrets.digest(revocationSecret == null ? "" : revocationSecret));
    }

    private void requireInviter(String userId) throws DigitalException {
        accounts.lockByUuid(userId).filter(account -> access.describe(account).canInvite())
                .orElseThrow(AccountAccessPolicy::denied);
    }

    @Transactional(propagation = Propagation.MANDATORY, rollbackFor = DigitalException.class)
    public void redeem(String codeDigest) throws DigitalException {
        // A competing redemption can hold the lock past expiry and then roll back.
        if (jdbc.queryForList("SELECT 1 FROM member_invite WHERE code_digest = ? FOR UPDATE",
                Integer.class, codeDigest).isEmpty()
                || jdbc.update("DELETE FROM member_invite WHERE code_digest = ? AND expires_at > ?",
                codeDigest, clock.now()) != 1) {
            throw InviteSecrets.invalid();
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW, isolation = Isolation.READ_COMMITTED)
    public void limitRedemption(String remoteAddress) throws DigitalException {
        charge("redeem:" + remoteAddress, 60, Duration.ofMinutes(1));
    }

    private record Bucket(int attempts, long expiresAt) {}

    private void charge(String subject, int limit, Duration window) throws DigitalException {
        String key = InviteSecrets.digest(subject);
        while (true) {
            var rows = jdbc.query("SELECT attempts, expires_at FROM invite_rate_limit WHERE bucket = ? FOR UPDATE",
                    (rs, n) -> new Bucket(rs.getInt(1), rs.getLong(2)), key);
            long now = clock.now();
            if (rows.isEmpty()) {
                // A missing row cannot be locked. Retry under the winner's lock on concurrent first use.
                if (jdbc.update("""
                        INSERT INTO invite_rate_limit (bucket, attempts, expires_at)
                        VALUES (?, 1, ?) ON CONFLICT DO NOTHING
                        """, key, now + window.toMillis()) == 1) return;
                continue;
            }
            Bucket bucket = rows.getFirst();
            if (bucket.expiresAt() <= now) bucket = new Bucket(0, now + window.toMillis());
            if (bucket.attempts() >= limit) {
                throw new DigitalException(HttpStatus.TOO_MANY_REQUESTS, "INVITE_RATE_LIMITED",
                        "Too many invitation attempts.");
            }
            jdbc.update("UPDATE invite_rate_limit SET attempts = ?, expires_at = ? WHERE bucket = ?",
                    bucket.attempts() + 1, bucket.expiresAt(), key);
            return;
        }
    }

    @Scheduled(fixedDelay = 1, timeUnit = TimeUnit.MINUTES)
    public void purgeExpired() {
        long now = clock.now();
        jdbc.update("DELETE FROM invite_rate_limit WHERE expires_at <= ?", now);
        jdbc.update("DELETE FROM member_invite WHERE expires_at <= ?", now);
    }
}
