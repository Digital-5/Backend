package com.digital5.service;

import com.digital5.exception.DigitalException;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class BootstrapService {
    private static final long LIFETIME = Duration.ofMinutes(15).toMillis();
    private final JdbcTemplate jdbc;
    private final DatabaseClock clock;

    public record Starter(String code, long expiresAt) {
        @Override
        public String toString() {
            return "Starter[redacted]";
        }
    }

    public enum Status {
        PENDING, ACTIVE, EXPIRED, SEALED;

        public boolean eligible(boolean manual) {
            return this == PENDING || (manual && this == EXPIRED);
        }
    }

    private record State(boolean sealed, Long expiresAt) {
        Status at(long now) {
            if (sealed) return Status.SEALED;
            if (expiresAt == null) return Status.PENDING;
            return now < expiresAt ? Status.ACTIVE : Status.EXPIRED;
        }
    }

    private State state(boolean lock) {
        return jdbc.queryForObject("""
                SELECT bootstrap_sealed, bootstrap_expires_at FROM admission_state WHERE id = 1
                """ + (lock ? " FOR UPDATE" : ""),
                (rs, n) -> new State(rs.getBoolean(1), rs.getObject(2, Long.class)));
    }

    // Only a prompt hint: never hold a row lock while waiting for an operator.
    public Status status() {
        return state(false).at(clock.now());
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Optional<Starter> issue(boolean manual) {
        State current = state(true);
        long now = clock.now();
        if (!current.at(now).eligible(manual)) return Optional.empty();

        String code = InviteSecrets.generate();
        long expiresAt = Math.addExact(now, LIFETIME);
        if (jdbc.update("""
                UPDATE admission_state SET bootstrap_digest = ?, bootstrap_expires_at = ? WHERE id = 1
                """, InviteSecrets.digest(code), expiresAt) != 1) {
            throw new IllegalStateException("Could not persist bootstrap state.");
        }
        return Optional.of(new Starter(code, expiresAt));
    }

    @Transactional(propagation = Propagation.MANDATORY, rollbackFor = DigitalException.class)
    public boolean redeem(String codeDigest) throws DigitalException {
        // Sealing is permanent. Avoid serializing all subsequent member registrations.
        if (state(false).sealed() || state(true).sealed()) return false;
        if (jdbc.update("""
                UPDATE admission_state
                SET bootstrap_sealed = TRUE, bootstrap_digest = NULL, bootstrap_expires_at = NULL
                WHERE id = 1 AND bootstrap_digest = ? AND bootstrap_expires_at > ?
                """, codeDigest, clock.now()) != 1) {
            throw InviteSecrets.invalid();
        }
        return true;
    }
}
