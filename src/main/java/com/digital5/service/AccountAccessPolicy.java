package com.digital5.service;

import com.digital5.data.models.AdmissionWire.Access;
import com.digital5.data.models.AdmissionWire.Mode;
import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import static com.digital5.data.AccountStatus.*;

@Service
@RequiredArgsConstructor
public class AccountAccessPolicy {
    private final JdbcTemplate jdbc;
    private final DatabaseClock clock;

    private boolean inGrace() {
        long deadline = jdbc.queryForObject("SELECT grace_until FROM admission_state WHERE id = 1", Long.class);
        return clock.now() < deadline;
    }

    public Access describe(AccountEntity account) {
        return decide(account.getStatus(), account.isSuspended(), account.isLegacyPending(), inGrace());
    }

    private static Access decide(short status, boolean suspended, boolean legacyPending, boolean grace) {
        if (suspended && status != DELETED.toShort()) status = SUSPENDED.toShort();
        boolean verified = status == VERIFIED.toShort();
        boolean eligible = legacyPending && status == UNVERIFIED.toShort();
        return new Access(status, verified || (eligible && grace), eligible, verified,
                grace ? Mode.GRACE : Mode.ENFORCED);
    }

    // Use one database-clock decision for every account in a single listing.
    Snapshot snapshot() {
        return new Snapshot(inGrace());
    }

    record Snapshot(boolean grace) {
        boolean canUseApp(short status, boolean suspended, boolean legacyPending) {
            return decide(status, suspended, legacyPending, grace).canUseApp();
        }
    }

    boolean canUseApp(short status, boolean suspended, boolean legacyPending) {
        return decide(status, suspended, legacyPending, legacyPending && inGrace()).canUseApp();
    }

    public boolean canUseApp(AccountEntity account) {
        return canUseApp(account.getStatus(), account.isSuspended(), account.isLegacyPending());
    }

    public void requireUse(AccountEntity account) throws DigitalException {
        if (!canUseApp(account)) throw denied();
    }

    static DigitalException denied() {
        return new DigitalException(HttpStatus.FORBIDDEN, "ACCOUNT_INACTIVE", "Account access is restricted.");
    }
}
