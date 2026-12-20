package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.springframework.jdbc.core.JdbcTemplate;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Rejects traffic for accounts that are moving to a new phone. Callers must hold the
 * account row lock ({@code AccountRepository.lockByUuid}) so that the check and their
 * write are atomic with respect to the transfer.
 */
@Component
@RequiredArgsConstructor
public class TransferLock {
    public static final String CODE = "ACCOUNT_TRANSFER_IN_PROGRESS";

    private final JdbcTemplate jdbc;

    public boolean isLocked(String userId) {
        return jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM account_transfer WHERE user_id = ? AND expires_at > ?)",
                Boolean.class, userId, System.currentTimeMillis());
    }

    public void requireUnlocked(String... userIds) throws DigitalException {
        for (String userId : userIds) {
            if (isLocked(userId)) {
                throw new DigitalException(HttpStatus.LOCKED, CODE,
                        "This account is moving to a new phone. Try again later.");
            }
        }
    }
}
