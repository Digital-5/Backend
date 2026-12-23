package com.digital5.service;

import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

@Component
@RequiredArgsConstructor
public class TransferHistoryStore {
    private final JdbcTemplate jdbc;

    void save(String transferId, String receiptHash, byte[] ciphertext) {
        jdbc.update("INSERT INTO account_transfer_history (transfer_id, receipt_hash, ciphertext) VALUES (?, ?, ?)",
                transferId, receiptHash, ciphertext);
    }

    Optional<byte[]> ciphertext(String transferId) {
        return jdbc.query("SELECT ciphertext FROM account_transfer_history WHERE transfer_id = ?",
                (rs, n) -> rs.getBytes(1), transferId).stream().findFirst();
    }

    Optional<String> expectedHash(String transferId) {
        return jdbc.query("SELECT receipt_hash FROM account_transfer_history WHERE transfer_id = ?",
                (rs, n) -> rs.getString(1), transferId).stream().findFirst();
    }

    void saveReceipt(String transferId, String receipt) {
        jdbc.update("INSERT INTO account_transfer_receipt (transfer_id, receipt, expires_at) VALUES (?, ?, ?)",
                transferId, receipt, System.currentTimeMillis() + Duration.ofHours(24).toMillis());
    }

    Optional<String> receipt(String transferId) {
        return jdbc.query("SELECT receipt FROM account_transfer_receipt WHERE transfer_id = ? AND expires_at > ?",
                (rs, n) -> rs.getString(1), transferId, System.currentTimeMillis()).stream().findFirst();
    }

    @Scheduled(fixedDelay = 1, timeUnit = TimeUnit.MINUTES)
    public void purgeExpired() {
        long now = System.currentTimeMillis();
        jdbc.update("DELETE FROM account_transfer WHERE expires_at <= ?", now);
        jdbc.update("DELETE FROM account_transfer_receipt WHERE expires_at <= ?", now);
    }
}
