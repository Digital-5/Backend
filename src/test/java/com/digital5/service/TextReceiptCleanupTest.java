package com.digital5.service;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;

@SpringBootTest(properties = {"D5_FIREBASE_PROJECT_ID=", "text.retry.sweep-delay-ms=3600000",
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password=",
        "spring.datasource.url=jdbc:h2:mem:text_cleanup;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE"})
class TextReceiptCleanupTest {
    @Autowired JdbcTemplate jdbc;
    @Autowired TextReceipts receipts;

    @Test void eachSweepOnlyDeletesOneBatchAndNeverAnAheadOfClockTombstone() {
        for (int i = 1; i <= 258; i++) {
            jdbc.update("INSERT INTO text_retry_receipt VALUES (?, 'sender', ?, 'digest', 'name', 1, ?)",
                    i, UUID.randomUUID(), i == 258 ? Long.MAX_VALUE : 1L);
        }
        receipts.purgeExpired();
        assertEquals(2, jdbc.queryForObject("SELECT COUNT(*) FROM text_retry_receipt", Integer.class));
        receipts.purgeExpired();
        assertEquals(258, jdbc.queryForObject("SELECT envelope_id FROM text_retry_receipt", Integer.class));
    }
}
