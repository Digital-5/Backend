package com.digital5.service;

import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.function.Executable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

public abstract class PhotoQueueFixture {
    public static final String FIXTURE_IDENTITY = "BQ" + "A".repeat(42); // Base64(0x05 || 32 zero bytes), fixtures only.
    @Autowired PhotoQueueService queue;
    @Autowired JdbcTemplate jdbc;
    final UUID id = UUID.randomUUID();
    final String sender = UUID.randomUUID().toString(), recipient = UUID.randomUUID().toString();
    final byte[] bytes = {0, -1, 12, 0};
    String receipt, hash;

    @BeforeEach
    void setUp() throws Exception {
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        receipt = HexFormat.of().formatHex(raw);
        hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
        addAccount(sender, true);
        addAccount(recipient, true);
    }

    static AccountEntity actor(String user) {
        // Fresh test accounts are at generation zero (the JWT filter supplies this snapshot in production).
        return new AccountEntity(user, user, (short) 0, 1L);
    }

    void addAccount(String user, boolean device) {
        jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, 0, 1)", user, user);
        if (device) jdbc.update("""
                INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key,
                    signed_key_signature, kem_key_id, kem_key, kem_key_signature)
                VALUES (?, ?, 1, 'signed', 'sig', 1, 'kem', 'sig')
                """, user, FIXTURE_IDENTITY);
    }

    static void denied(HttpStatus code, Executable call) {
        assertEquals(code, assertThrows(DigitalException.class, call).getStatusCode());
    }
}