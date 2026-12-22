package com.digital5.service;

import com.digital5.exception.DigitalException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.function.Executable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

public abstract class PhotoQueueFixture extends MessagingFixture {
    @Autowired PhotoQueueService queue;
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

    static void denied(HttpStatus code, Executable call) {
        assertEquals(code, assertThrows(DigitalException.class, call).getStatusCode());
    }
}
