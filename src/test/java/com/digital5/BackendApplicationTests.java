package com.digital5;

import com.digital5.data.models.ProtocolWire.*;
import com.digital5.entity.AccountEntity;
import com.digital5.entity.ProtocolDevice;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.digital5.service.AccountService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class BackendApplicationTests {
    @Autowired AccountRepository accounts;
    @Autowired ProtocolDeviceRepository devices;
    @Autowired AccountService accountService;

    @Test
    void contextLoads() {
    }

    @Test
    @Transactional
    void usernameLookupFindsOnlyMessagingAccountsAndRejectsSelf() throws DigitalException {
        accounts.save(new AccountEntity("alice-id", "alice", (short) 1, 0));
        accounts.save(new AccountEntity("bob-id", "Bob123", (short) 1, 0));
        accounts.save(new AccountEntity("legacy-id", "legacy", (short) 1, 0));
        devices.save(new ProtocolDevice("bob-id", new KeyUpload("identity",
                new SignedEcPreKey(1L, "ec", "signature"), new KemPreKey(1L, "kem", "signature", true),
                List.of(), List.of())));

        assertEquals(new AccountName("bob-id", "Bob123"), accountService.lookupUsername("alice-id", " BOB123 "));
        assertEquals(HttpStatus.NOT_FOUND, assertThrows(DigitalException.class,
                () -> accountService.lookupUsername("alice-id", "legacy")).getStatusCode());
        assertEquals(HttpStatus.BAD_REQUEST, assertThrows(DigitalException.class,
                () -> accountService.lookupUsername("bob-id", "bob123")).getStatusCode());
    }
}
