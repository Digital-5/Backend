package com.digital5.service;

import com.digital5.entity.AccountEntity;
import com.digital5.exception.DigitalException;
import com.digital5.logger.LogLevel;
import com.digital5.logger.Logger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class JWTServiceTest {

    @Mock
    private AccountService accountService;

    @Mock
    private PublicKeyService publicKeyService;

    private JWTService jwtService;

    private static final String TEST_UUID = "550e8400-e29b-41d4-a716-446655440000";

    @BeforeEach
    void setUp() {
        jwtService = new JWTService(accountService, publicKeyService);
    }

    // --- Helper methods ---

    private String buildJwt(String headerJson, String payloadJson, String signature) {
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(headerJson.getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        return header + "." + payload + "." + signature;
    }

    private String validHeader() {
        return "{\"alg\":\"XEdDSA\",\"typ\":\"JWT\"}";
    }

    private String validPayload() {
        long now = Instant.now().getEpochSecond();
        long exp = Instant.now().plusSeconds(600).getEpochSecond();
        return "{\"sub\":\"" + TEST_UUID + "\",\"iat\":" + now + ",\"exp\":" + exp + "}";
    }

    private void mockAccountExists() {
        AccountEntity account = new AccountEntity();
        account.setUuid(TEST_UUID);
        account.setUsername("testuser");
        when(accountService.getUserFromUUID(TEST_UUID)).thenReturn(account);
    }

    private void mockSignatureValid() {
        when(publicKeyService.verifySignature(eq(TEST_UUID), anyString(), anyString()))
                .thenReturn(true);
    }

    private void assertRejection(String token, String category, String clientMessage) {
        try (var log = mockStatic(Logger.class)) {
            DigitalException error = assertThrows(DigitalException.class, () -> jwtService.verifyAccount(token));
            assertEquals(HttpStatus.BAD_REQUEST, error.getStatusCode());
            assertEquals(clientMessage, error.getMessage());
            log.verify(() -> Logger.log(LogLevel.WARN, "JWT rejected: " + category));
            log.verifyNoMoreInteractions();
        }
    }

    private void assertFormatRejection(String token, String category) {
        assertRejection(token, category, "Invalid JWT token format.");
    }

    @Test
    void malformedPayloadDoesNotLogDecoderDetails() {
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(validHeader().getBytes(StandardCharsets.UTF_8));
        assertRejection(header + ".!fixture-payload.fixture-signature", "encoding", "Invalid JWT token.");
    }

    // --- Tests ---

    @Test
    void validTokenReturnsAuthenticatedAccount() throws Exception {
        mockAccountExists();
        mockSignatureValid();

        String token = buildJwt(validHeader(), validPayload(), "aabbccdd");
        AccountEntity result = jwtService.verifyAccount(token);

        assertEquals(TEST_UUID, result.getUuid());
        var order = org.mockito.Mockito.inOrder(accountService, publicKeyService);
        order.verify(accountService).getUserFromUUID(TEST_UUID);
        order.verify(publicKeyService).verifySignature(eq(TEST_UUID), anyString(), anyString());
        order.verifyNoMoreInteractions();
    }

    @Test
    void verifyJWT_null_throwsException() {
        assertThrows(DigitalException.class, () -> jwtService.verifyAccount(null));
    }

    @Test
    void verifyJWT_empty_throwsException() {
        assertThrows(DigitalException.class, () -> jwtService.verifyAccount(""));
    }

    @Test
    void verifyJWT_wrongPartCount_throwsException() {
        assertFormatRejection("only.two", "structure");
        assertFormatRejection("a.b.c.d", "structure");
    }

    @Test
    void verifyJWT_wrongAlgorithm_throwsException() {
        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        String token = buildJwt(header, validPayload(), "sig");
        assertFormatRejection(token, "header");
    }

    @Test
    void verifyJWT_wrongType_throwsException() {
        String header = "{\"alg\":\"XEdDSA\",\"typ\":\"JWS\"}";
        String token = buildJwt(header, validPayload(), "sig");
        assertFormatRejection(token, "header");
    }

    @Test
    void verifyJWT_missingSubject_throwsException() {
        long now = Instant.now().getEpochSecond();
        String payload = "{\"iat\":" + now + ",\"exp\":" + (now + 600) + "}";
        String token = buildJwt(validHeader(), payload, "sig");
        assertFormatRejection(token, "missing subject");
    }

    @Test
    void verifyJWT_unknownUser_throwsException() {
        mockSignatureValid();
        when(accountService.getUserFromUUID(TEST_UUID)).thenReturn(null);

        String token = buildJwt(validHeader(), validPayload(), "sig");
        assertFormatRejection(token, "account");
    }

    @Test
    void verifyJWT_expiredToken_throwsException() {
        mockAccountExists();
        mockSignatureValid();

        long past = Instant.now().minusSeconds(7200).getEpochSecond();
        long expired = Instant.now().minusSeconds(3600).getEpochSecond();
        String payload = "{\"sub\":\"" + TEST_UUID + "\",\"iat\":" + past + ",\"exp\":" + expired + "}";

        String token = buildJwt(validHeader(), payload, "sig");
        assertFormatRejection(token, "expired");
    }

    @Test
    void verifyJWT_futureIssuedAt_throwsException() {
        mockAccountExists();
        mockSignatureValid();

        // iat beyond the 60s clock-skew allowance, exp still within the 15 min max
        long future = Instant.now().plusSeconds(300).getEpochSecond();
        long exp = Instant.now().plusSeconds(600).getEpochSecond();
        String payload = "{\"sub\":\"" + TEST_UUID + "\",\"iat\":" + future + ",\"exp\":" + exp + "}";

        String token = buildJwt(validHeader(), payload, "sig");
        assertFormatRejection(token, "future issue time");
    }

    @Test
    void verifyJWT_expiryTooFarInFuture_throwsException() {
        mockAccountExists();
        mockSignatureValid();

        long now = Instant.now().getEpochSecond();
        // Expires in 16 minutes (exceeds 15 minute max)
        long exp = Instant.now().plusSeconds(16 * 60).getEpochSecond();
        String payload = "{\"sub\":\"" + TEST_UUID + "\",\"iat\":" + now + ",\"exp\":" + exp + "}";

        String token = buildJwt(validHeader(), payload, "sig");
        assertFormatRejection(token, "excessive validity");
    }

    @Test
    void verifyJWT_invalidSignature_throwsException() {
        when(publicKeyService.verifySignature(eq(TEST_UUID), anyString(), anyString()))
                .thenReturn(false);

        String token = buildJwt(validHeader(), validPayload(), "badsig");
        assertFormatRejection(token, "signature");
    }

    @Test
    void verifyJWT_headerNotBase64_throwsException() {
        String token = "not-base64!." +
                Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(validPayload().getBytes(StandardCharsets.UTF_8)) +
                ".sig";
        assertFormatRejection(token, "header");
    }

    @Test
    void verifyJWT_missingIat_throwsException() {
        mockAccountExists();
        mockSignatureValid();

        long exp = Instant.now().plusSeconds(600).getEpochSecond();
        String payload = "{\"sub\":\"" + TEST_UUID + "\",\"exp\":" + exp + "}";

        String token = buildJwt(validHeader(), payload, "sig");
        assertFormatRejection(token, "missing issue time");
    }

    @Test
    void verifyJWT_missingExp_throwsException() {
        mockAccountExists();
        mockSignatureValid();

        long now = Instant.now().getEpochSecond();
        String payload = "{\"sub\":\"" + TEST_UUID + "\",\"iat\":" + now + "}";

        String token = buildJwt(validHeader(), payload, "sig");
        assertFormatRejection(token, "missing expiry");
    }
}
