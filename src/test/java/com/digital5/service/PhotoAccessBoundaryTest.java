package com.digital5.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;

import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password=",
        "spring.datasource.url=jdbc:h2:mem:photo_access_boundary;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
        "D5_FIREBASE_PROJECT_ID="
})
class PhotoAccessBoundaryTest extends PhotoQueueFixture {
    private static final String PHOTO = "/photos/{id}";
    private static final String NOT_FOUND = "Photo or messaging account not found.";
    @Autowired WebApplicationContext context;
    @Autowired FilterChainProxy security;
    @Autowired ObjectMapper json;
    @Autowired PushNotifications pushes;
    @MockitoBean JWTService jwt;

    private MockMvc mvc;
    private PhotoQueueService.Status queued;
    private final String other = UUID.randomUUID().toString();

    @BeforeEach
    void queuePhoto() throws Exception {
        // Stub only token verification; the real service checks the stored account generation.
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(security).build();
        addAccount(other, true);
        for (String actor : new String[]{sender, recipient, other}) {
            when(jwt.verifyAccount(token(actor))).thenReturn(actor(actor));
        }
        queue.enable(actor(recipient));
        queued = queue.upload(actor(sender), recipient, FIXTURE_IDENTITY, id, bytes, hash);
    }

    @ParameterizedTest(name = "unrelated account sees only not-found (delivered={0})")
    @ValueSource(booleans = {false, true})
    void unrelatedAccountCannotDistinguishExistingFromMissingTransfer(boolean delivered) throws Exception {
        if (delivered) ackSuccessfully(id, receipt);
        long before = pendingBytes();
        for (UUID target : new UUID[]{id, UUID.randomUUID()}) {
            expectError(read(other, target), HttpStatus.NOT_FOUND, NOT_FOUND);
            expectError(statusOf(other, target), HttpStatus.NOT_FOUND, NOT_FOUND);
            // Even the correct proof does not grant the recipient's authority.
            expectError(ack(other, target, receipt), HttpStatus.NOT_FOUND, NOT_FOUND);
        }
        assertEquals(before, pendingBytes());
        if (delivered) {
            expectDelivered();
            expectError(statusOf(recipient, id), HttpStatus.NOT_FOUND, NOT_FOUND);
            expectError(read(sender, id), HttpStatus.NOT_FOUND, NOT_FOUND);
            expectError(ack(sender, id, receipt), HttpStatus.NOT_FOUND, NOT_FOUND);
        } else {
            expectQueued(id, sender, queued, bytes);
        }
    }

    @Test
    void suspensionAfterQueueingSuppressesPushAndPreventsAccessWithAnOlderSnapshot() throws Exception {
        String token = UUID.randomUUID().toString();
        jdbc.update("UPDATE protocol_device SET push_token = ? WHERE user_id = ?", token, recipient);
        assertEquals(token, pushes.activeToken(recipient));
        jdbc.update("UPDATE account SET suspended = TRUE WHERE uuid = ?", recipient);
        assertNull(pushes.activeToken(recipient));
        denied(HttpStatus.FORBIDDEN, () -> queue.download(actor(recipient), id));
        denied(HttpStatus.FORBIDDEN, () -> queue.acknowledge(actor(recipient), id, receipt));
        jdbc.update("UPDATE account SET suspended = FALSE WHERE uuid = ?", recipient);
        expectQueued(id, sender, queued, bytes);
    }

    @Test
    void receiptForAnotherTransferToTheSameRecipientCannotAcknowledgeEitherPhoto() throws Exception {
        UUID second = UUID.randomUUID();
        String secondReceipt = "b2".repeat(32);
        String secondHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(HexFormat.of().parseHex(secondReceipt)));
        byte[] secondBytes = {7, 8, 9};
        var secondQueued = queue.upload(actor(other), recipient, FIXTURE_IDENTITY, second, secondBytes, secondHash);
        long before = pendingBytes();

        expectError(ack(recipient, second, receipt), HttpStatus.BAD_REQUEST, "Invalid photo transfer or receipt.");
        expectError(statusOf(sender, second), HttpStatus.NOT_FOUND, NOT_FOUND);
        expectError(statusOf(other, id), HttpStatus.NOT_FOUND, NOT_FOUND);
        expectQueued(second, other, secondQueued, secondBytes);
        expectQueued(id, sender, queued, bytes);
        assertEquals(before, pendingBytes());

        ackSuccessfully(id, receipt);
        expectDelivered();
        expectQueued(second, other, secondQueued, secondBytes);
        assertEquals(before - bytes.length, pendingBytes());
    }

    @Test
    void malformedIdIsNotEchoedAndLeavesTheQueuedPhotoIntact() throws Exception {
        String invalid = "fixture-not-a-uuid";
        long before = pendingBytes();
        expectError(read(recipient, invalid), HttpStatus.BAD_REQUEST, "Invalid UUID.");
        expectError(statusOf(sender, invalid), HttpStatus.BAD_REQUEST, "Invalid UUID.");
        expectError(ack(recipient, invalid, receipt), HttpStatus.BAD_REQUEST, "Invalid UUID.");
        expectQueued(id, sender, queued, bytes);
        assertEquals(before, pendingBytes());
    }

    private void expectQueued(UUID transfer, String from, PhotoQueueService.Status accepted, byte[] payload)
            throws Exception {
        mvc.perform(read(recipient, transfer)).andExpect(status().isOk()).andExpect(content().bytes(payload));
        expectStatus(from, transfer, new PhotoQueueService.Status(accepted.expiresAt(), "QUEUED", null));
    }

    private void expectDelivered() throws Exception {
        expectStatus(sender, id, new PhotoQueueService.Status(queued.expiresAt(), "DELIVERED", receipt));
        mvc.perform(read(recipient, id)).andExpect(status().isGone());
    }

    private void expectStatus(String from, UUID transfer, PhotoQueueService.Status expected) throws Exception {
        var result = mvc.perform(statusOf(from, transfer)).andExpect(status().isOk()).andReturn();
        assertEquals(json.valueToTree(expected), json.readTree(result.getResponse().getContentAsByteArray()));
    }

    private void expectError(MockHttpServletRequestBuilder request, HttpStatus code, String safeMessage) throws Exception {
        var result = mvc.perform(request).andExpect(status().is(code.value())).andReturn();
        // Compare the whole public envelope: no IDs, ciphertext, submitted proof or stored receipt.
        var reader = json.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY);
        var body = reader.readTree(result.getResponse().getContentAsByteArray());
        assertEquals(json.valueToTree(Map.of("status", code.toString(), "message", safeMessage)), body);
    }

    private void ackSuccessfully(UUID transfer, String proof) throws Exception {
        mvc.perform(ack(recipient, transfer, proof)).andExpect(status().isNoContent());
    }

    private long pendingBytes() {
        return jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1", Long.class);
    }

    private static String token(String actor) {
        return "fixture-" + actor;
    }

    private static MockHttpServletRequestBuilder read(String actor, Object transfer) {
        return get(PHOTO, transfer).header("Authorization", "Bearer " + token(actor));
    }

    private static MockHttpServletRequestBuilder statusOf(String actor, Object transfer) {
        return get(PHOTO + "/status", transfer).header("Authorization", "Bearer " + token(actor));
    }

    private static MockHttpServletRequestBuilder ack(String actor, Object transfer, String proof) {
        return put(PHOTO + "/receipt", transfer).header("Authorization", "Bearer " + token(actor))
                .contentType("application/json").content("{\"receipt\":\"" + proof + "\"}");
    }
}
