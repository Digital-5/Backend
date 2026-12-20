package com.digital5.service;

import com.digital5.data.models.ProtocolWire.MessageType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.event.ApplicationEvents;
import org.springframework.test.context.event.RecordApplicationEvents;
import org.springframework.test.json.JsonCompareMode;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=${delivery.test.database:jdbc:h2:mem:delivery_grant_http;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE}",
        "D5_FIREBASE_PROJECT_ID="
})
@RecordApplicationEvents
class DeliveryGrantHttpTest extends PhotoQueueFixture {
    private static final String IDENTITY = fixtureIdentity();
    private static final String GRANT = "/delivery-grants/{senderId}";
    @Autowired WebApplicationContext context;
    @Autowired FilterChainProxy security;
    @Autowired ObjectMapper json;
    @Autowired ApplicationEvents events;
    @MockitoBean JWTService jwt;
    private MockMvc mvc;

    @BeforeEach
    void authenticateFixtures() throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(security).build();
        for (var actor : List.of(sender, recipient)) {
            when(jwt.verifyAccount(actor)).thenReturn(actor(actor));
            jdbc.update("UPDATE protocol_device SET identity_key = ? WHERE user_id = ?", IDENTITY, actor);
        }
    }

    private static final String SETTINGS = "/delivery-grants/settings";

    private void optIn(String owner) throws Exception {
        mvc.perform(as(owner, put(SETTINGS)).contentType("application/json").content("{\"protectedInbox\":true}"))
                .andExpect(status().isOk()).andExpect(content().json("{\"protectedInbox\":true}"));
    }

    @Test
    void legacyMailboxRemainsOpenUntilStickyOptIn() throws Exception {
        mvc.perform(as(recipient, get(SETTINGS))).andExpect(status().isOk()).andExpect(content().json("{\"protectedInbox\":false}"));
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isCreated());
        optIn(recipient);
        optIn(recipient);
        for (String bad : List.of("{}", "{\"protectedInbox\":false}", "{\"protectedInbox\":\"true\"}")) {
            mvc.perform(as(recipient, put(SETTINGS)).contentType("application/json").content(bad)).andExpect(status().isBadRequest());
        }
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isForbidden());
    }

    @Test
    void grantRoutesRequireAnAuthenticatedStoredAccount() throws Exception {
        String unknown = UUID.randomUUID().toString();
        for (var request : List.of(get(GRANT, sender), put(GRANT, sender), delete(GRANT, sender),
                get(SETTINGS), put(SETTINGS), get(REQUESTS), post(REQUESTS + "/" + recipient),
                delete(REQUESTS + "/" + sender), put(REQUESTS + "/" + sender + "/block"))) {
            mvc.perform(request).andExpect(status().isForbidden());
            mvc.perform(as(unknown, request)).andExpect(status().isUnauthorized());
        }
        expectGrant(recipient, sender, false);
    }

    @ParameterizedTest
    @EnumSource(MessageType.class)
    void newEnvelopesRequireAGrantButRevocationPreservesPendingAndAck(MessageType type) throws Exception {
        optIn(recipient);
        var envelope = envelope(recipient, type);
        change(sender, recipient, true); // The reverse direction does not authorize this POST.
        mvc.perform(send(sender, envelope)).andExpect(status().isForbidden());
        expectPending(recipient, List.of());
        assertEquals(0, events.stream(PushNotifications.MessageQueued.class).count());

        change(recipient, sender, true);
        var result = mvc.perform(send(sender, envelope)).andExpect(status().isCreated()).andReturn();
        JsonNode accepted = json.readTree(result.getResponse().getContentAsByteArray());
        change(recipient, sender, false);
        mvc.perform(send(sender, envelope)).andExpect(status().isForbidden());
        assertEquals(List.of(new PushNotifications.MessageQueued(recipient)),
                events.stream(PushNotifications.MessageQueued.class).toList());
        expectPending(recipient, List.of(accepted));
        mvc.perform(as(recipient, delete("/messages/{id}", accepted.path("id").asLong())))
                .andExpect(status().isNoContent());
        expectPending(recipient, List.of());
    }

    @Test
    void pendingInitialVerifiesCurrentSenderWithoutAReverseGrantOrSpendingPrekeys() throws Exception {
        optIn(sender);
        optIn(recipient);
        change(recipient, sender, true);
        var accepted = mvc.perform(send(sender, envelope(recipient, MessageType.INITIAL))).andExpect(status().isCreated()).andReturn();
        String message = "/messages/" + json.readTree(accepted.getResponse().getContentAsByteArray()).get("id").asLong();
        String identity = message + "/sender-identity";
        change(recipient, sender, false);
        String bundle = "/keys/" + sender + "/1/bundle";
        mvc.perform(as(recipient, get(bundle))).andExpect(status().isForbidden());
        mvc.perform(as(recipient, post("/account/transfer/challenge"))).andExpect(status().isOk());
        mvc.perform(as(recipient, get(bundle))).andExpect(status().isLocked());
        for (String kind : List.of("EC", "KEM")) {
            jdbc.update("INSERT INTO protocol_one_time_key (user_id, kind, key_id, public_key, signature) VALUES (?, ?, 2, 'key', 'sig')", sender, kind);
        }
        mvc.perform(get(identity)).andExpect(status().isForbidden());
        mvc.perform(as(sender, get(identity))).andExpect(status().isNotFound()); // Not the recipient.
        mvc.perform(as(recipient, get(identity))).andExpect(status().isOk())
                .andExpect(content().json("{\"identityKey\":\"" + IDENTITY + "\"}", JsonCompareMode.STRICT));
        // A second change since enqueue must not attest to the superseded key.
        String replacement = IDENTITY.substring(0, 43) + "B";
        jdbc.update("UPDATE protocol_device SET identity_key = ? WHERE user_id = ?", replacement, sender);
        mvc.perform(as(recipient, get(identity))).andExpect(status().isOk())
                .andExpect(content().json("{\"identityKey\":\"" + replacement + "\"}"));
        assertEquals(2, jdbc.queryForObject("SELECT COUNT(*) FROM protocol_one_time_key WHERE user_id = ?", Integer.class, sender));
        assertEquals(0, jdbc.queryForObject("SELECT issued_bundles FROM account WHERE uuid = ?", Integer.class, sender));
        mvc.perform(as(recipient, delete(message))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, get(identity))).andExpect(status().isNotFound());
    }

    @Test
    void selfRequiresExplicitPermissionToo() throws Exception {
        optIn(sender);
        var message = envelope(sender, MessageType.RATCHET);
        expectGrant(sender, sender, false);
        mvc.perform(send(sender, message)).andExpect(status().isForbidden());
        expectPending(sender, List.of());
        mvc.perform(as(sender, put("/photos/capability"))).andExpect(status().isNoContent());
        mvc.perform(upload(id, sender)).andExpect(status().isForbidden());
        change(sender, sender, true);
        mvc.perform(upload(id, sender)).andExpect(status().isOk());
        mvc.perform(send(sender, message)).andExpect(status().isCreated());
    }

    @Test
    void photoCapabilityAloneCannotAdmitNewBytesAndRevocationDoesNotCancelExistingWork() throws Exception {
        optIn(recipient);
        mvc.perform(as(recipient, put("/photos/capability"))).andExpect(status().isNoContent());
        long before = pendingBytes();
        expectPhotoDenied(id, before);
        change(recipient, sender, true);
        var response = mvc.perform(upload(id, recipient)).andExpect(status().isOk()).andReturn();
        var accepted = json.readTree(response.getResponse().getContentAsByteArray());
        change(recipient, sender, false);
        expectPhotoDenied(UUID.randomUUID(), before + bytes.length);
        var replay = mvc.perform(upload(id, recipient)).andExpect(status().isOk()).andReturn();
        assertEquals(accepted, json.readTree(replay.getResponse().getContentAsByteArray()));
        mvc.perform(as(recipient, get("/photos/{id}", id))).andExpect(status().isOk()).andExpect(content().bytes(bytes));
        mvc.perform(as(recipient, put("/photos/{id}/receipt", id)).contentType("application/json")
                .content(json.writeValueAsBytes(Map.of("receipt", receipt)))).andExpect(status().isNoContent());
        var status = mvc.perform(as(sender, get("/photos/{id}/status", id)))
                .andExpect(status().isOk()).andReturn();
        assertEquals("DELIVERED", json.readTree(status.getResponse().getContentAsByteArray()).path("state").asString());
        assertEquals(before, pendingBytes());
    }

    @Test
    void prekeysAreNotSpentBeforeConsentOrAfterRevocation() throws Exception {
        for (String kind : List.of("EC", "KEM")) {
            jdbc.update("INSERT INTO protocol_one_time_key (user_id, kind, key_id, public_key, signature) VALUES (?, ?, 2, 'key', 'sig')", recipient, kind);
        }
        optIn(recipient);
        String bundle = "/keys/" + recipient + "/1/bundle";
        mvc.perform(as(sender, get(bundle))).andExpect(status().isForbidden());
        assertEquals(2, jdbc.queryForObject("SELECT COUNT(*) FROM protocol_one_time_key WHERE user_id = ?", Integer.class, recipient));
        assertEquals(0, jdbc.queryForObject("SELECT issued_bundles FROM account WHERE uuid = ?", Integer.class, recipient));
        change(recipient, sender, true);
        mvc.perform(as(sender, get(bundle))).andExpect(status().isOk());
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM protocol_one_time_key WHERE user_id = ?", Integer.class, recipient));
        change(recipient, sender, false);
        mvc.perform(as(sender, get(bundle))).andExpect(status().isForbidden());
    }

    private static final String REQUESTS = "/delivery-requests";

    private void expectInbox(String owner, boolean requested) throws Exception {
        var result = mvc.perform(as(owner, get(REQUESTS))).andExpect(status().isOk()).andReturn();
        var expected = requested ? List.of(Map.of("senderId", sender, "username", sender)) : List.of();
        assertEquals(json.valueToTree(expected), json.readTree(result.getResponse().getContentAsByteArray()));
    }

    @Test
    void onlyRecipientCanAcceptDeclineOrBlockPayloadFreeRequests() throws Exception {
        optIn(recipient);
        String to = REQUESTS + "/" + recipient, from = REQUESTS + "/" + sender;
        mvc.perform(as(sender, post(to)).contentType("application/json").content("{}")).andExpect(status().isBadRequest());
        expectInbox(recipient, false);
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        expectInbox(recipient, true);
        expectInbox(sender, false);
        expectGrant(recipient, sender, false);
        mvc.perform(as(recipient, delete(from))).andExpect(status().isNoContent());
        expectInbox(recipient, false);
        expectGrant(recipient, sender, false);
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        change(recipient, sender, true);
        expectInbox(recipient, false);
        expectGrant(recipient, sender, true);
        mvc.perform(as(recipient, put(from + "/block"))).andExpect(status().isNoContent());
        expectGrant(recipient, sender, false);
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        expectInbox(recipient, false);
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isForbidden());
        change(recipient, sender, true); // deliberate re-grant overrides the block
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isCreated());
    }

    @Test
    void requestBudgetSurvivesDeclineAndIsSharedAcrossTargets() throws Exception {
        optIn(recipient);
        for (int i = 0; i < 10; i++) {
            mvc.perform(as(sender, post(REQUESTS + "/" + recipient))).andExpect(status().isNoContent());
            mvc.perform(as(recipient, delete(REQUESTS + "/" + sender))).andExpect(status().isNoContent());
        }
        var another = UUID.randomUUID().toString();
        addAccount(another, true);
        mvc.perform(as(sender, post(REQUESTS + "/" + another))).andExpect(status().isTooManyRequests());
        expectInbox(recipient, false);
    }

    @Test
    void replacedRecipientCannotFetchOrAcknowledgeMailForTheNewIdentity() throws Exception {
        // Model a request already authenticated just before completion. The old snapshot must not
        // acquire authority over mail queued for the replacement, even with fresh sender consent.
        jdbc.update("UPDATE account SET identity_generation = identity_generation + 1 WHERE uuid = ?", recipient);
        var current = actor(recipient);
        current.setIdentityGeneration(1);
        when(jwt.verifyAccount("replacement")).thenReturn(current);
        optIn("replacement");
        change("replacement", sender, true);
        var accepted = mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isCreated()).andReturn();
        var row = json.readTree(accepted.getResponse().getContentAsByteArray());
        String ack = "/messages/" + row.path("id").asLong();
        mvc.perform(as(recipient, get("/messages"))).andExpect(status().isForbidden());
        mvc.perform(as(recipient, get(ack + "/sender-identity"))).andExpect(status().isForbidden());
        mvc.perform(as(recipient, delete(ack))).andExpect(status().isForbidden());
        mvc.perform(as("replacement", get(ack + "/sender-identity"))).andExpect(status().isNotFound()); // RATCHET
        expectPending("replacement", List.of(row));
        mvc.perform(as("replacement", delete(ack))).andExpect(status().isNoContent());
    }

    private void expectPhotoDenied(UUID transfer, long usage) throws Exception {
        long queuedEvents = events.stream(PushNotifications.MessageQueued.class).count();
        mvc.perform(upload(transfer, recipient)).andExpect(status().isForbidden());
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM photo_transfer WHERE transfer_id = ?", Integer.class, transfer));
        assertEquals(usage, pendingBytes());
        assertEquals(queuedEvents, events.stream(PushNotifications.MessageQueued.class).count());
    }

    private MockHttpServletRequestBuilder upload(UUID transfer, String to) {
        return as(sender, put("/photos/{id}", transfer)).param("recipient", to).header("X-Receipt-Hash", hash).header("X-Recipient-Identity-Key", IDENTITY)
                .contentType("application/octet-stream").content(bytes);
    }

    private long pendingBytes() {
        return jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1", Long.class);
    }

    private void expectPending(String actor, List<JsonNode> expected) throws Exception {
        var result = mvc.perform(as(actor, get("/messages"))).andExpect(status().isOk()).andReturn();
        assertEquals(json.valueToTree(expected), json.readTree(result.getResponse().getContentAsByteArray()));
    }

    private MockHttpServletRequestBuilder send(String actor, Map<String, Object> message) {
        return as(actor, post("/messages")).contentType("application/json").content(json.writeValueAsBytes(message));
    }

    private Map<String, Object> envelope(String to, MessageType type) {
        // Wire-valid synthetic content; the relay treats ciphertext as opaque bytes.
        var ratchet = Map.of("header", zeros(82), "ciphertext", zeros(28));
        var body = type == MessageType.RATCHET
                ? Map.of("v", 1, "type", "ratchet-message", "header", ratchet.get("header"), "ciphertext", ratchet.get("ciphertext"))
                : Map.of("v", 1, "type", "initial-message", "identityKey", zeros(32), "ephemeralKey", zeros(32),
                        "kemCiphertext", zeros(1568), "signedPreKeyId", 1, "kemPreKeyId", 1, "message", ratchet);
        return Map.of("recipientUserId", to, "recipientDeviceId", 1, "recipientIdentityKey", IDENTITY, "type", type,
                "content", Base64.getEncoder().encodeToString(json.writeValueAsBytes(body)));
    }

    private static String fixtureIdentity() {
        byte[] key = new byte[33];
        key[0] = 5; // tagged public key; the 32-byte payload matches INITIAL.identityKey
        return Base64.getEncoder().encodeToString(key);
    }

    private static String zeros(int size) { return Base64.getEncoder().encodeToString(new byte[size]); }

    private void expectGrant(String owner, String from, boolean expected) throws Exception {
        var result = mvc.perform(as(owner, get(GRANT, from))).andExpect(status().isOk()).andReturn();
        assertEquals(json.valueToTree(Map.of("allowed", expected)), json.readTree(result.getResponse().getContentAsByteArray()));
    }

    private void change(String owner, String from, boolean allow) throws Exception {
        mvc.perform(as(owner, allow ? put(GRANT, from) : delete(GRANT, from))).andExpect(status().isNoContent());
    }

    private static MockHttpServletRequestBuilder as(String actor, MockHttpServletRequestBuilder request) {
        return request.header("Authorization", "Bearer " + actor);
    }
}