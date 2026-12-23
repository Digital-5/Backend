package com.digital5.service;

import com.digital5.data.models.ProtocolWire.MessageType;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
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
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.JsonNode;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.driver-class-name=", // Infer from the fixture URL, not the CI default.
        "spring.datasource.url=${delivery.test.database:jdbc:h2:mem:delivery_grant_http;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE}",
        "D5_FIREBASE_PROJECT_ID="
})
@RecordApplicationEvents
class DeliveryGrantHttpTest extends PhotoQueueFixture {
    private static final String SETTINGS = "/delivery-grants/settings";
    private static final String REQUESTS = "/delivery-requests";
    private static final String BLOCKED = REQUESTS + "/blocked";
    private static final String BLOCK = REQUESTS + "/{senderId}/block";
    private static final String ACCEPT = REQUESTS + "/{senderId}/accept/{requestId}";
    private static final String GRANT = "/delivery-grants/{senderId}";
    @Autowired WebApplicationContext context;
    @Autowired FilterChainProxy security;
    @Autowired ApplicationEvents events;
    @MockitoBean JWTService jwt;
    private MockMvc mvc;

    @BeforeEach
    void authenticateFixtures() throws Exception {
        mvc = MockMvcBuilders.webAppContextSetup(context).addFilters(security).build();
        for (var actor : List.of(sender, recipient)) {
            when(jwt.verifyAccount(actor)).thenReturn(actor(actor));
        }
    }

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
                get(SETTINGS), put(SETTINGS), get(REQUESTS), get(BLOCKED), post(REQUESTS + "/" + recipient),
                put(ACCEPT, sender, unknown), delete(REQUESTS + "/" + sender),
                put(BLOCK, sender), delete(BLOCK, sender))) {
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
        var accepted = response(mvc.perform(send(sender, envelope)).andExpect(status().isCreated()));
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
        var accepted = response(mvc.perform(send(sender, envelope(recipient, MessageType.INITIAL))).andExpect(status().isCreated()));
        String message = "/messages/" + accepted.get("id").asLong();
        String identity = message + "/sender-identity";
        change(recipient, sender, false);
        String bundle = "/keys/" + sender + "/1/bundle";
        for (String kind : List.of("EC", "KEM")) {
            jdbc.update("INSERT INTO protocol_one_time_key (user_id, kind, key_id, public_key, signature) VALUES (?, ?, 2, 'key', 'sig')", sender, kind);
        }
        mvc.perform(as(recipient, get(bundle))).andExpect(status().isForbidden());
        mvc.perform(as(recipient, post("/account/transfer/challenge"))).andExpect(status().isOk());
        mvc.perform(as(recipient, get(bundle))).andExpect(status().isLocked());
        mvc.perform(get(identity)).andExpect(status().isForbidden());
        mvc.perform(as(sender, get(identity))).andExpect(status().isNotFound()); // Not the recipient.
        mvc.perform(as(recipient, get(identity))).andExpect(status().isOk())
                .andExpect(content().json("{\"identityKey\":\"" + FIXTURE_IDENTITY + "\"}", JsonCompareMode.STRICT));
        // A second change since enqueue must not attest to the superseded key.
        String replacement = FIXTURE_IDENTITY.substring(0, 43) + "B";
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
        expectGrant(sender, sender, false);
        for (var type : MessageType.values()) {
            mvc.perform(send(sender, envelope(sender, type))).andExpect(status().isForbidden());
        }
        expectPending(sender, List.of());
        mvc.perform(as(sender, put("/photos/capability"))).andExpect(status().isNoContent());
        mvc.perform(upload(id, sender)).andExpect(status().isForbidden());
        change(sender, sender, true);
        mvc.perform(upload(id, sender)).andExpect(status().isOk());
        mvc.perform(send(sender, envelope(sender, MessageType.RATCHET))).andExpect(status().isCreated());
    }

    @Test
    void photoAdmissionChecksGrantAndCapabilityButReceiptReplaySurvivesRevoke() throws Exception {
        optIn(recipient);
        long before = pendingBytes();
        expectPhotoDenied(id, before);
        change(recipient, sender, true);
        mvc.perform(upload(id, recipient)).andExpect(status().isConflict()); // Grant alone is not capability.
        mvc.perform(as(recipient, put("/photos/capability"))).andExpect(status().isNoContent());
        mvc.perform(upload(id, recipient)).andExpect(status().isOk());
        change(recipient, sender, false);
        expectPhotoDenied(UUID.randomUUID(), before + bytes.length);
        mvc.perform(as(recipient, put("/photos/{id}/receipt", id)).contentType("application/json")
                .content(json.writeValueAsBytes(Map.of("receipt", receipt)))).andExpect(status().isNoContent());
        var delivered = response(mvc.perform(as(sender, get("/photos/{id}/status", id))).andExpect(status().isOk()));
        assertEquals("DELIVERED", delivered.path("state").asString());
        assertEquals(receipt, delivered.path("receipt").asString());
        assertEquals(delivered, response(mvc.perform(upload(id, recipient)).andExpect(status().isOk())));
        assertEquals(before, pendingBytes());
    }

    private void expectEmptyInbox(String owner) throws Exception {
        mvc.perform(as(owner, get(REQUESTS))).andExpect(status().isOk()).andExpect(content().json("[]"));
    }

    private String pendingRequestId() throws Exception {
        var result = response(mvc.perform(as(recipient, get(REQUESTS))).andExpect(status().isOk()));
        assertEquals(1, result.size());
        String requestId = result.get(0).path("requestId").asString();
        assertEquals(UUID.fromString(requestId).toString(), requestId);
        assertEquals(json.valueToTree(List.of(Map.of("senderId", sender, "username", sender, "requestId", requestId))), result);
        return requestId;
    }

    @Test
    void onlyRecipientCanAcceptDeclineOrBlockPayloadFreeRequests() throws Exception {
        optIn(recipient);
        String to = REQUESTS + "/" + recipient, from = REQUESTS + "/" + sender;
        mvc.perform(as(sender, post(to)).contentType("application/json").content("{}")).andExpect(status().isBadRequest());
        expectEmptyInbox(recipient);
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        String declined = pendingRequestId();
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        assertEquals(declined, pendingRequestId());
        expectEmptyInbox(sender);
        expectGrant(recipient, sender, false);
        mvc.perform(as(recipient, delete(from))).andExpect(status().isNoContent());
        expectEmptyInbox(recipient);
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        String current = pendingRequestId();
        mvc.perform(as(recipient, put(ACCEPT, sender, declined))).andExpect(status().isConflict())
                .andExpect(content().json("{\"code\":\"STALE_DELIVERY_REQUEST\"}"));
        mvc.perform(as(sender, put(ACCEPT, sender, current))).andExpect(status().isConflict());
        mvc.perform(as(recipient, put(ACCEPT, sender, "1-2-3-4-5"))).andExpect(status().isBadRequest());
        expectGrant(recipient, sender, false);
        mvc.perform(as(recipient, put(ACCEPT, sender, current))).andExpect(status().isNoContent());
        expectEmptyInbox(recipient);
        expectGrant(recipient, sender, true);
        mvc.perform(as(recipient, put(from + "/block"))).andExpect(status().isNoContent());
        expectGrant(recipient, sender, false);
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        expectEmptyInbox(recipient);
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
        expectEmptyInbox(recipient);
    }

    @Test
    void suspensionHidesThePendingRequestWithoutConsumingIt() throws Exception {
        optIn(recipient);
        mvc.perform(as(sender, post(REQUESTS + "/" + recipient))).andExpect(status().isNoContent());
        String requestId = pendingRequestId();

        jdbc.update("UPDATE account SET suspended = TRUE WHERE uuid = ?", sender);
        expectEmptyInbox(recipient);
        mvc.perform(as(recipient, put(ACCEPT, sender, requestId))).andExpect(status().isNotFound());

        jdbc.update("UPDATE account SET suspended = FALSE WHERE uuid = ?", sender);
        assertEquals(requestId, pendingRequestId());
        mvc.perform(as(recipient, put(ACCEPT, sender, requestId))).andExpect(status().isNoContent());
        expectGrant(recipient, sender, true);
    }

    @Test
    void suspensionAfterAuthenticationStopsInboxUseWithoutLosingMailOrPreventingRevocation() throws Exception {
        optIn(recipient);
        change(recipient, sender, true);
        change(sender, recipient, true);
        var accepted = response(mvc.perform(send(sender, envelope(recipient, MessageType.INITIAL)))
                .andExpect(status().isCreated()));
        String mail = "/messages/" + accepted.get("id").asLong();

        // The authenticated fixture still holds the pre-suspension account snapshot.
        jdbc.update("UPDATE account SET suspended = TRUE WHERE uuid = ?", recipient);
        for (var request : List.of(get(SETTINGS), get(REQUESTS), get(BLOCKED), put(GRANT, sender),
                delete(BLOCK, sender), get("/messages"), get(mail + "/sender-identity"), delete(mail))) {
            mvc.perform(as(recipient, request)).andExpect(status().isForbidden())
                    .andExpect(content().json("{\"code\":\"ACCOUNT_INACTIVE\"}"));
        }
        mvc.perform(as(sender, post(REQUESTS + "/" + recipient))).andExpect(status().isNotFound());
        mvc.perform(as(sender, put(GRANT, recipient))).andExpect(status().isNotFound());
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isNotFound());
        mvc.perform(as(sender, delete(GRANT, recipient))).andExpect(status().isNoContent());
        mvc.perform(as(sender, delete(BLOCK, recipient))).andExpect(status().isNoContent());

        jdbc.update("UPDATE account SET suspended = FALSE WHERE uuid = ?", recipient);
        expectPending(recipient, List.of(accepted));
        expectGrant(recipient, sender, true);
        expectGrant(sender, recipient, false);
    }

    @Test
    void blockedContactsListingAndUnblockPreserveProtectedInboxAndReadmitRequests() throws Exception {
        optIn(recipient);
        String to = REQUESTS + "/" + recipient;
        mvc.perform(as(recipient, get(BLOCKED)))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().json("[]", JsonCompareMode.STRICT));

        // Ensure ordering is by username even when the alphabetically earlier username has a larger UUID.
        String first = UUID.randomUUID().toString(), second = UUID.randomUUID().toString();
        String lowId = first.compareTo(second) < 0 ? first : second;
        String highId = first.compareTo(second) < 0 ? second : first;
        addAccount(lowId, true);
        addAccount(highId, true);
        String zulu = "zulu-" + lowId, alpha = "alpha-" + highId;
        jdbc.update("UPDATE account SET username = ? WHERE uuid = ?", zulu, lowId);
        jdbc.update("UPDATE account SET username = ? WHERE uuid = ?", alpha, highId);

        mvc.perform(as(recipient, put(BLOCK, lowId))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, put(BLOCK, highId))).andExpect(status().isNoContent());
        var ordered = response(mvc.perform(as(recipient, get(BLOCKED)))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store")));
        assertEquals(json.valueToTree(List.of(
                Map.of("senderId", highId, "username", alpha),
                Map.of("senderId", lowId, "username", zulu)
        )), ordered);

        mvc.perform(as(recipient, delete(BLOCK, highId))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, delete(BLOCK, lowId))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, get(BLOCKED)))
                .andExpect(status().isOk())
                .andExpect(content().json("[]", JsonCompareMode.STRICT));

        // Block sender, verify listing, suppression, and one-way unblock ownership.
        mvc.perform(as(recipient, put(BLOCK, sender))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, get(BLOCKED)))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().json(
                        json.writeValueAsString(List.of(Map.of("senderId", sender, "username", sender))),
                        JsonCompareMode.STRICT));
        mvc.perform(as(sender, delete(BLOCK, recipient))).andExpect(status().isNoContent());
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        expectEmptyInbox(recipient);
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isForbidden());

        // Unblock removes the block idempotently without creating a delivery_grant row.
        mvc.perform(as(recipient, delete(BLOCK, sender))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, delete(BLOCK, sender))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, get(BLOCKED)))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().json("[]", JsonCompareMode.STRICT));
        expectGrant(recipient, sender, false);
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isForbidden());

        // Post-unblock contact request is admitted and can be accepted; unblock does not delete a pending request.
        mvc.perform(as(sender, post(to))).andExpect(status().isNoContent());
        String requestId = pendingRequestId();
        mvc.perform(as(recipient, delete(BLOCK, sender))).andExpect(status().isNoContent());
        assertEquals(requestId, pendingRequestId());
        expectGrant(recipient, sender, false);
        mvc.perform(as(recipient, put(ACCEPT, sender, requestId))).andExpect(status().isNoContent());
        expectGrant(recipient, sender, true);
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isCreated());

        // Inactive peer stays listed in blocked contacts and can still be unblocked.
        mvc.perform(as(recipient, put(BLOCK, sender))).andExpect(status().isNoContent());
        jdbc.update("UPDATE account SET suspended = TRUE WHERE uuid = ?", sender);
        mvc.perform(as(recipient, get(BLOCKED)))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(content().json(
                        json.writeValueAsString(List.of(Map.of("senderId", sender, "username", sender))),
                        JsonCompareMode.STRICT));
        mvc.perform(as(recipient, delete(BLOCK, sender))).andExpect(status().isNoContent());
        mvc.perform(as(recipient, get(BLOCKED)))
                .andExpect(status().isOk())
                .andExpect(content().json("[]", JsonCompareMode.STRICT));

        // Validation on senderId path variable.
        mvc.perform(as(recipient, delete(BLOCK, "1-2-3-4-5"))).andExpect(status().isBadRequest());
        mvc.perform(as(recipient, delete(BLOCK, UUID.randomUUID().toString()))).andExpect(status().isNotFound());
    }

    @Test
    void legacyInboxUnblockRestoresAdmissionWithoutCreatingGrant() throws Exception {
        mvc.perform(as(recipient, put(BLOCK, sender))).andExpect(status().isNoContent());
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isForbidden());
        mvc.perform(as(recipient, delete(BLOCK, sender))).andExpect(status().isNoContent());
        expectGrant(recipient, sender, false);
        mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isCreated());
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
        var row = response(mvc.perform(send(sender, envelope(recipient, MessageType.RATCHET))).andExpect(status().isCreated()));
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
        return as(sender, put("/photos/{id}", transfer)).param("recipient", to).header("X-Receipt-Hash", hash).header("X-Recipient-Identity-Key", FIXTURE_IDENTITY)
                .contentType("application/octet-stream").content(bytes);
    }

    private long pendingBytes() {
        return jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1", Long.class);
    }

    private JsonNode response(ResultActions result) throws Exception {
        return json.readTree(result.andReturn().getResponse().getContentAsByteArray());
    }

    private void expectPending(String actor, List<JsonNode> expected) throws Exception {
        var result = response(mvc.perform(as(actor, get("/messages"))).andExpect(status().isOk()));
        assertEquals(json.valueToTree(expected), result);
    }

    private MockHttpServletRequestBuilder send(String actor, SendEnvelope message) {
        return as(actor, post("/messages")).contentType("application/json").content(json.writeValueAsBytes(message));
    }

    private void expectGrant(String owner, String from, boolean expected) throws Exception {
        var result = response(mvc.perform(as(owner, get(GRANT, from))).andExpect(status().isOk()));
        assertEquals(json.valueToTree(Map.of("allowed", expected)), result);
    }

    private void change(String owner, String from, boolean allow) throws Exception {
        mvc.perform(as(owner, allow ? put(GRANT, from) : delete(GRANT, from))).andExpect(status().isNoContent());
    }

    private static MockHttpServletRequestBuilder as(String actor, MockHttpServletRequestBuilder request) {
        return request.header("Authorization", "Bearer " + actor);
    }
}
