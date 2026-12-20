package com.digital5.controller;

import com.digital5.entity.AccountEntity;
import com.digital5.service.JWTService;
import com.digital5.service.PushNotifications;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static java.net.http.HttpRequest.BodyPublishers.ofString;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1", "D5_FIREBASE_PROJECT_ID=",
        "spring.datasource.url=jdbc:h2:mem:text_retry;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE",
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password="
})
class TextRetryHttpTest {
    @LocalServerPort int port;
    @Autowired JdbcTemplate jdbc;
    @Autowired ObjectMapper json;
    @MockitoBean JWTService jwt;
    @MockitoBean PushNotifications push;
    final HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();
    final String key = UUID.randomUUID().toString();
    final String created = Long.toString(System.currentTimeMillis());
    String sender, recipient;
    static final String PIN = "BQ" + "A".repeat(42);

    @BeforeEach void setup() throws Exception {
        sender = account();
        recipient = account();
    }

    @AfterEach void close() { client.close(); }

    @Test void discoverRequiresAuthAndReturnsDirectJson() throws Exception {
        send(request(null, "/capabilities").GET(), 403);
        assertEquals(json.readTree("{\"idempotentText\":true,\"retryWindowSeconds\":86400}"),
                send(request(sender, "/capabilities").GET(), 200));
    }

    @Test void retryAfterAckReturnsOriginalResultWithoutEnqueueOrSecondPush() throws Exception {
        String body = body(recipient, PIN, 28);
        JsonNode first = send(post(sender, key, created, body), 201);
        assertEquals(first, send(post(sender, key, created, body), 201));
        send(request(recipient, "/" + first.path("id").asLong()).DELETE(), 204);
        assertEquals(first, send(post(sender, key, created, body), 201));
        assertEquals(0, send(request(recipient, "").GET(), 200).size());
        verify(push, times(1)).afterMessageQueued(new PushNotifications.MessageQueued(recipient));
    }

    @Test void bothHeadersAreOptionalButNeverIndependentlyAndValuesAreStrict() throws Exception {
        String body = body(recipient, PIN, 28);
        send(post(sender, null, created, body), 400);
        send(post(sender, key, null, body), 400);
        for (String invalid : new String[]{"", "1-2-3-4-5", "00000000-0000-1000-8000-000000000000",
                "00000000-0000-4000-0000-000000000000", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"}) {
            send(post(sender, invalid, created, body), 400);
        }
        for (String invalid : new String[]{"", "+1234", "1e12", "-1", "99999999999999999999",
                Long.toString(System.currentTimeMillis() + 120_000)}) {
            send(post(sender, key, invalid, body), 400);
        }
        send(post(sender, key, created, body).header("Idempotency-Key", key), 400);
        send(post(sender, key, created, body).header("X-Message-Created-At", created), 400);
        JsonNode one = send(post(sender, null, null, body), 201);
        JsonNode two = send(post(sender, null, null, body), 201);
        assertNotEquals(one.path("id"), two.path("id"));
        assertEquals(2, send(request(recipient, "").GET(), 200).size());
    }

    @Test void receiptIsSenderScopedAndDetectsChangedContentRecipientAndTimestamp() throws Exception {
        String body = body(recipient, PIN, 28);
        send(post(sender, key, created, body), 201);
        for (var changed : new HttpRequest.Builder[]{post(sender, key, created, body(recipient, PIN, 29)),
                post(sender, key, created, body(sender, PIN, 28)),
                post(sender, key, Long.toString(Long.parseLong(created) - 1), body)}) {
            assertEquals("IDEMPOTENCY_CONFLICT", send(changed, 409).path("code").asString());
        }
        send(post(account(), key, created, body), 201);
        assertEquals(2, send(request(recipient, "").GET(), 200).size());
    }

    @Test void deadlineAppliesEvenWithoutAReceipt() throws Exception {
        String old = Long.toString(System.currentTimeMillis() - Duration.ofDays(1).toMillis());
        assertEquals("RETRY_WINDOW_EXPIRED", send(post(sender, key, old, body(recipient, PIN, 28)), 410)
                .path("code").asString());
        assertEquals(0, send(request(recipient, "").GET(), 200).size());
    }

    @Test void activeTransferOrChangedIdentityCannotReuseAReceipt() throws Exception {
        String body = body(recipient, PIN, 28), otherPin = "BQ" + "A".repeat(41) + "B";
        send(post(sender, key, created, body), 201);
        jdbc.update("INSERT INTO account_transfer(user_id,transfer_id,nonce,expires_at) VALUES (?,?,?,?)",
                recipient, key, "synthetic", System.currentTimeMillis() + 120_000);
        assertEquals("ACCOUNT_TRANSFER_IN_PROGRESS", send(post(sender, key, created, body), 423).path("code").asString());
        jdbc.update("DELETE FROM account_transfer WHERE user_id = ?", recipient);
        jdbc.update("UPDATE protocol_device SET identity_key = ? WHERE user_id = ?", otherPin, recipient);
        assertEquals("IDENTITY_CHANGED", send(post(sender, key, created, body), 409).path("code").asString());
        assertEquals("IDEMPOTENCY_CONFLICT", send(post(sender, key, created, body(recipient, otherPin, 28)), 409)
                .path("code").asString());
        jdbc.update("UPDATE protocol_device SET identity_key = ? WHERE user_id = ?", PIN, recipient);
        jdbc.update("UPDATE protocol_device SET identity_key = ? WHERE user_id = ?", otherPin, sender);
        assertEquals("IDEMPOTENCY_CONFLICT", send(post(sender, key, created, body), 409).path("code").asString());
        jdbc.update("UPDATE account SET photo_generation = photo_generation + 1 WHERE uuid = ?", sender);
        send(post(sender, key, created, body), 403); // An in-flight principal from before the move.
        assertEquals(1, send(request(recipient, "").GET(), 200).size());
    }

    @Test void simultaneousIdenticalPostsReturnOneId() throws Exception {
        var req = post(sender, key, created, body(recipient, PIN, 28)).build();
        var a = client.sendAsync(req, HttpResponse.BodyHandlers.ofString());
        var b = client.sendAsync(req, HttpResponse.BodyHandlers.ofString());
        assertEquals(201, a.get().statusCode());
        assertEquals(201, b.get().statusCode());
        assertEquals(json.readTree(a.get().body()), json.readTree(b.get().body()));
        assertEquals(1, send(request(recipient, "").GET(), 200).size());
        verify(push, times(1)).afterMessageQueued(new PushNotifications.MessageQueued(recipient));
    }

    @Test void expiredReceiptCannotReplayWhileRetainedForClockSkew() throws Exception {
        String future = Long.toString(System.currentTimeMillis() + 45_000);
        String body = body(recipient, PIN, 28);
        long before = System.currentTimeMillis();
        send(post(sender, key, future, body), 201);
        long after = System.currentTimeMillis();
        long ttl = Duration.ofDays(1).toMillis();
        long expires = jdbc.queryForObject("SELECT expires_at FROM text_retry_receipt WHERE sender_id=?", Long.class, sender);
        assertTrue(expires >= before + ttl && expires <= after + ttl);
        assertEquals(Long.parseLong(future) + ttl, jdbc.queryForObject(
                "SELECT purge_after FROM text_retry_receipt WHERE sender_id=?", Long.class, sender));
        jdbc.update("UPDATE text_retry_receipt SET expires_at = 1 WHERE sender_id = ?", sender);
        assertEquals("RETRY_WINDOW_EXPIRED", send(post(sender, key, future, body), 410).path("code").asString());
        assertEquals(1, send(request(recipient, "").GET(), 200).size());
    }

    @Test void receiptWriteFailureRollsBackEnqueueBeforePush() throws Exception {
        String body = body(recipient, PIN, 28);
        jdbc.execute("ALTER TABLE text_retry_receipt ADD CONSTRAINT synthetic_write_failure CHECK (envelope_id < 0) NOCHECK");
        try {
            send(post(sender, key, created, body), 500);
            assertEquals(0, send(request(recipient, "").GET(), 200).size());
            verify(push, never()).afterMessageQueued(any());
        } finally {
            jdbc.execute("ALTER TABLE text_retry_receipt DROP CONSTRAINT synthetic_write_failure");
        }
        send(post(sender, key, created, body), 201);
    }

    private String account() throws Exception {
        String id = UUID.randomUUID().toString();
        jdbc.update("INSERT INTO account (uuid, username, status, created_at) VALUES (?, ?, 0, 1)", id, id);
        jdbc.update("""
                INSERT INTO protocol_device (user_id, identity_key, signed_key_id, signed_key, signed_key_signature,
                    kem_key_id, kem_key, kem_key_signature) VALUES (?, ?, 1, 'ec', 'sig', 1, 'kem', 'sig')
                """, id, PIN);
        when(jwt.verifyAccount(id)).thenReturn(new AccountEntity(id, id, (short) 0, 1));
        return id;
    }

    private String body(String target, String pin, int bytes) {
        var b64 = Base64.getEncoder();
        String ratchet = json.writeValueAsString(Map.of("v", 1, "type", "ratchet-message", "header",
                b64.encodeToString(new byte[82]), "ciphertext", b64.encodeToString(new byte[bytes])));
        return json.writeValueAsString(Map.of("recipientUserId", target, "recipientDeviceId", 1, "type", "RATCHET",
                "recipientIdentityKey", pin, "content", b64.encodeToString(ratchet.getBytes(StandardCharsets.UTF_8))));
    }

    private HttpRequest.Builder request(String actor, String path) {
        var req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/messages" + path))
                .timeout(Duration.ofSeconds(10));
        return actor == null ? req : req.header("Authorization", "Bearer " + actor);
    }

    private HttpRequest.Builder post(String actor, String id, String timestamp, String body) {
        var req = request(actor, "").header("Content-Type", "application/json").POST(ofString(body));
        if (id != null) req.header("Idempotency-Key", id);
        if (timestamp != null) req.header("X-Message-Created-At", timestamp);
        return req;
    }

    private JsonNode send(HttpRequest.Builder req, int expected) throws Exception {
        var res = client.send(req.build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(expected, res.statusCode());
        return res.body().isEmpty() ? null : json.readTree(res.body());
    }
}
