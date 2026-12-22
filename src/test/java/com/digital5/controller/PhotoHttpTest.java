package com.digital5.controller;

import com.digital5.data.models.ProtocolWire.KemPreKey;
import com.digital5.data.models.ProtocolWire.KeyUpload;
import com.digital5.data.models.ProtocolWire.SignedEcPreKey;
import com.digital5.entity.AccountEntity;
import com.digital5.entity.ProtocolDevice;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.digital5.service.JWTService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.UUID;

import static com.digital5.service.PhotoQueueFixture.FIXTURE_IDENTITY;
import static java.net.http.HttpRequest.BodyPublishers.noBody;
import static java.net.http.HttpRequest.BodyPublishers.ofByteArray;
import static java.net.http.HttpRequest.BodyPublishers.ofInputStream;
import static java.net.http.HttpRequest.BodyPublishers.ofString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1", "D5_FIREBASE_PROJECT_ID=",
        "spring.datasource.driver-class-name=org.h2.Driver", "spring.datasource.username=sa", "spring.datasource.password=",
        "spring.datasource.url=jdbc:h2:mem:photo_http;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH"
})
class PhotoHttpTest {
    private static final int LIMIT = 2 * 1024 * 1024;
    private static final String RECEIPT = "ab".repeat(32);
    private static final String RECEIPT_JSON = "{\"receipt\":\"" + RECEIPT + "\"}";
    private static final String BINARY = "application/octet-stream";
    @LocalServerPort int port;
    @Autowired AccountRepository accounts;
    @Autowired ProtocolDeviceRepository devices;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;
    // The filter consumes an account snapshot from the verifier; stub only that boundary.
    @MockitoBean JWTService jwt;
    private final HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
            .version(HttpClient.Version.HTTP_1_1).build();

    @AfterEach
    void closeClient() {
        client.close();
    }

    @Test
    void registeredAccountCanEnableItsOwnCapability() throws Exception {
        String user = account();
        assertEquals(0, send(request("/capability", user).PUT(noBody()), 204).body().length);
    }

    @Test
    void capabilityIgnoresBodiesAndNeverEnablesAnotherAccount() throws Exception {
        String sender = account(), recipient = account();
        // Exactly what Android's expo/fetch sends for a PUT without a body: one 0x00 byte.
        send(request("/capability", sender).PUT(ofByteArray(new byte[]{0})), 204);
        send(request("/capability", sender).PUT(chunked(new byte[]{1})), 204);
        send(request("/capability?recipient=" + recipient, sender).PUT(noBody()), 204);
        send(upload(sender, "/" + UUID.randomUUID(), recipient, ofByteArray(new byte[]{1})), 409);
    }

    @Test
    void androidCapabilityRequestLetsOthersSendPhotos() throws Exception {
        String sender = account(), recipient = account();
        send(request("/capability", recipient).PUT(ofByteArray(new byte[]{0})), 204);
        send(upload(sender, "/" + UUID.randomUUID(), recipient, ofByteArray(new byte[]{1})), 200);
    }

    @Test
    void uploadToAnUnknownRecipientIsNotFound() throws Exception {
        String sender = account();
        enable(sender);
        send(upload(sender, "/" + UUID.randomUUID(), UUID.randomUUID().toString(), ofByteArray(new byte[]{1})), 404);
    }

    @Test
    void everyRouteRejectsAnonymousRequestsAndUnknownAccounts() throws Exception {
        String unknown = UUID.randomUUID().toString();
        // Unrecognized credential: the verifier supplies no authenticated account.
        for (String user : new String[]{null, unknown}) {
            int denied = user == null ? 403 : 401; // Existing SecurityConfig entry point vs. JWT account lookup.
            String path = "/" + UUID.randomUUID();
            send(request("/capability", user).PUT(noBody()), denied);
            send(upload(user, path, unknown, ofByteArray(new byte[]{42})), denied);
            send(request(path, user).GET(), denied);
            send(request(path + "/status", user).GET(), denied);
            send(receipt(path, user, RECEIPT_JSON), denied);
        }
    }

    @Test
    void exactLimitChunkedUploadCanBeDownloadedAndAcknowledgedOnlyByRecipient() throws Exception {
        String sender = account(), recipient = account();
        enable(sender);
        enable(recipient);
        String path = "/" + UUID.randomUUID();
        byte[] ciphertext = new byte[LIMIT];
        new Random(42).nextBytes(ciphertext);
        var queued = send(upload(sender, path, recipient, chunked(ciphertext)), 200);
        assertEquals("application/json", queued.headers().firstValue("Content-Type").orElseThrow());
        JsonNode status = json.readTree(queued.body());
        assertEquals(3, status.size());
        assertEquals("QUEUED", status.path("state").asString());
        assertTrue(status.path("expiresAt").isIntegralNumber());
        assertTrue(status.path("receipt").isNull());
        assertEquals(status, json.readTree(send(request(path + "/status", sender).GET(), 200).body()));

        send(request(path, sender).GET(), 404);
        send(request(path + "/status", recipient).GET(), 404);
        send(receipt(path, sender, RECEIPT_JSON), 404);
        var download = send(request(path, recipient).GET(), 200);
        assertTrue(download.headers().allValues("Cache-Control").stream().anyMatch(v -> v.contains("no-store")));
        assertEquals(BINARY, download.headers().firstValue("Content-Type").orElseThrow());
        assertTrue(Arrays.equals(ciphertext, download.body()), "encrypted bytes must round-trip exactly");
        send(receipt(path, recipient, RECEIPT_JSON.replace(RECEIPT, "00".repeat(32))), 400);
        assertEquals(0, send(receipt(path, recipient, RECEIPT_JSON), 204).body().length);
        JsonNode delivered = json.readTree(send(request(path + "/status", sender).GET(), 200).body());
        assertEquals("DELIVERED", delivered.path("state").asString());
        assertEquals(status.path("expiresAt"), delivered.path("expiresAt"));
        assertTrue(RECEIPT.equals(delivered.path("receipt").asString()), "receipt must round-trip");
        send(request(path, recipient).GET(), 410);
    }

    @Test
    void statusOfAnExpiredTransferHasNoReceipt() throws Exception {
        String sender = account(), recipient = account();
        enable(recipient);
        UUID id = UUID.randomUUID();
        String path = "/" + id;
        send(upload(sender, path, recipient, ofByteArray(new byte[]{5, 6})), 200);
        // Move the deadline into the past without waiting for the transfer TTL.
        jdbc.update("UPDATE photo_transfer SET expires_at = 1 WHERE transfer_id = ?", id);
        JsonNode expired = json.readTree(send(request(path + "/status", sender).GET(), 200).body());
        assertEquals(json.readTree("{\"expiresAt\":1,\"state\":\"EXPIRED\",\"receipt\":null}"), expired);
        send(request(path, recipient).GET(), 410);
    }

    @Test
    void rejectsKnownLengthAndChunkedBodiesOneByteOverLimitWithoutEnqueueing() throws Exception {
        String sender = account(), recipient = account();
        enable(sender);
        enable(recipient);
        byte[] oversized = new byte[LIMIT + 1];
        for (var body : List.of(ofByteArray(oversized), chunked(oversized))) {
            String path = "/" + UUID.randomUUID();
            send(upload(sender, path, recipient, body), 413);
            send(request(path + "/status", sender).GET(), 404);
        }
    }


    @Test
    void malformedUploadMetadataAndEmptyCiphertextAreBadRequests() throws Exception {
        String sender = account(), recipient = account();
        String path = "/" + UUID.randomUUID(), target = path + "?recipient=" + recipient;
        var body = ofByteArray(new byte[]{1});
        send(request(target, sender).header("Content-Type", BINARY).header("X-Recipient-Identity-Key", FIXTURE_IDENTITY).PUT(body), 400);
        send(request(target, sender).header("Content-Type", BINARY).header("X-Receipt-Hash", "a".repeat(64)).PUT(body), 400);
        for (String wrongPin : List.of("not-base64", "BQ==", "A".repeat(44))) {
            send(upload(sender, path, recipient, body).setHeader("X-Recipient-Identity-Key", wrongPin), 400);
        }
        for (String hash : List.of("f".repeat(63), "G".repeat(64), "A".repeat(64))) {
            send(upload(sender, path, recipient, body).setHeader("X-Receipt-Hash", hash), 400);
        }
        send(upload(sender, path, recipient, body).header("X-Photo-Staged", "invalid"), 400);
        send(request(path, sender).header("Content-Type", BINARY).header("X-Receipt-Hash", "a".repeat(64))
                .header("X-Recipient-Identity-Key", FIXTURE_IDENTITY).PUT(body), 400);
        send(upload(sender, path, "1-2-3-4-5", body), 400);
        send(upload(sender, "/not-a-uuid", recipient, body), 400);
        send(upload(sender, path, recipient, noBody()), 400);
        send(request(target, sender).header("X-Receipt-Hash", "a".repeat(64))
                .header("X-Recipient-Identity-Key", FIXTURE_IDENTITY).PUT(body), 415);
    }

    @Test
    void rejectsWrongMediaTypesAndUnboundedOrMalformedReceiptJson() throws Exception {
        String user = account(), path = "/" + UUID.randomUUID();
        send(upload(user, path, UUID.randomUUID().toString(), ofByteArray(new byte[]{1}))
                .setHeader("Content-Type", "text/plain"), 415);
        send(receipt(path, user, RECEIPT_JSON).setHeader("Content-Type", BINARY), 415);
        send(request(path, user).header("Accept", "text/plain").GET(), 406);
        for (String invalid : List.of("{", "{}", "null", "{\"receipt\":42}", "{\"receipt\":\"\"}", RECEIPT_JSON + "{}")) {
            send(receipt(path, user, invalid), 400);
        }
        send(request(path + "/receipt", user).header("Content-Type", "application/json")
                .PUT(chunked(new byte[64 * 1024])), 413);
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void neitherSuccessNorValidationErrorsLogPayloads(CapturedOutput output) throws Exception {
        String sender = account(), recipient = account(), path = "/" + UUID.randomUUID();
        String marker = "test-photo-bytes-" + UUID.randomUUID();
        enable(recipient);
        send(upload(sender, path, recipient, ofString(marker, StandardCharsets.UTF_8)), 200);
        send(receipt(path, recipient, "{\"receipt\":\"" + marker + "\"}"), 400);
        send(receipt(path, recipient, RECEIPT_JSON), 204);
        assertFalse(output.getAll().contains(marker), "request payload was logged");
        assertFalse(output.getAll().contains(RECEIPT), "receipt proof was logged");
    }

    private void enable(String id) throws Exception {
        send(request("/capability", id).PUT(noBody()), 204);
    }

    private HttpRequest.Builder upload(String sender, String path, String recipient, HttpRequest.BodyPublisher body)
            throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(HexFormat.of().parseHex(RECEIPT));
        return request(path + "?recipient=" + recipient, sender).header("X-Receipt-Hash", HexFormat.of().formatHex(hash))
                .header("X-Recipient-Identity-Key", FIXTURE_IDENTITY).header("Content-Type", BINARY).PUT(body);
    }

    private HttpRequest.Builder receipt(String path, String user, String body) {
        return request(path + "/receipt", user).header("Content-Type", "application/json").PUT(ofString(body));
    }

    private static HttpRequest.BodyPublisher chunked(byte[] bytes) {
        return ofInputStream(() -> new ByteArrayInputStream(bytes)); // Unknown length on HTTP/1.1 => chunked.
    }

    private String account() throws Exception {
        String id = UUID.randomUUID().toString();
        var authenticated = accounts.save(new AccountEntity(id, id.substring(0, 12), (short) 1, 1L));
        var keys = new KeyUpload(FIXTURE_IDENTITY, new SignedEcPreKey(1L, "ec", "sig"),
                new KemPreKey(1L, "kem", "sig", true), List.of(), List.of());
        devices.save(new ProtocolDevice(id, keys));
        when(jwt.verifyAccount(id)).thenReturn(authenticated);
        return id;
    }

    private HttpRequest.Builder request(String path, String user) {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/photos" + path))
                .timeout(Duration.ofSeconds(10));
        if (user != null) builder.header("Authorization", "Bearer " + user);
        return builder;
    }

    private HttpResponse<byte[]> send(HttpRequest.Builder builder, int expected) throws Exception {
        var request = builder.build();
        var response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(expected, response.statusCode(), request.method() + " " + request.uri().getPath());
        return response;
    }
}
