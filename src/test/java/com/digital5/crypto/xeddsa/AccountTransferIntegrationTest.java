package com.digital5.crypto.xeddsa;

import com.digital5.repository.AccountRepository;
import com.digital5.repository.AccountTransferRepository;
import com.digital5.repository.KeysRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.digital5.repository.ProtocolEnvelopeRepository;
import com.digital5.repository.ProtocolOneTimeKeyRepository;
import com.digital5.service.AccountTransferService;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "server.address=127.0.0.1")
class AccountTransferIntegrationTest {

    private static final Base64.Encoder B64 = Base64.getEncoder();
    private static final SecureRandom RANDOM = new SecureRandom();

    private final HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();
    private final List<String> created = new ArrayList<>();

    @LocalServerPort private int port;
    @Autowired private ObjectMapper json;
    @Autowired private AccountRepository accounts;
    @Autowired private KeysRepository keys;
    @Autowired private ProtocolDeviceRepository devices;
    @Autowired private ProtocolOneTimeKeyRepository oneTimes;
    @Autowired private ProtocolEnvelopeRepository envelopes;
    @Autowired private AccountTransferRepository transfers;
    @Autowired private org.springframework.transaction.support.TransactionTemplate transactions;

    private Phone alice;
    private Phone bob;

    /** A phone's identity: [ed25519 seed, ed25519 public, x25519 public]. */
    private record Phone(String userId, byte[][] identity) {
        byte[] seed() { return identity[0]; }
        String identityKey() { return B64.encodeToString(prefixed(5, identity[2])); }
    }

    @BeforeEach
    void register() throws Exception {
        alice = registerPhone();
        bob = registerPhone();
    }

    @AfterEach
    void cleanUp() {
        client.close();
        transactions.executeWithoutResult(status -> created.forEach(this::delete));
    }

    private void delete(String id) {
        {
            transfers.deleteById(id);
            envelopes.deleteAllForRecipient(id);
            envelopes.findAll().stream().filter(e -> e.getSenderUserId().equals(id)).forEach(envelopes::delete);
            oneTimes.deleteAllForUser(id);
            devices.deleteById(id);
            keys.deleteById(id);
            accounts.deleteById(id);
        }
    }

    @Test
    void movesAnAccountToANewPhone() throws Exception {
        send(post("messages", bob, message(alice.userId(), alice.identityKey())), 201);

        // Old phone starts the transfer: the account is locked for everyone.
        JsonNode challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        assertCode("ACCOUNT_TRANSFER_IN_PROGRESS",
                send(post("messages", bob, message(alice.userId(), alice.identityKey())), 423));
        assertCode("ACCOUNT_TRANSFER_IN_PROGRESS",
                send(post("messages", alice, message(bob.userId(), bob.identityKey())), 423));
        send(get("keys/" + alice.userId() + "/1/bundle", bob), 423);

        byte[][] newIdentity = XEdDsaTestHelper.generateCompatibleKeySet();
        String newIdentityKey = B64.encodeToString(prefixed(5, newIdentity[2]));

        // Bob's message is still queued, so the old phone must fetch it first.
        assertCode("PENDING_MESSAGES", send(post("account/transfer/approve", alice,
                approval(alice, challenge, newIdentityKey, alice.seed())), 409));
        for (JsonNode envelope : read(send(get("messages", alice), 200))) {
            send(endpoint("messages/" + envelope.get("id").asLong(), alice).DELETE().build(), 204);
        }

        // A stolen JWT alone is not enough: the signature must come from the identity key.
        send(post("account/transfer/approve", alice,
                approval(alice, challenge, newIdentityKey, bob.seed())), 400);
        send(post("account/transfer/approve", alice,
                approval(alice, challenge, newIdentityKey, alice.seed())), 204);
        // The nonce is single-use.
        send(post("account/transfer/approve", alice,
                approval(alice, challenge, newIdentityKey, alice.seed())), 409);

        // Only the approved key can take over the account.
        byte[][] otherIdentity = XEdDsaTestHelper.generateCompatibleKeySet();
        send(postAnonymous("account/transfer/complete", keyUpload(otherIdentity)), 404);
        JsonNode moved = read(send(postAnonymous("account/transfer/complete", keyUpload(newIdentity)), 200));
        assertEquals(alice.userId(), moved.get("userId").asString());

        Phone newPhone = new Phone(alice.userId(), newIdentity);
        // The old phone's tokens no longer verify (the server reports bad signatures as 400).
        send(get("account/status", alice), 400);
        send(get("account/status", newPhone), 200);
        assertFalse(transfers.existsById(alice.userId()));

        // Bob still encrypts for the old key and is told to start a new session.
        assertCode("IDENTITY_CHANGED", send(post("messages", bob, message(alice.userId(), alice.identityKey())), 409));
        JsonNode bundle = read(send(get("keys/" + alice.userId() + "/1/bundle", bob), 200));
        assertEquals(newIdentityKey, bundle.get("identityKey").asString());
        send(post("messages", bob, message(alice.userId(), newIdentityKey)), 201);
        send(post("messages", newPhone, message(bob.userId(), bob.identityKey())), 201);
    }

    @Test
    void cancellingUnlocksTheAccount() throws Exception {
        send(post("account/transfer/challenge", alice, Map.of()), 200);
        send(post("messages", bob, message(alice.userId(), alice.identityKey())), 423);
        send(endpoint("account/transfer", alice).DELETE().build(), 204);
        send(post("messages", bob, message(alice.userId(), alice.identityKey())), 201);
    }

    @Test
    void anExpiredTransferUnlocksAndCannotBeApproved() throws Exception {
        JsonNode challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        var transfer = transfers.findById(alice.userId()).orElseThrow();
        transfer.setExpiresAt(System.currentTimeMillis() - 1);
        transfers.save(transfer);

        send(post("messages", bob, message(alice.userId(), alice.identityKey())), 201);
        String newIdentityKey = B64.encodeToString(prefixed(5, XEdDsaTestHelper.generateCompatibleKeySet()[2]));
        send(post("account/transfer/approve", alice, approval(alice, challenge, newIdentityKey, alice.seed())), 404);
    }

    @Test
    void sendingRequiresTheRecipientIdentityKey() throws Exception {
        var body = new java.util.HashMap<>(message(alice.userId(), alice.identityKey()));
        body.remove("recipientIdentityKey");
        send(post("messages", bob, body), 400);
    }

    // --- helpers ---

    private Phone registerPhone() throws Exception {
        byte[][] identity = XEdDsaTestHelper.generateCompatibleKeySet();
        var body = new java.util.HashMap<String, Object>(keyUpload(identity));
        body.put("username", "t" + UUID.randomUUID().toString().substring(0, 8));
        String id = send(postAnonymous("account/register", body), 200).replace("\"", "");
        created.add(id);
        return new Phone(id, identity);
    }

    private static Map<String, Object> keyUpload(byte[][] identity) {
        byte[] seed = identity[0];
        byte[] signedPreKey = prefixed(5, XEdDsaTestHelper.generateCompatibleKeySet()[2]);
        byte[] kemPreKey = prefixed(10, generateKemKey());
        byte[] oneTimeKem = prefixed(10, generateKemKey());
        return Map.of(
                "identityKey", B64.encodeToString(prefixed(5, identity[2])),
                "signedPreKey", Map.of("id", 1, "publicKey", B64.encodeToString(signedPreKey),
                        "signature", sign(seed, signedPreKey)),
                "kemPreKey", Map.of("id", 1, "publicKey", B64.encodeToString(kemPreKey),
                        "signature", sign(seed, kemPreKey), "lastResort", true),
                "oneTimePreKeys", List.of(Map.of("id", 2,
                        "publicKey", B64.encodeToString(prefixed(5, XEdDsaTestHelper.generateCompatibleKeySet()[2])))),
                "oneTimeKemPreKeys", List.of(Map.of("id", 2, "publicKey", B64.encodeToString(oneTimeKem),
                        "signature", sign(seed, oneTimeKem))));
    }

    private static Map<String, String> approval(Phone phone, JsonNode challenge, String newIdentityKey, byte[] signer) {
        String transferId = challenge.get("transferId").asString();
        byte[] payload = AccountTransferService.approvalPayload(phone.userId(), transferId,
                challenge.get("nonce").asString(), newIdentityKey);
        return Map.of("transferId", transferId, "newIdentityKey", newIdentityKey, "signature", sign(signer, payload));
    }

    private Map<String, Object> message(String recipient, String recipientIdentityKey) {
        byte[] header = new byte[82];
        byte[] ciphertext = new byte[40];
        RANDOM.nextBytes(header);
        RANDOM.nextBytes(ciphertext);
        String content = json.writeValueAsString(Map.of("v", 1, "type", "ratchet-message",
                "header", B64.encodeToString(header), "ciphertext", B64.encodeToString(ciphertext)));
        return Map.of("recipientUserId", recipient, "recipientDeviceId", 1, "type", "RATCHET",
                "content", B64.encodeToString(content.getBytes(StandardCharsets.UTF_8)),
                "recipientIdentityKey", recipientIdentityKey);
    }

    private void assertCode(String code, String body) {
        assertEquals(code, read(body).path("code").asString(null), body);
    }

    private JsonNode read(String body) {
        return json.readTree(body);
    }

    private HttpRequest.Builder endpoint(String path, Phone phone) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/" + path))
                .timeout(Duration.ofSeconds(10)).header("Authorization", bearer(phone));
    }

    private HttpRequest get(String path, Phone phone) {
        return endpoint(path, phone).header("Accept", "application/json").GET().build();
    }

    private HttpRequest post(String path, Phone phone, Map<String, ?> body) {
        return endpoint(path, phone).header("Content-Type", "application/json").header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body))).build();
    }

    private HttpRequest postAnonymous(String path, Map<String, ?> body) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/" + path))
                .timeout(Duration.ofSeconds(10)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body))).build();
    }

    private String send(HttpRequest request, int expectedStatus) throws IOException, InterruptedException {
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(expectedStatus, response.statusCode(),
                request.method() + " " + request.uri().getPath() + " -> " + response.body());
        return response.body();
    }

    private String bearer(Phone phone) {
        var encoder = Base64.getUrlEncoder().withoutPadding();
        long now = Instant.now().getEpochSecond();
        String header = encoder.encodeToString(json.writeValueAsBytes(Map.of("alg", "XEdDSA", "typ", "JWT")));
        String claims = encoder.encodeToString(json.writeValueAsBytes(
                Map.of("sub", phone.userId(), "iat", now, "exp", now + 300)));
        String input = header + "." + claims;
        return "Bearer " + input + "." + java.util.HexFormat.of().formatHex(
                XEdDsaTestHelper.sign(phone.seed(), input.getBytes(StandardCharsets.US_ASCII)));
    }

    private static String sign(byte[] seed, byte[] message) {
        return B64.encodeToString(XEdDsaTestHelper.sign(seed, message));
    }

    private static byte[] prefixed(int prefix, byte[] key) {
        byte[] out = new byte[key.length + 1];
        out[0] = (byte) prefix;
        System.arraycopy(key, 0, out, 1, key.length);
        return out;
    }

    private static byte[] generateKemKey() {
        var generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(RANDOM, MLKEMParameters.ml_kem_1024));
        return ((MLKEMPublicKeyParameters) generator.generateKeyPair().getPublic()).getEncoded();
    }
}
