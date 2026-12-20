package com.digital5.crypto.xeddsa;

import com.digital5.data.AccountStatus;
import com.digital5.entity.OneTimesEntity;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.KeysRepository;
import com.digital5.repository.OneTimeKeyRepository;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.data.domain.Example;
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
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "server.address=127.0.0.1")
class AccountHttpIntegrationTest {

    private static final HexFormat HEX = HexFormat.of();
    private final HttpClient client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();

    @LocalServerPort private int port;
    @Autowired private ObjectMapper json;
    @Autowired private AccountRepository accounts;
    @Autowired private KeysRepository keys;
    @Autowired private OneTimeKeyRepository oneTimes;

    private String accountId;

    @AfterEach
    void cleanUp() {
        client.close();
        if (accountId != null) {
            oneTimes.findAll(oneTimesForAccount()).forEach(oneTimes::delete);
            keys.deleteById(accountId);
            accounts.deleteById(accountId);
        }
    }

    @Test
    void readinessReturnsOnlyTheStatus() throws IOException, InterruptedException {
        String body = send(endpoint("actuator/health/readiness").GET().build(), 200);
        assertEquals(json.readTree("{\"status\":\"UP\"}"), json.readTree(body));
    }

    @Test
    void registersAuthenticatesAndStoresFullSizeKemKeys() throws IOException, InterruptedException {
        byte[][] identity = XEdDsaTestHelper.generateCompatibleKeySet();
        byte[] seed = identity[0];
        byte[] preKey = XEdDsaTestHelper.generateCompatibleKeySet()[2];
        byte[] kemKey = generateKemKey();
        var registration = Map.of(
                "username", "test" + UUID.randomUUID().toString().substring(0, 8),
                "identityKey", HEX.formatHex(identity[2]),
                "preKey", HEX.formatHex(preKey),
                "preKeySignature", sign(seed, preKey),
                "kemKey", HEX.formatHex(kemKey),
                "keyKemSignature", sign(seed, kemKey));

        accountId = expectId(post(endpoint("account/register"), registration));
        var account = accounts.findById(accountId).orElseThrow();
        var registered = keys.findById(accountId).orElseThrow();
        assertStored(registration, "username", account.getUsername());
        assertEquals(AccountStatus.UNVERIFIED.toShort(), account.getStatus());
        assertStored(registration, "identityKey", registered.getIdentityKey());
        assertStored(registration, "preKey", registered.getPreKey());
        assertStored(registration, "preKeySignature", registered.getPreKeySignature());
        assertStored(registration, "kemKey", registered.getKemKey());
        assertStored(registration, "keyKemSignature", registered.getKemKeySignature());

        String bearer = bearerToken(accountId, seed);
        String status = send(endpoint("account/status").header("Authorization", bearer)
                .header("Accept", "text/plain").GET().build(), 200);
        assertEquals(Short.toString(account.getStatus()), status);

        var upload = endpoint("account/add_onetimes").header("Authorization", bearer);
        byte[] kem = generateKemKey();
        byte[] shortKem = Arrays.copyOf(kem, kem.length - 1);
        send(post(upload.copy(), oneTimeKeys(seed, shortKem)), 400);
        assertFalse(oneTimes.exists(oneTimesForAccount()), "A short KEM key must not be stored");

        var oneTime = oneTimeKeys(seed, kem);
        String oneTimeId = expectId(post(upload, oneTime));
        var stored = oneTimes.findById(oneTimeId).orElseThrow();
        assertEquals(accountId, stored.getUuid());
        assertStored(oneTime, "oneTimeCurveKey", stored.getOneTimeCurve());
        assertStored(oneTime, "oneTimeKemKey", stored.getOneTimeKem());
        assertStored(oneTime, "oneTimeKemSignature", stored.getKemSignature());
    }

    private static void assertStored(Map<String, String> submitted, String field, String stored) {
        // Comparing as a boolean keeps key material out of assertion failure reports.
        assertTrue(submitted.get(field).equals(stored), field + " did not round-trip");
    }

    private Example<OneTimesEntity> oneTimesForAccount() {
        var probe = new OneTimesEntity();
        probe.setUuid(accountId);
        return Example.of(probe);
    }

    private static Map<String, String> oneTimeKeys(byte[] seed, byte[] kem) {
        return Map.of(
                "oneTimeCurveKey", HEX.formatHex(XEdDsaTestHelper.generateCompatibleKeySet()[2]),
                "oneTimeKemKey", HEX.formatHex(kem),
                "oneTimeKemSignature", sign(seed, kem));
    }

    private HttpRequest.Builder endpoint(String path) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/v1/" + path))
                .timeout(Duration.ofSeconds(10));
    }

    private HttpRequest post(HttpRequest.Builder request, Map<String, String> body) {
        return request.header("Content-Type", "application/json").header("Accept", "text/plain")
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body))).build();
    }

    private String expectId(HttpRequest request) throws IOException, InterruptedException {
        String response = send(request, 200);
        try {
            return UUID.fromString(response).toString();
        } catch (IllegalArgumentException ignored) {
            return fail("Expected a plain UUID response: length=" + response.length()
                    + ", quoted=" + (response.startsWith("\"") && response.endsWith("\"")));
        }
    }

    private String send(HttpRequest request, int expectedStatus) throws IOException, InterruptedException {
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(expectedStatus, response.statusCode(), request.method() + " " + request.uri().getPath());
        return response.body();
    }

    private String bearerToken(String id, byte[] seed) {
        var encoder = Base64.getUrlEncoder().withoutPadding();
        long now = Instant.now().getEpochSecond();
        String header = encoder.encodeToString(json.writeValueAsBytes(Map.of("alg", "XEdDSA", "typ", "JWT")));
        String claims = encoder.encodeToString(json.writeValueAsBytes(Map.of("sub", id, "iat", now, "exp", now + 300)));
        String input = header + "." + claims;
        return "Bearer " + input + "." + sign(seed, input.getBytes(StandardCharsets.US_ASCII));
    }

    private static String sign(byte[] seed, byte[] message) {
        return HEX.formatHex(XEdDsaTestHelper.sign(seed, message));
    }

    private static byte[] generateKemKey() {
        var generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(new SecureRandom(), MLKEMParameters.ml_kem_1024));
        byte[] key = ((MLKEMPublicKeyParameters) generator.generateKeyPair().getPublic()).getEncoded();
        assertEquals(1568, key.length);
        return key;
    }
}
