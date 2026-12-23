package com.digital5.crypto.xeddsa;

import com.digital5.exception.DigitalException;
import com.digital5.service.PhotoQueueService;
import com.digital5.service.PushNotifications;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.AccountTransferRepository;
import com.digital5.repository.KeysRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.digital5.repository.ProtocolOneTimeKeyRepository;
import com.digital5.service.AccountTransferService;
import com.digital5.service.TestInvites;
import com.digital5.service.TransferHistoryStore;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "server.address=127.0.0.1", "D5_FIREBASE_PROJECT_ID=", "text.queue.recipient-count=2", "text.queue.recipient-bytes=1024"
})
@Import(TestInvites.class)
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
    @Autowired private AccountTransferRepository transfers;
    @Autowired private TransferHistoryStore historyStore;
    @Autowired private org.springframework.transaction.support.TransactionTemplate transactions;

    @Autowired private JdbcTemplate jdbc;
    @Autowired private PhotoQueueService photos;
    @Autowired private TestInvites invites;
    @MockitoBean private PushNotifications push;

    private Phone alice;
    private Phone bob;

    /** A phone's identity: [ed25519 seed, ed25519 public, x25519 public]. */
    private record Phone(String userId, byte[][] identity) {
        byte[] seed() { return identity[0]; }
        String identityKey() { return B64.encodeToString(prefixed(5, identity[2])); }
    }

    @BeforeEach
    void register() throws Exception {
        alice = registerPhone(invites.next());
        bob = registerPhone(memberCode(alice));
    }

    @AfterEach
    void cleanUp() {
        client.close();
        transactions.executeWithoutResult(status -> created.forEach(this::delete));
        invites.clearLoopbackRedemptions();
    }

    private void delete(String id) {
        // The lifecycle tests drain or expire every photo before cleanup.
        jdbc.update("DELETE FROM photo_transfer WHERE ciphertext IS NULL AND (sender_id = ? OR recipient_id = ?)", id, id);
        jdbc.update("DELETE FROM protocol_envelope WHERE sender_user_id = ? OR recipient_user_id = ?", id, id);
        jdbc.update("DELETE FROM registration_receipt WHERE account_id = ?", id);
        transfers.deleteById(id);
        oneTimes.deleteAllForUser(id);
        devices.deleteById(id);
        keys.deleteById(id);
        accounts.deleteById(id);
    }

    private Map<String, Object> envelope(Phone recipient, int storedBytes) {
        var body = new java.util.HashMap<>(message(recipient.userId(), recipient.identityKey()));
        String json = new String(Base64.getDecoder().decode((String) body.get("content")), StandardCharsets.UTF_8);
        // Valid trailing JSON whitespace lets the fixture hit the encoded storage boundary exactly.
        body.put("content", B64.encodeToString((json + " ".repeat(storedBytes / 4 * 3 - json.length()))
                .getBytes(StandardCharsets.UTF_8)));
        return body;
    }

    @Test
    void fetchingDoesNotReleaseBytesButRecipientAckDoes() throws Exception {
        var half = envelope(alice, 512);
        var first = read(send(post("messages", bob, half), 201));
        assertEquals(first, read(send(get("messages", alice), 200)).get(0));
        assertCode("INBOX_FULL", send(post("messages", bob, envelope(alice, 516)), 429));
        var second = read(send(post("messages", bob, half), 201)); // Exact fit, even after the refusal.
        String path = "messages/" + first.get("id").asLong();
        send(endpoint(path, bob).DELETE().build(), 404);
        assertCode("INBOX_FULL", send(post("messages", bob, half), 429));
        send(endpoint(path, alice).DELETE().build(), 204);
        var replacement = read(send(post("messages", bob, half), 201));
        var queue = read(send(get("messages", alice), 200));
        assertEquals(2, queue.size());
        assertEquals(second, queue.get(0));
        assertEquals(replacement, queue.get(1));
    }

    @Test
    void concurrentSendersCompeteForOneSlotWithoutEvictingEarlierMail() throws Exception {
        var other = registerPhone(memberCode(alice));
        var small = envelope(alice, 320); // Three would fit the byte limit.
        var first = read(send(post("messages", bob, small), 201));
        var a = client.sendAsync(post("messages", bob, small), HttpResponse.BodyHandlers.ofString());
        var b = client.sendAsync(post("messages", other, small), HttpResponse.BodyHandlers.ofString());
        var responses = List.of(a.get(), b.get());
        assertEquals(List.of(201, 429), responses.stream().map(HttpResponse::statusCode).sorted().toList());
        assertCode("INBOX_FULL", responses.stream().filter(r -> r.statusCode() == 429).findFirst().orElseThrow().body());
        var queue = read(send(get("messages", alice), 200));
        assertEquals(2, queue.size());
        assertEquals(first, queue.get(0));
        send(post("messages", other, envelope(bob, 1024)), 201); // Separate recipient budget.
    }

    private String protectAliceAndAllowBob() throws Exception {
        send(endpoint("delivery-grants/settings", alice).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"protectedInbox\":true}")).build(), 200);
        String grant = "delivery-grants/" + bob.userId();
        send(endpoint(grant, alice).PUT(HttpRequest.BodyPublishers.noBody()).build(), 204);
        return grant;
    }

    @Test
    void fullInboxAcceptsTheSameOperationOnceAfterAnAck() throws Exception {
        var filler = read(send(post("messages", bob, envelope(alice, 1024)), 201));
        var waiting = retryPost(bob, envelope(alice, 512));
        assertCode("INBOX_FULL", send(waiting, 429));
        send(endpoint("messages/" + filler.path("id").asLong(), alice).DELETE().build(), 204);
        var accepted = read(send(waiting, 201));
        assertEquals(accepted, read(send(waiting, 201)));
        var pending = read(send(get("messages", alice), 200));
        assertEquals(1, pending.size());
        assertEquals(accepted, pending.get(0));
    }

    @Test
    void postAckReplayAtCapacityRequiresCurrentGrant() throws Exception {
        String grant = protectAliceAndAllowBob();
        var retry = retryPost(bob, envelope(alice, 512));
        var original = read(send(retry, 201));
        send(endpoint("messages/" + original.path("id").asLong(), alice).DELETE().build(), 204);
        var filler = read(send(post("messages", bob, envelope(alice, 1024)), 201));
        assertCode("INBOX_FULL", send(retryPost(bob, envelope(alice, 512)), 429));
        assertEquals(original, read(send(retry, 201)));
        send(endpoint(grant, alice).DELETE().build(), 204);
        send(retry, 403);
        var pending = read(send(get("messages", alice), 200));
        assertEquals(1, pending.size());
        assertEquals(filler, pending.get(0));
        org.mockito.Mockito.verify(push, org.mockito.Mockito.times(2))
                .afterMessageQueued(new PushNotifications.MessageQueued(alice.userId()));
    }

    private HttpRequest retryPost(Phone from, Map<String, ?> body) {
        return endpoint("messages", from).header("Content-Type", "application/json")
                .header("Idempotency-Key", UUID.randomUUID().toString())
                .header("X-Message-Created-At", Long.toString(System.currentTimeMillis()))
                .POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body))).build();
    }

    @Test
    void movesAnAccountToANewPhone() throws Exception {
        var empty = HttpRequest.BodyPublishers.noBody();
        protectAliceAndAllowBob();
        send(endpoint("delivery-grants/" + alice.userId(), bob).PUT(empty).build(), 204);
        var retry = retryPost(bob, message(alice.userId(), alice.identityKey()));
        send(retry, 201);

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

        assertTrue(read(send(get("delivery-grants/settings", newPhone), 200)).get("protectedInbox").booleanValue());
        assertFalse(read(send(get("delivery-grants/" + alice.userId(), bob), 200)).get("allowed").booleanValue());
        send(get("keys/" + newPhone.userId() + "/1/bundle", bob), 403);
        send(retry, 403); // The accepted and ACKed receipt does not outlive consent.
        send(post("messages", bob, message(newPhone.userId(), newIdentityKey)), 403);
        send(endpoint("delivery-grants/" + bob.userId(), newPhone).PUT(empty).build(), 204);

        // Bob still encrypts for the old key and is told to start a new session.
        assertCode("IDENTITY_CHANGED", send(retry, 409)); // Nor does fresh consent revive the old pin.
        assertCode("IDENTITY_CHANGED", send(post("messages", bob, message(alice.userId(), alice.identityKey())), 409));
        JsonNode bundle = read(send(get("keys/" + alice.userId() + "/1/bundle", bob), 200));
        assertEquals(newIdentityKey, bundle.get("identityKey").asString());
        send(post("messages", bob, message(alice.userId(), newIdentityKey)), 201);
        send(post("messages", newPhone, message(bob.userId(), bob.identityKey())), 201);
    }

    @Test
    void suspensionBlocksOldTokensPeersAndEvenApprovedPublicTransferCompletion() throws Exception {
        var inbox = get("messages", alice);
        send(inbox, 200);
        enablePhotos(alice, 204);
        var replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        var challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        send(post("account/transfer/approve", alice,
                approval(alice, challenge, replacement.identityKey(), alice.seed())), 204);
        var complete = postAnonymous("account/transfer/complete", keyUpload(replacement.identity()));
        String name = accounts.findById(alice.userId()).orElseThrow().getUsername();

        jdbc.update("UPDATE account SET suspended = TRUE WHERE uuid = ?", alice.userId());
        assertCode("ACCOUNT_INACTIVE", send(inbox, 403));
        assertCode("ACCOUNT_INACTIVE", send(complete, 403));
        assertCode("ACCOUNT_INACTIVE", send(post("account/invites", alice, Map.of()), 403));
        send(get("keys/count", alice), 403);
        send(get("account/lookup?username=" + name, bob), 404);
        send(get("keys/" + alice.userId() + "/1/bundle", bob), 404);
        send(post("messages", bob, message(alice.userId(), alice.identityKey())), 404);
        send(upload(bob, alice, UUID.randomUUID()), 404);
        send(get("messages", bob), 200);
        assertEquals("3", send(endpoint("account/status", alice).header("Accept", "text/plain").GET().build(), 200));
        var access = read(send(get("account/access", alice), 200));
        assertEquals(3, access.get("status").asInt());
        assertFalse(access.get("canUseApp").asBoolean());
        assertFalse(access.get("canInvite").asBoolean());
        assertFalse(access.get("canClaimInvite").asBoolean());

        jdbc.update("UPDATE account SET suspended = FALSE WHERE uuid = ?", alice.userId());
        assertEquals(alice.userId(), read(send(complete, 200)).get("userId").asString());
        assertTrue(read(send(get("account/access", replacement), 200)).get("canInvite").asBoolean());
        send(inbox, 400);
    }

    @Test
    void graceAppliesOnlyToTheSnapshotAndAnExpiredMemberCanClaimWithTheSameIdentity() throws Exception {
        var inbox = get("messages", bob);
        var code = memberCode(alice);
        var claim = post("account/claim-invite", bob, Map.of("inviteCode", code));
        long previous = jdbc.queryForObject("SELECT grace_until FROM admission_state WHERE id = 1", Long.class);
        try {
            jdbc.update("UPDATE admission_state SET grace_until = ? WHERE id = 1", System.currentTimeMillis() + 60_000);
            jdbc.update("UPDATE account SET status = 0 WHERE uuid = ?", bob.userId());
            send(inbox, 403);
            send(claim, 403);
            jdbc.update("UPDATE account SET legacy_pending = TRUE WHERE uuid = ?", bob.userId());
            var grace = read(send(get("account/access", bob), 200));
            assertEquals("GRACE", grace.get("mode").asString());
            assertTrue(grace.get("canUseApp").asBoolean());
            assertTrue(grace.get("canClaimInvite").asBoolean());
            assertFalse(grace.get("canInvite").asBoolean());
            send(inbox, 200);
            send(post("account/invites", bob, Map.of()), 403);

            jdbc.update("UPDATE admission_state SET grace_until = 0 WHERE id = 1");
            send(inbox, 403);
            var pending = read(send(get("account/access", bob), 200));
            assertEquals("ENFORCED", pending.get("mode").asString());
            assertEquals(0, pending.get("status").asInt());
            assertTrue(pending.get("canClaimInvite").asBoolean());
            assertFalse(pending.get("canUseApp").asBoolean());
            send(claim, 204);
            send(inbox, 200);
            var verified = read(send(get("account/access", bob), 200));
            assertEquals(1, verified.get("status").asInt());
            assertTrue(verified.get("canInvite").asBoolean());
            assertFalse(verified.get("canClaimInvite").asBoolean());
            send(claim, 403);

            jdbc.update("UPDATE account SET status = 2, suspended = TRUE WHERE uuid = ?", bob.userId());
            assertEquals(2, read(send(get("account/access", bob), 200)).get("status").asInt());
            send(inbox, 403);
            send(claim, 403);
        } finally {
            jdbc.update("UPDATE admission_state SET grace_until = ? WHERE id = 1", previous);
        }
    }

    @Test
    void concurrentRegistrationRetriesReturnOneAccountWithoutSpendingAnotherInvite() throws Exception {
        var body = registration(memberCode(alice));
        var request = postAnonymous("account/register", body);
        var first = client.sendAsync(request, HttpResponse.BodyHandlers.ofString());
        var second = client.sendAsync(request, HttpResponse.BodyHandlers.ofString());
        var response = first.join();
        assertEquals(200, response.statusCode());
        created.add(response.body().replace("\"", ""));
        assertEquals(200, second.join().statusCode());
        assertEquals(response.body(), second.join().body());

        String unused = memberCode(bob);
        body.put("inviteCode", unused);
        assertEquals(response.body(), send(postAnonymous("account/register", body), 200));
        var another = registration(unused);
        another.put("username", body.get("username"));
        send(postAnonymous("account/register", another), 409);
        registerPhone(unused);
    }

    @Test
    void racingClaimRegistrationAndCancellationCannotSpendOneInvitationTwice() throws Exception {
        jdbc.update("UPDATE account SET status = 0, legacy_pending = TRUE WHERE uuid = ?", bob.userId());
        var invitation = read(send(post("account/invites", alice, Map.of()), 200));
        var code = codeFrom(invitation);
        var register = postAnonymous("account/register", registration(code));
        var claim = post("account/claim-invite", bob, Map.of("inviteCode", code));
        var revoke = post("account/invites/revoke", alice,
                Map.of("revocationSecret", invitation.get("revocationSecret").asString()));
        var registration = client.sendAsync(register, HttpResponse.BodyHandlers.ofString());
        var claiming = client.sendAsync(claim, HttpResponse.BodyHandlers.discarding());
        var cancellation = client.sendAsync(revoke, HttpResponse.BodyHandlers.discarding());
        int registered = registration.join().statusCode();
        int claimed = claiming.join().statusCode();
        if (registered == 200) created.add(registration.join().body().replace("\"", ""));
        assertEquals(204, cancellation.join().statusCode());
        assertTrue(registered == 200 || registered == 400);
        assertTrue(claimed == 204 || claimed == 400);
        assertFalse(registered == 200 && claimed == 204);
        assertEquals(claimed == 204, accounts.findById(bob.userId()).orElseThrow().getStatus() == 1);
        send(revoke, 204);
        assertCode("INVITE_INVALID", send(postAnonymous("account/register", registration(code)), 400));
    }

    @Test
    void completionNeverPurgesUnexpectedMailAfterApproval() throws Exception {
        JsonNode challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        Phone replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        send(post("account/transfer/approve", alice, approval(alice, challenge, replacement.identityKey(), alice.seed())), 204);
        // Model a legacy writer that did not honor the lock. Even here completion must fail closed.
        var content = message(alice.userId(), alice.identityKey()).get("content");
        jdbc.update("INSERT INTO protocol_envelope (sender_user_id, recipient_user_id, type, content) VALUES (?, ?, 'RATCHET', ?)",
                bob.userId(), alice.userId(), content);
        assertCode("PENDING_MESSAGES", send(postAnonymous("account/transfer/complete", keyUpload(replacement.identity())), 409));
        send(endpoint("account/transfer", alice).DELETE().build(), 204);
        assertEquals(content, read(send(get("messages", alice), 200)).get(0).path("content").asString());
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

    private static final String PHOTO_PROOF = "00".repeat(32);
    private static final String PHOTO_HASH = "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925";

    private long photoUsage() {
        return jdbc.queryForObject("SELECT pending_bytes FROM photo_queue_usage WHERE id = 1", Long.class);
    }

    private void enablePhotos(Phone phone, int status) throws Exception {
        send(endpoint("photos/capability", phone).PUT(HttpRequest.BodyPublishers.noBody()).build(), status);
    }

    private HttpRequest upload(Phone from, Phone to, UUID id) {
        return endpoint("photos/" + id + "?recipient=" + to.userId(), from)
                .header("X-Recipient-Identity-Key", to.identityKey())
                .header("Content-Type", "application/octet-stream").header("X-Receipt-Hash", PHOTO_HASH)
                .PUT(HttpRequest.BodyPublishers.ofByteArray(new byte[]{42})).build();
    }

    private HttpRequest stagedUpload(Phone from, Phone to, UUID id) {
        return HttpRequest.newBuilder(upload(from, to, id), (name, value) -> true)
                .header("X-Photo-Staged", "true").build();
    }

    private HttpRequest descriptor(Phone from, Phone to, UUID id) {
        var request = post("messages", from, message(to.userId(), to.identityKey()));
        return HttpRequest.newBuilder(request, (name, value) -> true)
                .header("X-Photo-Transfer-Id", id.toString()).build();
    }

    private void receipt(Phone phone, UUID id, int status) throws Exception {
        send(endpoint("photos/" + id + "/receipt", phone).header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString("{\"receipt\":\"" + PHOTO_PROOF + "\"}")).build(), status);
    }

    @Test
    void refusedDescriptorDoesNotBlockAMoveAndOnlyCompletionReclaimsBothDirections() throws Exception {
        long initialUsage = photoUsage();
        String grant = protectAliceAndAllowBob();
        enablePhotos(alice, 204);
        enablePhotos(bob, 204);
        UUID incoming = UUID.randomUUID(), outgoing = UUID.randomUUID();
        var queued = read(send(stagedUpload(bob, alice, incoming), 200));
        assertEquals("QUEUED", queued.path("state").asString());
        assertEquals(queued, read(send(upload(bob, alice, incoming), 200))); // Cannot unstage by retrying PUT.
        send(stagedUpload(alice, bob, outgoing), 200);

        var filler = read(send(post("messages", bob, envelope(alice, 1024)), 201));
        var request = descriptor(bob, alice, incoming);
        assertCode("INBOX_FULL", send(request, 429));
        send(endpoint("messages/" + filler.path("id").asLong(), alice).DELETE().build(), 204);
        send(endpoint(grant, alice).DELETE().build(), 204);
        send(request, 403);
        send(endpoint("photos/" + incoming, alice).GET().build(), 404);
        receipt(alice, incoming, 404);

        var challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        Phone replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        send(post("account/transfer/approve", alice, approval(alice, challenge, replacement.identityKey(), alice.seed())), 204);
        assertEquals(initialUsage + 2, photoUsage());
        send(postAnonymous("account/transfer/complete", keyUpload(replacement.identity())), 200);
        assertEquals(initialUsage, photoUsage());
        assertEquals("EXPIRED", read(send(get("photos/" + incoming + "/status", bob), 200)).path("state").asString());
        send(endpoint(grant, replacement).PUT(HttpRequest.BodyPublishers.noBody()).build(), 204);
        send(descriptor(bob, replacement, incoming), 404);
        send(descriptor(replacement, bob, outgoing), 404);
    }

    @Test
    void acceptedDescriptorSurvivesRetriesAndRevocationAndStillRequiresAReceiptToMove() throws Exception {
        String grant = protectAliceAndAllowBob();
        enablePhotos(alice, 204);
        UUID transfer = UUID.randomUUID();
        var upload = stagedUpload(bob, alice, transfer);
        var queued = read(send(upload, 200));
        var request = descriptor(bob, alice, transfer);
        var accepted = read(send(request, 201));
        send(request, 201); // Lost descriptor response.
        send(endpoint(grant, alice).DELETE().build(), 204);
        send(request, 403);
        assertEquals(queued, read(send(upload, 200))); // Cannot re-stage an accepted photo.
        var inbox = read(send(get("messages", alice), 200));
        assertEquals(accepted, inbox.get(0));
        for (var mail : inbox) send(endpoint("messages/" + mail.path("id").asLong(), alice).DELETE().build(), 204);

        var challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        Phone replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        var approve = post("account/transfer/approve", alice, approval(alice, challenge, replacement.identityKey(), alice.seed()));
        assertCode("PENDING_MESSAGES", send(approve, 409));
        send(endpoint("photos/" + transfer, alice).GET().build(), 200);
        receipt(alice, transfer, 204);
        send(approve, 204);
    }

    @Test
    void upgradedClientsCanSendDescriptorsForLegacyAndExpiredUploadsWithoutRestoringBytes() throws Exception {
        long initialUsage = photoUsage();
        UUID legacy = UUID.randomUUID(), expired = UUID.randomUUID();
        enablePhotos(alice, 204);
        send(upload(bob, alice, legacy), 200);
        send(stagedUpload(bob, alice, legacy), 200);
        send(endpoint("photos/" + legacy, alice).GET().build(), 200);
        send(descriptor(bob, alice, legacy), 201);
        receipt(alice, legacy, 204);

        send(stagedUpload(bob, alice, expired), 200);
        jdbc.update("UPDATE photo_transfer SET expires_at = 0 WHERE transfer_id = ?", expired);
        assertEquals("EXPIRED", read(send(get("photos/" + expired + "/status", bob), 200)).path("state").asString());
        send(endpoint("photos/" + expired, alice).GET().build(), 404);
        send(descriptor(bob, alice, expired), 201);
        send(endpoint("photos/" + expired, alice).GET().build(), 410);
        assertEquals(initialUsage, photoUsage());
    }

    @Test
    void binaryPhotoPutPinsTheRecipientAcrossRetriesAndPhoneReplacement() throws Exception {
        UUID accepted = UUID.randomUUID(), fresh = UUID.randomUUID();
        long initialUsage = photoUsage();
        enablePhotos(alice, 204);
        var originalRequest = upload(bob, alice, accepted);
        var queued = read(send(originalRequest, 200));
        assertEquals(queued, read(send(originalRequest, 200)));
        assertEquals(initialUsage + 1, photoUsage());
        receipt(alice, accepted, 204);
        var delivered = read(send(get("photos/" + accepted + "/status", bob), 200));

        var challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        Phone replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        send(post("account/transfer/approve", alice, approval(alice, challenge, replacement.identityKey(), alice.seed())), 204);
        send(postAnonymous("account/transfer/complete", keyUpload(replacement.identity())), 200);
        enablePhotos(replacement, 204);

        assertCode("IDENTITY_CHANGED", send(upload(bob, alice, fresh), 409)); // Old key, same UUID.
        assertCode("IDENTITY_CHANGED", send(originalRequest, 409)); // Even an otherwise exact retry.
        send(upload(bob, replacement, accepted), 409); // A fresh pin cannot rebind an accepted ID.
        assertEquals(delivered, read(send(get("photos/" + accepted + "/status", bob), 200)));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM photo_transfer WHERE transfer_id = ?", Integer.class, fresh));
        assertEquals(initialUsage, photoUsage());
        send(upload(bob, replacement, fresh), 200);
        receipt(replacement, fresh, 204);
        assertEquals(initialUsage, photoUsage());
    }

    @Test
    void photoInboxMustDrainButOutgoingDeliverySurvivesTheSendersMove() throws Exception {
        UUID incoming = UUID.randomUUID(), outgoing = UUID.randomUUID();
        long initialUsage = photoUsage();
        // Model a request whose JWT verification finished before the phone moved.
        var oldAuthorization = accounts.findById(alice.userId()).orElseThrow();
        enablePhotos(alice, 204);
        enablePhotos(bob, 204);
        send(upload(bob, alice, incoming), 200);
        send(upload(alice, bob, outgoing), 200);
        JsonNode challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        Phone replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        var approve = post("account/transfer/approve", alice, approval(alice, challenge, replacement.identityKey(), alice.seed()));
        assertCode("PENDING_MESSAGES", send(approve, 409));
        assertCode("ACCOUNT_TRANSFER_IN_PROGRESS", send(upload(bob, alice, incoming), 423));
        assertCode("ACCOUNT_TRANSFER_IN_PROGRESS", send(upload(alice, bob, UUID.randomUUID()), 423));
        enablePhotos(alice, 423);
        send(endpoint("photos/" + incoming, alice).GET().build(), 200);
        receipt(alice, incoming, 204);
        assertEquals(initialUsage + 1, photoUsage());
        send(approve, 204);
        send(postAnonymous("account/transfer/complete", keyUpload(replacement.identity())), 200);
        var stale = assertThrows(DigitalException.class,
                () -> photos.enable(oldAuthorization));
        assertEquals(401, stale.getStatusCode().value());
        enablePhotos(alice, 400); // old signature is invalid
        send(upload(bob, replacement, UUID.randomUUID()), 409); // capability was per installation
        enablePhotos(replacement, 204);
        receipt(replacement, incoming, 404); // cannot act on old inbound history
        send(endpoint("photos/" + outgoing, bob).GET().build(), 200);
        assertEquals(initialUsage + 1, photoUsage());
        receipt(bob, outgoing, 204);
        receipt(bob, outgoing, 204);
        assertEquals(initialUsage, photoUsage());
        send(get("photos/" + outgoing + "/status", replacement), 404); // receipt not inherited
        send(upload(replacement, bob, outgoing), 409); // cannot reclaim the old ID by retrying
        UUID fresh = UUID.randomUUID();
        send(upload(bob, replacement, fresh), 200);
        var denied = assertThrows(DigitalException.class,
                () -> photos.download(oldAuthorization, fresh));
        assertEquals(401, denied.getStatusCode().value());
        receipt(replacement, fresh, 204);
    }

    @Test
    void cancellingPreservesPhotoOptInAndAnExpiredBlobDoesNotPreventApproval() throws Exception {
        enablePhotos(alice, 204);
        send(post("account/transfer/challenge", alice, Map.of()), 200);
        send(endpoint("account/transfer", alice).DELETE().build(), 204);
        UUID incoming = UUID.randomUUID();
        send(upload(bob, alice, incoming), 200);
        assertEquals(1, jdbc.update("UPDATE photo_transfer SET expires_at = 0 WHERE transfer_id = ?", incoming));
        JsonNode challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        Phone replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        send(post("account/transfer/approve", alice, approval(alice, challenge, replacement.identityKey(), alice.seed())), 204);
        var badKeys = new java.util.HashMap<>(keyUpload(replacement.identity()));
        badKeys.put("signedPreKey", keyUpload(bob.identity()).get("signedPreKey"));
        send(postAnonymous("account/transfer/complete", badKeys), 400);
        send(endpoint("account/transfer", alice).DELETE().build(), 204);
        UUID fresh = UUID.randomUUID();
        send(upload(bob, alice, fresh), 200);
        receipt(alice, fresh, 204);
    }

    @Test
    void restartedTransferDoesNotAuthorizePreviouslyApprovedReplacement() throws Exception {
        JsonNode first = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        Phone replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        send(post("account/transfer/approve", alice, approval(alice, first, replacement.identityKey(), alice.seed())), 204);
        send(post("account/transfer/challenge", alice, Map.of()), 200);
        send(postAnonymous("account/transfer/complete", keyUpload(replacement.identity())), 404);
        send(get("account/status", alice), 200);
    }

    private static final String RECEIPT = "ab".repeat(32);
    private static final String APPROVE_HISTORY = "account/transfer/approve-history";
    private static final String HISTORY = "account/transfer/history";
    private static final String COMPLETE_HISTORY = "account/transfer/complete-history";
    private static final String RECEIPT_LOOKUP = "account/transfer/receipt";

    private Map<String, String> historyApproval(JsonNode challenge, Phone replacement, byte[] ciphertext)
            throws Exception {
        String id = challenge.get("transferId").asString();
        var digest = MessageDigest.getInstance("SHA-256");
        var hex = HexFormat.of();
        var receiptHash = hex.formatHex(digest.digest(hex.parseHex(RECEIPT)));
        var message = String.join("\n", "D5-ACCOUNT-TRANSFER-v2", alice.userId(), id,
                challenge.get("nonce").asString(), replacement.identityKey(), receiptHash,
                hex.formatHex(digest.digest(ciphertext)));
        return Map.of("transferId", id, "newIdentityKey", replacement.identityKey(),
                "signature", sign(alice.seed(), message.getBytes(StandardCharsets.UTF_8)),
                "ciphertext", B64.encodeToString(ciphertext), "receiptHash", receiptHash);
    }

    private JsonNode noStore(HttpRequest request) throws Exception {
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Cache-Control").orElseThrow().contains("no-store"));
        return read(response.body());
    }

    private int storedHistory(String transferId) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM account_transfer_history WHERE transfer_id = ?",
                Integer.class, transferId);
    }

    @Test
    void signedHistoryRequiresItsOwnReceiptAndOnlySuccessfulRotationPublishesProof() throws Exception {
        var replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        var challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        var archive = new byte[73];
        RANDOM.nextBytes(archive);
        var approval = historyApproval(challenge, replacement, archive);
        String id = approval.get("transferId");
        var lookup = postAnonymous(HISTORY, Map.of("identityKey", replacement.identityKey()));
        var proof = postAnonymous(RECEIPT_LOOKUP, Map.of("transferId", id));
        send(lookup, 404);
        send(postAnonymous(APPROVE_HISTORY, approval), 403);
        for (var field : Map.of("ciphertext", B64.encodeToString(new byte[73]),
                "receiptHash", "ff".repeat(32),
                "signature", approval(alice, challenge, replacement.identityKey(), alice.seed()).get("signature"))
                .entrySet()) {
            var changed = new HashMap<>(approval);
            changed.put(field.getKey(), field.getValue());
            send(post(APPROVE_HISTORY, alice, changed), 400);
        }
        send(post(APPROVE_HISTORY, alice, approval), 204);
        send(post(APPROVE_HISTORY, alice, approval), 409);
        send(postAnonymous(HISTORY, Map.of("identityKey", bob.identityKey())), 404);
        jdbc.update("UPDATE account SET suspended = TRUE WHERE uuid = ?", alice.userId());
        send(lookup, 404);
        jdbc.update("UPDATE account SET suspended = FALSE WHERE uuid = ?", alice.userId());
        var history = noStore(lookup);
        assertEquals(Set.of("transferId", "userId", "username", "ciphertext"), history.propertyNames());
        assertEquals(id, history.get("transferId").asString());
        assertEquals(alice.userId(), history.get("userId").asString());
        assertEquals(accounts.findById(alice.userId()).orElseThrow().getUsername(), history.get("username").asString());
        assertTrue(approval.get("ciphertext").equals(history.get("ciphertext").asString()));

        var upload = keyUpload(replacement.identity());
        send(postAnonymous("account/transfer/complete", upload), 404);
        for (String bad : List.of("00".repeat(32), RECEIPT.toUpperCase(), "ab")) {
            send(postAnonymous(COMPLETE_HISTORY, Map.of("upload", upload, "receipt", bad, "transferId", id)), 400);
        }
        send(postAnonymous(COMPLETE_HISTORY, Map.of("upload", upload, "receipt", RECEIPT,
                "transferId", UUID.randomUUID().toString())), 404);
        var malformed = new HashMap<>(upload);
        malformed.put("signedPreKey", keyUpload(bob.identity()).get("signedPreKey"));
        send(postAnonymous(COMPLETE_HISTORY, Map.of("upload", malformed, "receipt", RECEIPT, "transferId", id)), 400);
        send(get("account/status", alice), 200);
        send(proof, 404);
        assertEquals(1, storedHistory(id));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM account_transfer_receipt WHERE transfer_id = ?",
                Integer.class, id));

        var complete = postAnonymous(COMPLETE_HISTORY, Map.of("upload", upload, "receipt", RECEIPT, "transferId", id));
        var moved = noStore(complete);
        assertEquals(alice.userId(), moved.get("userId").asString());
        assertEquals(history.get("username"), moved.get("username"));
        assertEquals(0, storedHistory(id));
        send(lookup, 404);
        send(complete, 404);
        send(get("account/status", replacement), 200);
        send(get("account/status", alice), 400);
        var result = noStore(proof);
        assertEquals(Set.of("receipt"), result.propertyNames());
        assertTrue(RECEIPT.equals(result.get("receipt").asString()));
        jdbc.update("UPDATE account_transfer_receipt SET expires_at = 0 WHERE transfer_id = ?", id);
        send(proof, 404);
        historyStore.purgeExpired();
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM account_transfer_receipt WHERE transfer_id = ?",
                Integer.class, id));
    }

    @Test
    void legacyApprovalsCannotBeUsedAsHistoryAndRestartCancelExpiryRemoveTheArchive() throws Exception {
        var replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        var lookup = postAnonymous(HISTORY, Map.of("identityKey", replacement.identityKey()));
        var challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        send(post("account/transfer/approve", alice,
                approval(alice, challenge, replacement.identityKey(), alice.seed())), 204);
        send(lookup, 404);
        var upload = keyUpload(replacement.identity());
        send(postAnonymous(COMPLETE_HISTORY, Map.of("upload", upload, "receipt", RECEIPT,
                "transferId", challenge.get("transferId").asString())), 404);

        for (String action : List.of("restart", "cancel", "expire")) {
            var fresh = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
            var approval = historyApproval(fresh, replacement, new byte[73]);
            String id = approval.get("transferId");
            send(post(APPROVE_HISTORY, alice, approval), 204);
            assertEquals(1, storedHistory(id));
            switch (action) {
                case "restart" -> send(post("account/transfer/challenge", alice, Map.of()), 200);
                case "cancel" -> send(endpoint("account/transfer", alice).DELETE().build(), 204);
                case "expire" -> {
                    jdbc.update("UPDATE account_transfer SET expires_at = 0 WHERE transfer_id = ?", id);
                    send(lookup, 404);
                    send(postAnonymous(COMPLETE_HISTORY,
                            Map.of("upload", upload, "receipt", RECEIPT, "transferId", id)), 404);
                    historyStore.purgeExpired();
                }
            }
            assertEquals(0, storedHistory(id));
            send(lookup, 404);
            send(postAnonymous(RECEIPT_LOOKUP, Map.of("transferId", id)), 404);
        }
    }

    @Test
    void historyEnforcesCanonicalBase64DecodedBoundsAndChunkedRequestLimits() throws Exception {
        var replacement = new Phone(alice.userId(), XEdDsaTestHelper.generateCompatibleKeySet());
        var challenge = read(send(post("account/transfer/challenge", alice, Map.of()), 200));
        var small = new HashMap<>(historyApproval(challenge, replacement, new byte[73]));
        small.put("ciphertext", small.get("ciphertext").replace("=", ""));
        send(post(APPROVE_HISTORY, alice, small), 400);
        send(post(APPROVE_HISTORY, alice, historyApproval(challenge, replacement, new byte[72])), 400);
        send(post(APPROVE_HISTORY, alice, historyApproval(challenge, replacement, new byte[8_388_681])), 400);
        var large = historyApproval(challenge, replacement, new byte[8_388_680]);
        send(post(APPROVE_HISTORY, alice, large), 204);
        assertEquals(8_388_680, jdbc.queryForObject("""
                SELECT OCTET_LENGTH(ciphertext) FROM account_transfer_history WHERE transfer_id = ?
                """, Integer.class, large.get("transferId")));
        byte[] padded = (json.writeValueAsString(Map.of("identityKey", replacement.identityKey()))
                + " ".repeat(4096)).getBytes(StandardCharsets.UTF_8);
        var chunked = HttpRequest.newBuilder(postAnonymous(HISTORY, Map.of()), (name, value) -> true)
                .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(padded))).build();
        send(chunked, 413);
    }

    // --- helpers ---

    private String memberCode(Phone inviter) throws Exception {
        return codeFrom(read(send(post("account/invites", inviter, Map.of()), 200)));
    }

    private static String codeFrom(JsonNode invite) {
        assertEquals(Set.of("inviteCode", "expiresAt", "revocationSecret"), invite.propertyNames());
        assertTrue(invite.get("inviteCode").isString());
        assertTrue(invite.get("revocationSecret").isString());
        assertTrue(invite.get("expiresAt").isIntegralNumber());
        assertTrue(invite.get("expiresAt").asLong() > System.currentTimeMillis());
        String code = invite.get("inviteCode").asString();
        assertTrue(code.matches("[A-Za-z0-9_-]{43}"));
        assertFalse(code.equals(invite.get("revocationSecret").asString()));
        return code;
    }

    private Phone registerPhone(String code) throws Exception {
        byte[][] identity = XEdDsaTestHelper.generateCompatibleKeySet();
        var body = registration(code, identity);
        String id = send(postAnonymous("account/register", body), 200).replace("\"", "");
        created.add(id);
        return new Phone(id, identity);
    }

    private static Map<String, Object> registration(String code) {
        return registration(code, XEdDsaTestHelper.generateCompatibleKeySet());
    }

    private static Map<String, Object> registration(String code, byte[][] identity) {
        var body = new HashMap<>(keyUpload(identity));
        body.put("username", "t" + UUID.randomUUID().toString().substring(0, 8));
        body.put("registrationId", UUID.randomUUID().toString());
        body.put("inviteCode", code);
        return body;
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
                () -> request.method() + " " + request.uri().getPath() + (response.statusCode() == 409
                        ? " [" + read(response.body()).path("code").asString("uncoded conflict") + "]" : ""));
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
