package com.digital5.service;

import com.digital5.data.models.ProtocolWire.Envelope;
import com.digital5.data.models.ProtocolWire.MessageType;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
import com.digital5.data.models.ProtocolWire.SenderIdentity;
import com.digital5.entity.AccountEntity;
import com.digital5.entity.ProtocolDevice;
import com.digital5.entity.ProtocolEnvelope;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.digital5.repository.ProtocolEnvelopeRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;

import static com.digital5.data.models.ProtocolWire.MAX_KEY_ID;
import static com.digital5.service.ProtocolEncoding.decode;
import static com.digital5.service.ProtocolEncoding.invalid;

@Service
@RequiredArgsConstructor
public class ProtocolMessageService {
    private final ProtocolDeviceRepository devices;
    private final ProtocolEnvelopeRepository envelopes;
    private final JsonMapper jsonMapper;
    private final AccountRepository accounts;
    private final ApplicationEventPublisher events;
    private final TransferLock transferLock;
    private final AccountAccessPolicy access;
    private final JdbcTemplate jdbc;
    private final TextReceipts receipts;
    private final PhotoQueueService photos;

    @Value("${text.queue.recipient-count:128}") private int recipientCount;
    @Value("${text.queue.recipient-bytes:4194304}") private long recipientBytes;

    public static final String IDENTITY_CHANGED = "IDENTITY_CHANGED";

    @Transactional(rollbackFor = DigitalException.class)
    public Envelope send(AccountEntity account, SendEnvelope envelope, TextRetry retry, UUID photoTransfer)
            throws DigitalException {
        if (retry != null && photoTransfer != null) throw invalid("photo retry headers");
        String senderId = account.getUuid();
        String recipientId = envelope.recipientUserId();
        // Holding both account locks makes the transfer check and the insert atomic with
        // respect to a transfer approval, which requires an empty queue under the same lock.
        lockAccounts(senderId, recipientId);
        transferLock.requireUnlocked(senderId, recipientId);
        DeliveryGrantService.requireForAdmission(jdbc, account, recipientId);
        ProtocolDevice sender = devices.findById(senderId).orElseThrow(ProtocolMessageService::deviceNotFound);
        ProtocolDevice recipient = devices.findById(recipientId).orElseThrow(ProtocolMessageService::deviceNotFound);
        ProtocolEncoding.requireRecipientIdentity(envelope.recipientIdentityKey(), recipient.getIdentityKey());
        // Keep grant/transfer and current identity checks above replay; only new mail needs queue capacity.
        String digest = null;
        if (retry != null) {
            digest = receipts.bind(account, envelope, sender.getIdentityKey(), retry);
            Envelope replay = receipts.replay(senderId, envelope, retry, digest);
            if (replay != null) return replay;
        }
        validateContent(envelope, sender.getIdentityKey());
        // A receipt hit needs no space. On a miss the recipient lock serializes admission with other writers.
        int bytes = envelope.content().length(); // Validated base64: one stored byte per character.
        if (bytes > recipientBytes || !envelopes.hasRoom(recipientId, recipientCount, recipientBytes - bytes)) {
            throw new DigitalException(HttpStatus.TOO_MANY_REQUESTS, "INBOX_FULL", "The recipient's inbox is full.");
        }
        if (photoTransfer != null) photos.admitDescriptor(account, recipientId, photoTransfer);
        Envelope saved = envelopes.save(new ProtocolEnvelope(null, account.getUuid(), envelope.recipientUserId(),
                envelope.type(), envelope.content())).toWire(account.getUsername());
        if (retry != null) receipts.save(saved, retry, digest);
        events.publishEvent(new PushNotifications.MessageQueued(envelope.recipientUserId()));
        return saved;
    }

    @Transactional
    public List<Envelope> pending(AccountEntity recipient) throws DigitalException {
        String recipientId = recipient.getUuid();
        DeliveryGrantService.lockCurrentInbox(jdbc, recipient, access);
        var pending = envelopes.findFirst50ByRecipientUserIdOrderById(recipientId);
        if (pending.isEmpty()) return List.of();
        var usernames = new HashMap<String, String>();
        accounts.findAllById(pending.stream().map(ProtocolEnvelope::getSenderUserId).distinct().toList())
                .forEach(account -> usernames.put(account.getUuid(), account.getUsername()));
        return pending.stream().map(envelope -> envelope.toWire(usernames.get(envelope.getSenderUserId()))).toList();
    }

    @Transactional
    public SenderIdentity senderIdentity(AccountEntity recipient, long id) throws DigitalException {
        DeliveryGrantService.lockCurrentInbox(jdbc, recipient, access);
        // The inbox lock serializes with ACK and recipient replacement. Read the current committed
        // sender key and envelope binding in one statement, not the identity at admission time.
        var keys = jdbc.queryForList("""
                SELECT d.identity_key FROM protocol_envelope e JOIN protocol_device d ON d.user_id = e.sender_user_id
                WHERE e.recipient_user_id = ? AND e.id = ? AND e.type = 'INITIAL'
                """, String.class, recipient.getUuid(), id);
        if (keys.isEmpty()) throw new DigitalException(HttpStatus.NOT_FOUND, "Envelope not found.");
        return new SenderIdentity(keys.getFirst());
    }

    @Transactional
    public void acknowledge(AccountEntity recipient, long id) throws DigitalException {
        String recipientId = recipient.getUuid();
        DeliveryGrantService.lockCurrentInbox(jdbc, recipient, access);
        if (envelopes.acknowledge(id, recipientId) == 0) {
            throw new DigitalException(HttpStatus.NOT_FOUND, "Envelope not found.");
        }
    }

    private void validateContent(SendEnvelope envelope, String senderIdentity) throws DigitalException {
        byte[] content = decode(envelope.content(), "content");
        JsonNode json;
        try {
            String utf8 = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(content)).toString();
            json = jsonMapper.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
                    .readTree(utf8);
        } catch (JacksonException | CharacterCodingException e) {
            throw invalid("content");
        }
        JsonNode version = json.path("v");
        if (!version.isIntegralNumber() || !version.canConvertToInt()) {
            throw invalid("content version");
        }
        switch (version.intValue()) {
            case 1 -> validateV1Content(envelope, json, senderIdentity);
            default -> throw invalid("content version");
        }
    }

    private static void validateV1Content(SendEnvelope envelope, JsonNode json, String senderIdentity)
            throws DigitalException {
        if (envelope.type() == MessageType.INITIAL) {
            if (!"initial-message".equals(json.path("type").asString(null))
                    || json.size() != (json.has("oneTimePreKeyId") ? 9 : 8)) {
                throw invalid("initial message");
            }
            byte[] identity = decode(text(json, "identityKey"), 32, -1, "identityKey");
            if (!Arrays.equals(identity, Arrays.copyOfRange(decode(senderIdentity, "sender identity"), 1, 33))) {
                throw invalid("sender identity");
            }
            decode(text(json, "ephemeralKey"), 32, -1, "ephemeralKey");
            decode(text(json, "kemCiphertext"), 1568, -1, "kemCiphertext");
            requireKeyId(json.path("signedPreKeyId"), "signedPreKeyId");
            requireKeyId(json.path("kemPreKeyId"), "kemPreKeyId");
            if (json.hasNonNull("oneTimePreKeyId")) {
                requireKeyId(json.path("oneTimePreKeyId"), "oneTimePreKeyId");
            }
            JsonNode ratchet = json.path("message");
            if (ratchet.size() != 2) {
                throw invalid("ratchet message");
            }
            validateV1Ratchet(ratchet);
        } else {
            if (!"ratchet-message".equals(json.path("type").asString(null)) || json.size() != 4) {
                throw invalid("ratchet message");
            }
            validateV1Ratchet(json);
        }
    }

    private static void validateV1Ratchet(JsonNode json) throws DigitalException {
        decode(text(json, "header"), 82, -1, "header");
        if (decode(text(json, "ciphertext"), "ciphertext").length < 28) {
            throw invalid("ciphertext length");
        }
    }

    private static String text(JsonNode json, String field) throws DigitalException {
        JsonNode value = json.path(field);
        if (!value.isString()) {
            throw invalid(field);
        }
        return value.asString();
    }

    private static void requireKeyId(JsonNode value, String field) throws DigitalException {
        if (!value.isIntegralNumber() || !value.canConvertToLong()
                || value.longValue() < 0 || value.longValue() > MAX_KEY_ID) {
            throw invalid(field);
        }
    }

    private void lockAccounts(String sender, String recipient) throws DigitalException {
        // Always lock in the same order to avoid deadlocks between two senders.
        boolean senderFirst = sender.compareTo(recipient) <= 0;
        var first = accounts.lockByUuid(senderFirst ? sender : recipient)
                .orElseThrow(ProtocolMessageService::deviceNotFound);
        var second = sender.equals(recipient) ? first : accounts.lockByUuid(senderFirst ? recipient : sender)
                .orElseThrow(ProtocolMessageService::deviceNotFound);
        access.requireUse(senderFirst ? first : second);
        if (!access.canUseApp(senderFirst ? second : first)) throw deviceNotFound();
    }

    private static DigitalException deviceNotFound() {
        return new DigitalException(HttpStatus.NOT_FOUND, "Messaging device not found.");
    }
}
