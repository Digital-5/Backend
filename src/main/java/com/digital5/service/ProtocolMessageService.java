package com.digital5.service;

import com.digital5.data.models.ProtocolWire.Envelope;
import com.digital5.data.models.ProtocolWire.MessageType;
import com.digital5.data.models.ProtocolWire.SendEnvelope;
import com.digital5.entity.AccountEntity;
import com.digital5.entity.ProtocolDevice;
import com.digital5.entity.ProtocolEnvelope;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.digital5.repository.ProtocolEnvelopeRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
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

    @Transactional
    public Envelope send(AccountEntity account, SendEnvelope envelope) throws DigitalException {
        ProtocolDevice sender = devices.findById(account.getUuid()).orElseThrow(ProtocolMessageService::deviceNotFound);
        if (!devices.existsById(envelope.recipientUserId())) {
            throw deviceNotFound();
        }
        validateContent(envelope, sender.getIdentityKey());
        Envelope saved = envelopes.save(new ProtocolEnvelope(null, account.getUuid(), envelope.recipientUserId(),
                envelope.type(), envelope.content())).toWire(account.getUsername());
        events.publishEvent(new PushNotifications.MessageQueued(envelope.recipientUserId()));
        return saved;
    }

    @Transactional(readOnly = true)
    public List<Envelope> pending(String recipientId) {
        var pending = envelopes.findFirst50ByRecipientUserIdOrderById(recipientId);
        if (pending.isEmpty()) return List.of();
        var usernames = new HashMap<String, String>();
        accounts.findAllById(pending.stream().map(ProtocolEnvelope::getSenderUserId).distinct().toList())
                .forEach(account -> usernames.put(account.getUuid(), account.getUsername()));
        return pending.stream().map(envelope -> envelope.toWire(usernames.get(envelope.getSenderUserId()))).toList();
    }

    @Transactional
    public void acknowledge(String recipientId, long id) throws DigitalException {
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

    private static DigitalException deviceNotFound() {
        return new DigitalException(HttpStatus.NOT_FOUND, "Messaging device not found.");
    }
}
