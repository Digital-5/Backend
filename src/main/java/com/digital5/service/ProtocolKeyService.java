package com.digital5.service;

import com.digital5.crypto.exception.SignatureVerificationException;
import com.digital5.crypto.xeddsa.XEdDsaVerifier;
import com.digital5.data.models.ProtocolWire.*;
import com.digital5.entity.AccountEntity;
import com.digital5.entity.ProtocolDevice;
import com.digital5.entity.ProtocolOneTimeKey;
import com.digital5.entity.ProtocolOneTimeKey.Kind;
import com.digital5.entity.PublicKeysEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.AccountRepository;
import com.digital5.repository.KeysRepository;
import com.digital5.repository.ProtocolDeviceRepository;
import com.digital5.repository.ProtocolOneTimeKeyRepository;
import jakarta.validation.Validator;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static com.digital5.data.models.ProtocolWire.DEVICE_ID;
import static com.digital5.service.ProtocolEncoding.decode;
import static com.digital5.service.ProtocolEncoding.invalid;

@Service
@RequiredArgsConstructor
@Transactional(rollbackFor = DigitalException.class)
public class ProtocolKeyService {
    private static final int REQUESTER_LIMIT = 30;
    private static final int TARGET_LIMIT = 60;
    private static final long WINDOW_MS = 60_000;

    private final AccountRepository accounts;
    private final KeysRepository authKeys;
    private final ProtocolDeviceRepository devices;
    private final ProtocolOneTimeKeyRepository oneTimes;
    private final XEdDsaVerifier verifier;
    private final Validator validator;
    private final TransferLock transferLock;
    private final AccountAccessPolicy access;
    private final JdbcTemplate jdbc;

    public void register(String userId, KeyUpload upload) throws DigitalException {
        if (!validator.validate(upload).isEmpty()) {
            throw invalid("key upload");
        }
        byte[] identity = verifyUpload(upload);
        // Keep the existing JWT identity lookup compatible with both registration formats.
        authKeys.save(authKey(userId, identity, upload));
        ProtocolDevice device = devices.save(new ProtocolDevice(userId, upload));
        addOneTimes(device, identity, upload.oneTimePreKeys(), upload.oneTimeKemPreKeys());
    }

    /**
     * Moves an account to a new phone: the identity key used for JWTs and prekey bundles is
     * replaced and every old prekey is discarded. The caller must hold the account lock and
     * have checked that the old phone approved exactly {@code upload.identityKey()}.
     */
    public void replaceIdentity(String userId, KeyUpload upload) throws DigitalException {
        if (!validator.validate(upload).isEmpty()) {
            throw invalid("key upload");
        }
        byte[] identity = verifyUpload(upload);
        PublicKeysEntity current = authKeys.findById(userId).orElseThrow(ProtocolKeyService::notFound);
        String identityHex = HexFormat.of().formatHex(identity);
        if (current.getIdentityKey().equalsIgnoreCase(identityHex)) {
            throw new DigitalException(HttpStatus.CONFLICT, "The new identity key equals the current one.");
        }
        if (authKeys.existsByIdentityKeyIgnoreCase(identityHex)) {
            throw new DigitalException(HttpStatus.CONFLICT, "Identity key already registered.");
        }
        PublicKeysEntity replacement = authKey(userId, identity, upload);
        current.setIdentityKey(replacement.getIdentityKey());
        current.setPreKey(replacement.getPreKey());
        current.setPreKeySignature(replacement.getPreKeySignature());
        current.setKemKey(replacement.getKemKey());
        current.setKemKeySignature(replacement.getKemKeySignature());

        oneTimes.deleteAllForUser(userId);
        ProtocolDevice device = devices.findById(userId).orElse(null);
        if (device == null) {
            device = devices.save(new ProtocolDevice(userId, upload));
        } else {
            device.replace(upload);
        }
        addOneTimes(device, identity, upload.oneTimePreKeys(), upload.oneTimeKemPreKeys());
    }

    private static PublicKeysEntity authKey(String userId, byte[] identity, KeyUpload upload)
            throws DigitalException {
        HexFormat hex = HexFormat.of();
        return new PublicKeysEntity(userId, hex.formatHex(identity),
                hex.formatHex(decode(upload.signedPreKey().publicKey(), "signedPreKey"), 1, 33),
                hex.formatHex(decode(upload.signedPreKey().signature(), "signature")),
                hex.formatHex(decode(upload.kemPreKey().publicKey(), "kemPreKey"), 1, 1569),
                hex.formatHex(decode(upload.kemPreKey().signature(), "signature")));
    }

    public void upload(String userId, KeyUpload upload) throws DigitalException {
        lockAccount(userId);
        byte[] identity = identity(upload.identityKey());
        PublicKeysEntity authKey = authKeys.findById(userId).orElseThrow(ProtocolKeyService::notFound);
        if (!HexFormat.of().formatHex(identity).equalsIgnoreCase(authKey.getIdentityKey())) {
            throw new DigitalException(HttpStatus.CONFLICT, "Cannot replace the account identity key.");
        }
        verifyUpload(upload);
        ProtocolDevice device = devices.findById(userId).orElse(null);
        if (device == null) {
            device = devices.save(new ProtocolDevice(userId, upload));
        } else {
            requireRotation(device, upload);
            device.updateKeys(upload);
        }
        addOneTimes(device, identity, upload.oneTimePreKeys(), upload.oneTimeKemPreKeys());
    }

    public void addOneTimes(String userId, OneTimeUpload upload) throws DigitalException {
        lockAccount(userId);
        ProtocolDevice device = findDevice(userId);
        addOneTimes(device, identity(device.getIdentityKey()), upload.oneTimePreKeys(), upload.oneTimeKemPreKeys());
    }

    public Counts count(String userId) throws DigitalException {
        lockAccount(userId);
        findDevice(userId);
        return new Counts(oneTimes.countByUserIdAndKind(userId, Kind.EC),
                oneTimes.countByUserIdAndKind(userId, Kind.KEM));
    }

    public Bundle bundle(AccountEntity actor, String targetId, int deviceId) throws DigitalException {
        String requesterId = actor.getUuid();
        if (deviceId != DEVICE_ID) {
            throw notFound();
        }
        // Serialize operations for the target across instances; order both locks to avoid deadlocks.
        boolean requesterFirst = requesterId.compareTo(targetId) <= 0;
        AccountEntity first = lockParticipant(requesterFirst ? requesterId : targetId);
        AccountEntity second = requesterId.equals(targetId) ? first
                : lockParticipant(requesterFirst ? targetId : requesterId);
        AccountEntity requester = requesterFirst ? first : second;
        AccountEntity target = requesterFirst ? second : first;
        access.requireUse(requester);
        if (!access.canUseApp(target)) throw notFound();
        transferLock.requireUnlocked(requesterId, targetId);
        DeliveryGrantService.requireForAdmission(jdbc, actor, targetId);
        ProtocolDevice device = findDevice(targetId);

        long window = System.currentTimeMillis() / WINDOW_MS;
        requester.resetBundleWindow(window);
        target.resetBundleWindow(window);
        if (requester.getRequestedBundles() >= REQUESTER_LIMIT || target.getIssuedBundles() >= TARGET_LIMIT) {
            throw new DigitalException(HttpStatus.TOO_MANY_REQUESTS, "Prekey bundle rate limit exceeded.");
        }
        requester.setRequestedBundles(requester.getRequestedBundles() + 1);
        target.setIssuedBundles(target.getIssuedBundles() + 1);

        ProtocolOneTimeKey ec = consume(device, Kind.EC);
        ProtocolOneTimeKey kem = consume(device, Kind.KEM);
        return new Bundle(device.getIdentityKey(), device.signedPreKey(),
                kem == null ? device.lastResortPreKey()
                        : new KemPreKey(kem.getKeyId(), kem.getPublicKey(), kem.getSignature(), false),
                ec == null ? null : new EcPreKey(ec.getKeyId(), ec.getPublicKey()));
    }

    private ProtocolOneTimeKey consume(ProtocolDevice device, Kind kind) {
        ProtocolOneTimeKey key = oneTimes.findFirstByUserIdAndKindOrderByKeyId(device.getUserId(), kind).orElse(null);
        if (key != null) {
            device.recordConsumption(key);
            oneTimes.delete(key);
        }
        return key;
    }

    private void requireRotation(ProtocolDevice device, KeyUpload upload) throws DigitalException {
        SignedEcPreKey signed = upload.signedPreKey();
        KemPreKey kem = upload.kemPreKey();
        if (signed.id() < device.getSignedKeyId()
                || (signed.id() == device.getSignedKeyId() && !signed.publicKey().equals(device.getSignedKey()))
                || kem.id() < device.getKemKeyId()
                || (kem.id() == device.getKemKeyId() && !kem.publicKey().equals(device.getKemKey()))
                || (kem.id() != device.getKemKeyId()
                    && ((device.getConsumedKemId() != null && kem.id() <= device.getConsumedKemId())
                        || oneTimes.existsByUserIdAndKindAndKeyId(device.getUserId(), Kind.KEM, kem.id())))) {
            throw new DigitalException(HttpStatus.CONFLICT, "Prekey rotation must use a fresh key ID.");
        }
    }

    private void addOneTimes(ProtocolDevice device, byte[] identity, List<EcPreKey> ecKeys,
                             List<SignedKemPreKey> kemKeys) throws DigitalException {
        List<ProtocolOneTimeKey> ec = new ArrayList<>();
        List<ProtocolOneTimeKey> kem = new ArrayList<>();
        String userId = device.getUserId();
        if (ecKeys != null) {
            for (EcPreKey key : ecKeys) {
                decode(key.publicKey(), 33, 5, "oneTimePreKey.publicKey");
                ec.add(new ProtocolOneTimeKey(null, userId, Kind.EC, key.id(), key.publicKey(), null));
            }
        }
        if (kemKeys != null) {
            for (SignedKemPreKey key : kemKeys) {
                byte[] encoded = decode(key.publicKey(), 1569, 10, "oneTimeKemPreKey.publicKey");
                verify(identity, encoded, key.signature());
                kem.add(new ProtocolOneTimeKey(null, userId, Kind.KEM, key.id(), key.publicKey(), key.signature()));
            }
        }
        append(device, Kind.EC, ec);
        append(device, Kind.KEM, kem);
    }

    private void append(ProtocolDevice device, Kind kind, List<ProtocolOneTimeKey> keys) throws DigitalException {
        if (keys.isEmpty()) {
            return;
        }
        Map<Long, ProtocolOneTimeKey> existing = new HashMap<>();
        List<Long> ids = keys.stream().map(ProtocolOneTimeKey::getKeyId).toList();
        for (ProtocolOneTimeKey key : oneTimes.findByUserIdAndKindAndKeyIdIn(device.getUserId(), kind, ids)) {
            existing.put(key.getKeyId(), key);
        }
        Long consumed = kind == Kind.EC ? device.getConsumedEcId() : device.getConsumedKemId();
        HashSet<Long> seen = new HashSet<>();
        for (ProtocolOneTimeKey key : keys) {
            long id = key.getKeyId();
            if (!seen.add(id) || (consumed != null && id <= consumed)
                    || (kind == Kind.KEM && id == device.getKemKeyId())) {
                throw new DigitalException(HttpStatus.CONFLICT, "One-time prekey ID was already used.");
            }
            ProtocolOneTimeKey previous = existing.get(id);
            if (previous == null) {
                // A previous last-resort ID must not become a one-time ID.
                if (kind == Kind.KEM && id < device.getKemKeyId()) {
                    throw new DigitalException(HttpStatus.CONFLICT, "One-time KEM ID must be newer than the last-resort ID.");
                }
                oneTimes.save(key);
            } else if (!previous.getPublicKey().equals(key.getPublicKey())
                    || !Objects.equals(previous.getSignature(), key.getSignature())) {
                throw new DigitalException(HttpStatus.CONFLICT, "One-time prekey ID already exists.");
            }
        }
    }

    private byte[] verifyUpload(KeyUpload upload) throws DigitalException {
        byte[] identity = identity(upload.identityKey());
        if (!Boolean.TRUE.equals(upload.kemPreKey().lastResort())) {
            throw invalid("last-resort KEM flag");
        }
        verify(identity, decode(upload.signedPreKey().publicKey(), 33, 5, "signedPreKey.publicKey"),
                upload.signedPreKey().signature());
        verify(identity, decode(upload.kemPreKey().publicKey(), 1569, 10, "kemPreKey.publicKey"),
                upload.kemPreKey().signature());
        return identity;
    }

    private void verify(byte[] identity, byte[] publicKey, String signature) throws DigitalException {
        byte[] sig = decode(signature, 64, -1, "prekey signature");
        try {
            if (!verifier.verify(identity, publicKey, sig)) {
                throw invalid("prekey signature");
            }
        } catch (SignatureVerificationException e) {
            throw new DigitalException(HttpStatus.INTERNAL_SERVER_ERROR, "Prekey verification unavailable.");
        }
    }

    private static byte[] identity(String encoded) throws DigitalException {
        byte[] key = decode(encoded, 33, 5, "identityKey");
        return java.util.Arrays.copyOfRange(key, 1, key.length);
    }

    private AccountEntity lockParticipant(String userId) throws DigitalException {
        return accounts.lockByUuid(userId).orElseThrow(ProtocolKeyService::notFound);
    }

    private void lockAccount(String userId) throws DigitalException {
        access.requireUse(lockParticipant(userId));
    }

    private ProtocolDevice findDevice(String userId) throws DigitalException {
        return devices.findById(userId).orElseThrow(ProtocolKeyService::notFound);
    }

    private static DigitalException notFound() {
        return new DigitalException(HttpStatus.NOT_FOUND, "Prekey device not found.");
    }
}
