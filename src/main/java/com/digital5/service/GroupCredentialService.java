package com.digital5.service;

import com.digital5.crypto.groups.GroupCrypto;
import com.digital5.crypto.groups.KvacCrypto;
import com.digital5.crypto.groups.Ristretto255;
import com.digital5.data.models.GroupWire.*;
import com.digital5.entity.ProfileKeyCommitmentEntity;
import com.digital5.exception.DigitalException;
import com.digital5.repository.ProfileKeyCommitmentRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;

@Service
public class GroupCredentialService {

    private static final long MAX_PREFETCH_DAYS = 7;
    private static final long REDEMPTION_SKEW_DAYS = 1;

    private final KvacCrypto.ServerSecretParams serverSecret;
    private final KvacCrypto.ServerPublicParams serverPublic;
    private final ProfileKeyCommitmentRepository commitments;

    public GroupCredentialService(
            @Value("${digital5.groups.issuer-seed:d5-dev-group-issuer-seed-change-in-prod}") String issuerSeed,
            ProfileKeyCommitmentRepository commitments
    ) {
        this.serverSecret = KvacCrypto.ServerSecretParams.fromSeed(issuerSeed);
        this.serverPublic = KvacCrypto.deriveServerPublicParams(this.serverSecret);
        this.commitments = commitments;
    }

    public KvacCrypto.ServerSecretParams serverSecret() {
        return serverSecret;
    }

    public long currentEpochDay() {
        return Instant.now().truncatedTo(ChronoUnit.DAYS).getEpochSecond() / 86_400L;
    }

    public boolean isRedemptionDayValid(long day) {
        long today = currentEpochDay();
        return day >= today - REDEMPTION_SKEW_DAYS && day <= today + REDEMPTION_SKEW_DAYS;
    }

    public ServerPublicParamsWire publicParams() {
        Base64.Encoder enc = Base64.getEncoder();
        return new ServerPublicParamsWire(
                1,
                new IssuerPublicParamsWire(
                        enc.encodeToString(serverPublic.auth().cw().encode()),
                        enc.encodeToString(serverPublic.auth().i().encode())
                ),
                new IssuerPublicParamsWire(
                        enc.encodeToString(serverPublic.profileKey().cw().encode()),
                        enc.encodeToString(serverPublic.profileKey().i().encode())
                )
        );
    }

    public AuthCredentialResponseWire issueAuthCredential(String userId, long redemptionDay) throws DigitalException {
        long today = currentEpochDay();
        if (redemptionDay < today || redemptionDay > today + MAX_PREFETCH_DAYS) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Redemption day out of allowed range.");
        }
        try {
            GroupCrypto.uuidToBytes(userId);
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid account UUID.");
        }
        var resp = KvacCrypto.issueAuthCredential(serverSecret, userId, redemptionDay);
        Base64.Encoder enc = Base64.getEncoder();
        return new AuthCredentialResponseWire(
                resp.redemptionDay(),
                enc.encodeToString(resp.t()),
                enc.encodeToString(resp.u()),
                enc.encodeToString(resp.v()),
                enc.encodeToString(resp.proof())
        );
    }

    @Transactional(rollbackFor = DigitalException.class)
    public void commitProfileKey(String userId, CommitProfileKeyRequest req) throws DigitalException {
        byte[] commitmentBytes = decodeExact(req.commitment(), 128, "commitment");
        try {
            KvacCrypto.ProfileKeyCommitmentData.decode(commitmentBytes);
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid profile key commitment.");
        }
        String expectedVersion = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(GroupCrypto.sha256(commitmentBytes));
        if (!expectedVersion.equals(req.version())) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Profile key version does not match commitment.");
        }
        commitments.save(new ProfileKeyCommitmentEntity(
                userId, req.version(), commitmentBytes, System.currentTimeMillis()
        ));
    }

    @Transactional(readOnly = true)
    public ProfileKeyResponseWire issueProfileKeyCredential(IssueProfileKeyCredentialRequest req) throws DigitalException {
        try {
            GroupCrypto.uuidToBytes(req.userId());
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid target userId.");
        }
        ProfileKeyCommitmentEntity entity = commitments
                .findById(new ProfileKeyCommitmentEntity.Key(req.userId(), req.version()))
                .orElseThrow(() -> new DigitalException(HttpStatus.NOT_FOUND, "Profile key commitment not found."));

        KvacCrypto.ProfileKeyCommitmentData commitment;
        KvacCrypto.ProfileKeyRequestData reqData;
        try {
            commitment = KvacCrypto.ProfileKeyCommitmentData.decode(entity.getCommitment());
            ProfileKeyRequestBody b = req.request();
            reqData = new KvacCrypto.ProfileKeyRequestData(
                    decodePoint(b.publicKeyY(), "publicKeyY"),
                    decodePoint(b.d1(), "d1"), decodePoint(b.d2(), "d2"),
                    decodePoint(b.e1(), "e1"), decodePoint(b.e2(), "e2"),
                    decodePoint(b.f1(), "f1"), decodePoint(b.f2(), "f2"),
                    decodePoint(b.k1(), "k1"), decodePoint(b.k2(), "k2"),
                    decodeExact(b.proof(), 32 * 7, "proof")
            );
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid profile key credential request.");
        }

        KvacCrypto.ProfileKeyResponseData resp;
        try {
            resp = KvacCrypto.issueProfileKeyCredential(serverSecret, req.userId(), commitment, reqData);
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.FORBIDDEN, "Profile key proof verification failed.");
        }
        Base64.Encoder enc = Base64.getEncoder();
        return new ProfileKeyResponseWire(
                enc.encodeToString(resp.s1()),
                enc.encodeToString(resp.s2()),
                enc.encodeToString(resp.t()),
                enc.encodeToString(resp.u()),
                enc.encodeToString(resp.proof())
        );
    }

    static byte[] decodeExact(String b64, int len, String field) throws DigitalException {
        try {
            byte[] decoded = Base64.getDecoder().decode(b64);
            if (decoded.length != len) {
                throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid " + field + " length.");
            }
            return decoded;
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid " + field + " encoding.");
        }
    }

    static Ristretto255 decodePoint(String b64, String field) throws DigitalException {
        byte[] bytes = decodeExact(b64, 32, field);
        try {
            return Ristretto255.decode(bytes);
        } catch (IllegalArgumentException e) {
            throw new DigitalException(HttpStatus.BAD_REQUEST, "Invalid " + field + " point.");
        }
    }
}
