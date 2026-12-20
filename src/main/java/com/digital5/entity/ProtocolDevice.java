package com.digital5.entity;

import com.digital5.data.models.ProtocolWire.*;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.DynamicUpdate;

@Entity
@DynamicUpdate
@Getter
@NoArgsConstructor
public class ProtocolDevice {
    @Id
    private String userId;
    @Column(nullable = false, length = 44)
    private String identityKey;
    private long signedKeyId;
    @Column(nullable = false, length = 44)
    private String signedKey;
    @Column(nullable = false, length = 88)
    private String signedKeySignature;
    private long kemKeyId;
    @Column(nullable = false, length = 2092)
    private String kemKey;
    @Column(nullable = false, length = 88)
    private String kemKeySignature;
    private Long consumedEcId;
    private Long consumedKemId;
    @Column(length = 512, unique = true)
    private String pushToken;
    @Column(nullable = false)
    private boolean photoEnabled;

    public ProtocolDevice(String userId, KeyUpload upload) {
        this.userId = userId;
        this.identityKey = upload.identityKey();
        updateKeys(upload);
    }

    public void updateKeys(KeyUpload upload) {
        signedKeyId = upload.signedPreKey().id();
        signedKey = upload.signedPreKey().publicKey();
        signedKeySignature = upload.signedPreKey().signature();
        kemKeyId = upload.kemPreKey().id();
        kemKey = upload.kemPreKey().publicKey();
        kemKeySignature = upload.kemPreKey().signature();
    }

    /** Replaces every key of this device with a new phone's keys and forgets per-phone state. */
    public void replace(KeyUpload upload) {
        identityKey = upload.identityKey();
        updateKeys(upload);
        consumedEcId = null;
        consumedKemId = null;
        pushToken = null;
        photoEnabled = false;
    }

    public SignedEcPreKey signedPreKey() {
        return new SignedEcPreKey(signedKeyId, signedKey, signedKeySignature);
    }

    public KemPreKey lastResortPreKey() {
        return new KemPreKey(kemKeyId, kemKey, kemKeySignature, true);
    }

    public void recordConsumption(ProtocolOneTimeKey key) {
        if (key.getKind() == ProtocolOneTimeKey.Kind.EC) {
            consumedEcId = key.getKeyId();
        } else {
            consumedKemId = key.getKeyId();
        }
    }
}
