package com.digital5.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.*;

@Entity(name="keys")
@Table(name="keys")
@Getter @Setter
@AllArgsConstructor @NoArgsConstructor
public class PublicKeysEntity {

    @Id
    @Column(name="uuid", unique = true, nullable = false)
    private String uuid;
    @Column(name="identity_key", nullable = false, unique = true)
    private String identityKey;
    @Column(name="prekey", nullable = false)
    private String preKey;
    @Column(name="prekey_signature", nullable = false)
    private String preKeySignature;
    @Column(name = "kemkey", nullable = false, length = 3136)
    private String kemKey;
    @Column(name="kemkey_signature", nullable = false)
    private String kemKeySignature;

}
