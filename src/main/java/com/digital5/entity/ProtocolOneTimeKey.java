package com.digital5.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Table(uniqueConstraints = @UniqueConstraint(columnNames = {"user_id", "kind", "key_id"}))
@Getter
@AllArgsConstructor
@NoArgsConstructor
public class ProtocolOneTimeKey {
    public enum Kind { EC, KEM }

    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(name = "user_id", nullable = false)
    private String userId;
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Kind kind;
    @Column(name = "key_id", nullable = false)
    private long keyId;
    @Column(nullable = false, length = 2092)
    private String publicKey;
    @Column(length = 88)
    private String signature;
}
