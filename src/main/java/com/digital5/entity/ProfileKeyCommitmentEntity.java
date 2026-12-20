package com.digital5.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;

@Entity
@Table(name = "profile_key_commitment")
@IdClass(ProfileKeyCommitmentEntity.Key.class)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class ProfileKeyCommitmentEntity {

    @Id
    @Column(name = "user_id", nullable = false)
    private String userId;

    @Id
    @Column(name = "version", nullable = false, length = 64)
    private String version;

    @Column(name = "commitment", nullable = false)
    private byte[] commitment;

    @Column(name = "created_at", nullable = false)
    private long createdAt;

    @NoArgsConstructor
    @AllArgsConstructor
    @EqualsAndHashCode
    public static class Key implements Serializable {
        private String userId;
        private String version;
    }
}
