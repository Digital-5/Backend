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
@Table(name = "private_group_member")
@IdClass(PrivateGroupMemberEntity.Key.class)
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class PrivateGroupMemberEntity {

    @Id
    @Column(name = "group_id", nullable = false, length = 64)
    private String groupId;

    @Id
    @Column(name = "uid_ciphertext", nullable = false)
    private byte[] uidCiphertext;

    @Column(name = "profile_key_ciphertext")
    private byte[] profileKeyCiphertext;

    @Column(name = "role", nullable = false, length = 16)
    private String role;

    public boolean isInvited() {
        return profileKeyCiphertext == null;
    }

    @NoArgsConstructor
    @AllArgsConstructor
    @EqualsAndHashCode
    public static class Key implements Serializable {
        private String groupId;
        private byte[] uidCiphertext;
    }
}
