package com.digital5.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity
@Table(name = "account_transfer")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class AccountTransfer {
    @Id
    private String userId;
    @Column(nullable = false, unique = true, length = 36)
    private String transferId;
    @Column(nullable = false, length = 44)
    private String nonce;
    @Column(unique = true, length = 44)
    private String newIdentityKey;
    private long expiresAt;

    public boolean isActive(long nowMs) {
        return expiresAt > nowMs;
    }

    public boolean isApproved() {
        return newIdentityKey != null;
    }
}
