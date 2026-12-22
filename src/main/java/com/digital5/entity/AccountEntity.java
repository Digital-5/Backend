package com.digital5.entity;


import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity(name="account")
@Table(name="account")
@Getter @Setter
@NoArgsConstructor
public class AccountEntity {

    @Id
    @Column( name = "uuid", nullable = false, unique = true)
    String uuid;
    @Column(name = "username", nullable = false, unique = true)
    String username;
    @Column(name = "status", nullable = false, unique = false)
    short status;
    @Column(name = "created_at", nullable = false)
    long createdAt;

    @Column(nullable = false)
    private boolean suspended;
    @Column(nullable = false)
    private boolean legacyPending;

    @Column(nullable = false, columnDefinition = "bigint default 0")
    private long bundleWindow;
    @Column(nullable = false, updatable = false, columnDefinition = "bigint default 0")
    private long identityGeneration;
    @Column(nullable = false, columnDefinition = "integer default 0")
    private int requestedBundles;
    @Column(nullable = false, columnDefinition = "integer default 0")
    private int issuedBundles;

    public AccountEntity(String uuid, String username, short status, long createdAt) {
        this.uuid = uuid;
        this.username = username;
        this.status = status;
        this.createdAt = createdAt;
    }

    @Column(nullable = false)
    private long photoGeneration;

    public void advancePhotoGeneration() {
        photoGeneration = Math.incrementExact(photoGeneration);
    }

    public void resetBundleWindow(long window) {
        if (bundleWindow != window) {
            bundleWindow = window;
            requestedBundles = 0;
            issuedBundles = 0;
        }
    }
}
