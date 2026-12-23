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
@Table(name = "private_group")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class PrivateGroupEntity {

    @Id
    @Column(name = "group_id", nullable = false, length = 64)
    private String groupId;

    @Column(name = "public_params", nullable = false)
    private byte[] publicParams;

    @Column(name = "revision", nullable = false)
    private long revision;

    @Column(name = "created_at", nullable = false)
    private long createdAt;
}
