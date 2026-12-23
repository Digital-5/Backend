package com.digital5.repository;

import com.digital5.entity.PrivateGroupMemberEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface PrivateGroupMemberRepository
        extends JpaRepository<PrivateGroupMemberEntity, PrivateGroupMemberEntity.Key> {

    List<PrivateGroupMemberEntity> findByGroupId(String groupId);

    long countByGroupId(String groupId);
}
