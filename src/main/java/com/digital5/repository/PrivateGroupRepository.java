package com.digital5.repository;

import com.digital5.entity.PrivateGroupEntity;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface PrivateGroupRepository extends JpaRepository<PrivateGroupEntity, String> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT g FROM PrivateGroupEntity g WHERE g.groupId = :groupId")
    Optional<PrivateGroupEntity> findByIdForUpdate(@Param("groupId") String groupId);
}
