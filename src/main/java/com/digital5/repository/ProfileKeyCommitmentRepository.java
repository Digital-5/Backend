package com.digital5.repository;

import com.digital5.entity.ProfileKeyCommitmentEntity;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProfileKeyCommitmentRepository
        extends JpaRepository<ProfileKeyCommitmentEntity, ProfileKeyCommitmentEntity.Key> {
}
