package com.digital5.repository;

import com.digital5.entity.AccountTransfer;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface AccountTransferRepository extends JpaRepository<AccountTransfer, String> {
    // Project only the lock target: loading the entity here would cache pre-lock approval state.
    @Query("select t.userId from AccountTransfer t where t.newIdentityKey = :identityKey")
    Optional<String> findUserIdForCompletion(String identityKey);

    Optional<AccountTransfer> findByNewIdentityKey(String newIdentityKey);
}
