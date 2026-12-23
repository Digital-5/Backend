package com.digital5.repository;

import com.digital5.entity.AccountTransfer;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface AccountTransferRepository extends JpaRepository<AccountTransfer, String> {
    // Project only the lock target: loading the entity here would cache pre-lock approval state.
    @Query("select t.userId from AccountTransfer t where t.newIdentityKey = :identityKey")
    Optional<String> findUserIdForCompletion(String identityKey);

    // Also serialize against the expiry sweep, which does not take account locks.
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<AccountTransfer> findOneByUserId(String userId);

    @Modifying
    @Query("delete from AccountTransfer t where t.userId = :userId")
    void discard(String userId);

    @Modifying
    @Query("delete from AccountTransfer t where t.newIdentityKey = :identityKey and t.expiresAt <= :now")
    void discardExpiredClaim(String identityKey, long now);

    boolean existsByNewIdentityKey(String newIdentityKey);
}
