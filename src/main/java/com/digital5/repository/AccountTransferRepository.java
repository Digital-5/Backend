package com.digital5.repository;

import com.digital5.entity.AccountTransfer;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface AccountTransferRepository extends JpaRepository<AccountTransfer, String> {
    Optional<AccountTransfer> findByNewIdentityKey(String newIdentityKey);
}
