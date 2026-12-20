package com.digital5.repository;

import com.digital5.entity.ProtocolDevice;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

public interface ProtocolDeviceRepository extends JpaRepository<ProtocolDevice, String> {
    @Modifying
    @Transactional
    @Query("update ProtocolDevice d set d.pushToken = :token where d.userId = :userId")
    int registerPushToken(String userId, String token);

    @Modifying
    @Transactional
    @Query("update ProtocolDevice d set d.pushToken = null where d.userId = :userId and d.pushToken = :token")
    void clearPushToken(String userId, String token);
}
