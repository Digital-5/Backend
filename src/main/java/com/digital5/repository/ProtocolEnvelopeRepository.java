package com.digital5.repository;

import com.digital5.entity.ProtocolEnvelope;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface ProtocolEnvelopeRepository extends JpaRepository<ProtocolEnvelope, Long> {
    List<ProtocolEnvelope> findFirst50ByRecipientUserIdOrderById(String recipientUserId);

    @Modifying
    @Query("delete from ProtocolEnvelope e where e.id = :id and e.recipientUserId = :recipientUserId")
    int acknowledge(long id, String recipientUserId);

    boolean existsByRecipientUserId(String recipientUserId);

    @Modifying
    @Query("delete from ProtocolEnvelope e where e.recipientUserId = :recipientUserId")
    int deleteAllForRecipient(String recipientUserId);
}
