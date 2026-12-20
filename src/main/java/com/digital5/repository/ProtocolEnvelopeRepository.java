package com.digital5.repository;

import com.digital5.entity.ProtocolEnvelope;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.List;

public interface ProtocolEnvelopeRepository extends JpaRepository<ProtocolEnvelope, Long> {
    List<ProtocolEnvelope> findFirst50ByRecipientUserIdOrderById(String recipientUserId);

    @Query(value = """
            SELECT count(*) < :countLimit AND coalesce(sum(octet_length(content)), 0) <= :remainingBytes
            FROM protocol_envelope WHERE recipient_user_id = :recipientId
            """, nativeQuery = true)
    boolean hasRoom(String recipientId, int countLimit, long remainingBytes);

    @Modifying
    @Query("delete from ProtocolEnvelope e where e.id = :id and e.recipientUserId = :recipientUserId")
    int acknowledge(long id, String recipientUserId);

    boolean existsByRecipientUserId(String recipientUserId);

    @Modifying
    @Query("delete from ProtocolEnvelope e where e.recipientUserId = :recipientUserId")
    int deleteAllForRecipient(String recipientUserId);
}
