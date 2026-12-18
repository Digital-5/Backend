package com.digital5.repository;

import com.digital5.entity.ProtocolOneTimeKey;
import com.digital5.entity.ProtocolOneTimeKey.Kind;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface ProtocolOneTimeKeyRepository extends JpaRepository<ProtocolOneTimeKey, Long> {
    Optional<ProtocolOneTimeKey> findFirstByUserIdAndKindOrderByKeyId(String userId, Kind kind);
    long countByUserIdAndKind(String userId, Kind kind);
    boolean existsByUserIdAndKindAndKeyId(String userId, Kind kind, long keyId);
    List<ProtocolOneTimeKey> findByUserIdAndKindAndKeyIdIn(String userId, Kind kind, List<Long> keyIds);
}
