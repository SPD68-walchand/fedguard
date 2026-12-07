package com.fedguard.coordinator.repository;

import com.fedguard.coordinator.model.PublicKeyRecord;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface PublicKeyRepository extends JpaRepository<PublicKeyRecord, Long> {
    List<PublicKeyRecord> findByRoundId(Long roundId);
    boolean existsByRoundIdAndClientId(Long roundId, Long clientId);
    long countByRoundId(Long roundId);
}