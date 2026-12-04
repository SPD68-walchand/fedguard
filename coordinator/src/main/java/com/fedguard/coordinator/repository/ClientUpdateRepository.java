package com.fedguard.coordinator.repository;

import com.fedguard.coordinator.model.ClientUpdate;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface ClientUpdateRepository extends JpaRepository<ClientUpdate, Long> {
    boolean existsByRoundIdAndClientId(Long roundId, Long clientId);
    List<ClientUpdate> findByRoundId(Long roundId);
    long countByRoundId(Long roundId);
}