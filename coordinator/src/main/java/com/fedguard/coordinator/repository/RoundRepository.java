package com.fedguard.coordinator.repository;

import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.model.RoundStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface RoundRepository extends JpaRepository<Round, Long> {
    Optional<Round> findTopByStatusNotOrderByIdDesc(RoundStatus status);
}