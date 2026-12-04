package com.fedguard.coordinator.service;

import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.model.RoundStatus;
import com.fedguard.coordinator.repository.RoundRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RoundService {

    private final RoundRepository rounds;

    public RoundService(RoundRepository rounds) {
        this.rounds = rounds;
    }

    /** Returns the latest round that is not closed, creating one if needed. */
    @Transactional
    public Round currentRound() {
        return rounds.findTopByStatusNotOrderByIdDesc(RoundStatus.CLOSED)
                .orElseGet(() -> rounds.save(new Round()));
    }
}