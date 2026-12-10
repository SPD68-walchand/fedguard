package com.fedguard.coordinator.service;

import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.model.RoundStatus;
import com.fedguard.coordinator.repository.RoundRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class DbRoundLedger implements RoundLedger {

    private final RoundRepository rounds;
    private final RoundService roundService;

    public DbRoundLedger(RoundRepository rounds, RoundService roundService) {
        this.rounds = rounds;
        this.roundService = roundService;
    }

    @Override
    @Transactional
    public long currentRoundId() {
        return roundService.currentRound().getId();
    }

    @Override
    @Transactional
    public void closeRound(long roundId) {
        rounds.findById(roundId).ifPresent(r -> {
            r.setStatus(RoundStatus.CLOSED);
            rounds.save(r);
        });
    }

    @Override
    @Transactional
    public void openNextRound() {
        rounds.save(new Round());
    }
}
