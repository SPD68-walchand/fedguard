package com.fedguard.coordinator.service;

/** The database side of a round, kept behind an interface so tests can fake it. */
public interface RoundLedger {

    long currentRoundId();

    void closeRound(long roundId);

    void openNextRound();
}
