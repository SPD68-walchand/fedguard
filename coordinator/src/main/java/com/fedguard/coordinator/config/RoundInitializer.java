package com.fedguard.coordinator.config;

import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.repository.RoundRepository;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class RoundInitializer implements ApplicationRunner {

    private final RoundRepository rounds;

    public RoundInitializer(RoundRepository rounds) {
        this.rounds = rounds;
    }

    /** Makes sure round 1 exists before any client connects, so clients can't race to create it. */
    @Override
    public void run(ApplicationArguments args) {
        if (rounds.count() == 0) {
            rounds.save(new Round());
        }
    }
}