package com.fedguard.coordinator.controller;

import com.fedguard.coordinator.dto.RoundResponse;
import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.service.RoundService;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/rounds")
public class RoundController {

    private final RoundService roundService;

    public RoundController(RoundService roundService) {
        this.roundService = roundService;
    }

    @GetMapping("/current")
    public RoundResponse current() {
        Round r = roundService.currentRound();
        return new RoundResponse(r.getId(), r.getStatus().name());
    }
}