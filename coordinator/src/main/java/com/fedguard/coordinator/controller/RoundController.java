package com.fedguard.coordinator.controller;

import com.fedguard.coordinator.dto.RoundResponse;
import com.fedguard.coordinator.dto.UpdateResponse;
import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.service.RoundService;
import com.fedguard.coordinator.service.UpdateService;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/rounds")
public class RoundController {

    private final RoundService roundService;
    private final UpdateService updateService;

    public RoundController(RoundService roundService, UpdateService updateService) {
        this.roundService = roundService;
        this.updateService = updateService;
    }

    @GetMapping("/current")
    public RoundResponse current() {
        Round r = roundService.currentRound();
        return new RoundResponse(r.getId(), r.getStatus().name());
    }

    @PostMapping(value = "/{roundId}/updates", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public UpdateResponse upload(@PathVariable Long roundId,
                                 @RequestParam Long clientId,
                                 @RequestParam int samples,
                                 @RequestBody byte[] body) {
        return updateService.store(roundId, clientId, samples, body);
    }
}