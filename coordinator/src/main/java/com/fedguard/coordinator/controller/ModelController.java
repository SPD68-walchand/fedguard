package com.fedguard.coordinator.controller;

import com.fedguard.coordinator.repository.RoundRepository;
import com.fedguard.coordinator.service.ModelStorageService;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/rounds")
public class ModelController {

    private final ModelStorageService models;
    private final RoundRepository rounds;

    public ModelController(ModelStorageService models, RoundRepository rounds) {
        this.models = models;
        this.rounds = rounds;
    }

    /** Returns the model that clients should START training from in this round. */
    @GetMapping(value = "/{roundId}/model", produces = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public byte[] model(@PathVariable long roundId) {
        if (!rounds.existsById(roundId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Round not found");
        }
        long source = roundId - 1;   // round N starts from the model made at the end of round N-1
        if (!models.exists(source)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Model not available");
        }
        return models.load(source);
    }
}