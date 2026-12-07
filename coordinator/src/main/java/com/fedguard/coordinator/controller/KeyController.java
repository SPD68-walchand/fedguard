package com.fedguard.coordinator.controller;

import com.fedguard.coordinator.dto.KeysResponse;
import com.fedguard.coordinator.service.KeyService;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/rounds")
public class KeyController {

    private final KeyService keyService;

    public KeyController(KeyService keyService) {
        this.keyService = keyService;
    }

    @PostMapping(value = "/{roundId}/keys", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public ResponseEntity<Void> publish(@PathVariable Long roundId,
                                        @RequestParam Long clientId,
                                        @RequestBody byte[] body) {
        keyService.publish(roundId, clientId, body);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/{roundId}/keys")
    public KeysResponse list(@PathVariable Long roundId) {
        return keyService.list(roundId);
    }
}