package com.fedguard.coordinator.controller;

import com.fedguard.coordinator.repository.ClientRepository;
import com.fedguard.coordinator.service.SecureRoundService;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/secure/rounds/{roundId}")
public class SecureRoundController {

    public record KeyEntry(long clientId, int rank, String maskKey, String encKey) {}

    public record KeysResponse(String phase, int threshold, List<KeyEntry> keys) {}

    public record SharesRequest(Map<Long, String> messages) {}

    public record UnmaskRequest(Map<Long, String> keyShares, Map<Long, String> seedShares) {}

    public record UploadResponse(long roundId, long clientId, int updatesReceived) {}

    public record StatusResponse(String phase, String outcome, int threshold,
                                 List<Long> survivors, List<Long> dropped) {}

    private final SecureRoundService service;
    private final ClientRepository clients;

    public SecureRoundController(SecureRoundService service, ClientRepository clients) {
        this.service = service;
        this.clients = clients;
    }

    /** Body: 32-byte masking public key followed by 32-byte encryption public key. */
    @PostMapping(value = "/keys", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public ResponseEntity<Void> postKeys(@PathVariable long roundId,
            @RequestParam long clientId, @RequestBody byte[] body) {
        requireClient(clientId);
        if (body.length != 64) {
            throw new IllegalArgumentException(
                "body must be 64 bytes: masking key then encryption key");
        }
        service.postKeys(roundId, clientId,
            Arrays.copyOfRange(body, 0, 32), Arrays.copyOfRange(body, 32, 64));
        return ResponseEntity.ok().build();
    }

    @GetMapping("/keys")
    public KeysResponse keys(@PathVariable long roundId) {
        SecureRoundService.KeysView v = service.keys(roundId);
        List<KeyEntry> out = new ArrayList<>();
        for (SecureRoundService.KeyInfo k : v.keys()) {
            out.add(new KeyEntry(k.clientId(), k.rank(),
                Base64.getEncoder().encodeToString(k.maskKey()),
                Base64.getEncoder().encodeToString(k.encKey())));
        }
        return new KeysResponse(v.phase().name(), v.threshold(), out);
    }

    @PostMapping("/shares")
    public ResponseEntity<Void> postShares(@PathVariable long roundId,
            @RequestParam long clientId, @RequestBody SharesRequest req) {
        requireClient(clientId);
        service.postShares(roundId, clientId, decode(req.messages()));
        return ResponseEntity.ok().build();
    }

    @GetMapping("/shares")
    public Map<Long, String> shares(@PathVariable long roundId, @RequestParam long clientId) {
        requireClient(clientId);
        return encode(service.sharesFor(roundId, clientId));
    }

    @PostMapping(value = "/updates", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public UploadResponse upload(@PathVariable long roundId, @RequestParam long clientId,
            @RequestParam int samples, @RequestBody byte[] body) {
        requireClient(clientId);
        int count = service.upload(roundId, clientId, samples, body);
        return new UploadResponse(roundId, clientId, count);
    }

    @PostMapping("/unmask")
    public ResponseEntity<Void> unmask(@PathVariable long roundId,
            @RequestParam long clientId, @RequestBody UnmaskRequest req) {
        requireClient(clientId);
        service.postUnmask(roundId, clientId, decode(req.keyShares()), decode(req.seedShares()));
        return ResponseEntity.ok().build();
    }

    @GetMapping("/status")
    public StatusResponse status(@PathVariable long roundId) {
        SecureRoundService.Status s = service.status(roundId);
        return new StatusResponse(s.phase().name(), s.outcome(), s.threshold(),
            s.survivors(), s.dropped());
    }

    // ---------------------------------------------------------------- helpers

    private void requireClient(long clientId) {
        if (!clients.existsById(clientId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not registered");
        }
    }

    private static Map<Long, byte[]> decode(Map<Long, String> in) {
        Map<Long, byte[]> out = new TreeMap<>();
        if (in != null) {
            in.forEach((k, v) -> out.put(k, Base64.getDecoder().decode(v)));
        }
        return out;
    }

    private static Map<Long, String> encode(Map<Long, byte[]> in) {
        Map<Long, String> out = new TreeMap<>();
        in.forEach((k, v) -> out.put(k, Base64.getEncoder().encodeToString(v)));
        return out;
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<Map<String, String>> conflict(IllegalStateException e) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
            .body(Map.of("error", String.valueOf(e.getMessage())));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> badRequest(IllegalArgumentException e) {
        return ResponseEntity.badRequest()
            .body(Map.of("error", String.valueOf(e.getMessage())));
    }
}
