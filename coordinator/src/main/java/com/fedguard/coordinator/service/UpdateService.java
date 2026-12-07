package com.fedguard.coordinator.service;

import com.fedguard.coordinator.dto.UpdateResponse;
import com.fedguard.coordinator.model.ClientUpdate;
import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.model.RoundStatus;
import com.fedguard.coordinator.repository.ClientRepository;
import com.fedguard.coordinator.repository.ClientUpdateRepository;
import com.fedguard.coordinator.repository.RoundRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import com.fedguard.coordinator.repository.PublicKeyRepository;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

@Service
public class UpdateService {

    private final RoundRepository rounds;
    private final ClientRepository clients;
    private final ClientUpdateRepository updates;
    private final AggregationService aggregation;
    private final Path storageDir;
    private final int expectedBytes;
    private final int minClients;
    private final PublicKeyRepository keys;
    private final boolean secure;

    public UpdateService(RoundRepository rounds,
                         ClientRepository clients,
                         ClientUpdateRepository updates,
                         PublicKeyRepository keys,
                         AggregationService aggregation,
                         @Value("${fedguard.storage-dir}") String storageDir,
                         @Value("${fedguard.model-length}") int modelLength,
                         @Value("${fedguard.min-clients}") int minClients,
                         @Value("${fedguard.secure-aggregation:false}") boolean secure) {
        this.rounds = rounds;
        this.clients = clients;
        this.updates = updates;
        this.keys = keys;
        this.aggregation = aggregation;
        this.storageDir = Path.of(storageDir, "updates");
        this.secure = secure;
        this.expectedBytes = modelLength * (secure ? 8 : 4);   // int64 masked, or float32 plain
        this.minClients = minClients;
    }

    @Transactional
    public UpdateResponse store(Long roundId, Long clientId, int samples, byte[] body) {
        Round round = rounds.findByIdForUpdate(roundId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Round not found"));

        if (round.getStatus() != RoundStatus.OPEN && round.getStatus() != RoundStatus.COLLECTING) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Round is not accepting updates");
        }
        if (!clients.existsById(clientId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not registered");
        }
        if (secure) {
            if (keys.countByRoundId(roundId) < minClients) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Key exchange not finished");
            }
            if (!keys.existsByRoundIdAndClientId(roundId, clientId)) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Client did not take part in the key exchange");
            }
        }
        if (samples <= 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "samples must be positive");
        }
        if (body.length != expectedBytes) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Expected " + expectedBytes + " bytes but got " + body.length);
        }
        if (updates.existsByRoundIdAndClientId(roundId, clientId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Update already submitted");
        }

        Path file = storageDir.resolve("round-" + roundId).resolve("client-" + clientId + ".bin");
        try {
            Files.createDirectories(file.getParent());
            Files.write(file, body);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not store update");
        }
        updates.save(new ClientUpdate(roundId, clientId, samples, file.toString()));

        long count = updates.countByRoundId(roundId);
        round.setStatus(RoundStatus.COLLECTING);

        if (count >= minClients) {
            round.setStatus(RoundStatus.AGGREGATING);
            aggregation.aggregate(roundId);          // writes global-round-{id}.bin
            round.setStatus(RoundStatus.CLOSED);
            rounds.save(round);
            rounds.save(new Round());                // next round starts OPEN
        } else {
            rounds.save(round);
        }
        return new UpdateResponse(roundId, clientId, count);
    }
}