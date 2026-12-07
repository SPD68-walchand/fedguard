package com.fedguard.coordinator.service;

import com.fedguard.coordinator.dto.KeyEntry;
import com.fedguard.coordinator.dto.KeysResponse;
import com.fedguard.coordinator.model.PublicKeyRecord;
import com.fedguard.coordinator.model.Round;
import com.fedguard.coordinator.model.RoundStatus;
import com.fedguard.coordinator.repository.ClientRepository;
import com.fedguard.coordinator.repository.PublicKeyRepository;
import com.fedguard.coordinator.repository.RoundRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.Base64;
import java.util.List;

@Service
public class KeyService {

    private final RoundRepository rounds;
    private final ClientRepository clients;
    private final PublicKeyRepository keys;
    private final int minClients;

    public KeyService(RoundRepository rounds,
                      ClientRepository clients,
                      PublicKeyRepository keys,
                      @Value("${fedguard.min-clients}") int minClients) {
        this.rounds = rounds;
        this.clients = clients;
        this.keys = keys;
        this.minClients = minClients;
    }

    /** Stores one client's public key for this round. The coordinator never sees a private key. */
    @Transactional
    public void publish(Long roundId, Long clientId, byte[] body) {
        Round round = rounds.findByIdForUpdate(roundId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Round not found"));

        if (round.getStatus() != RoundStatus.OPEN && round.getStatus() != RoundStatus.COLLECTING) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Round is not accepting keys");
        }
        if (!clients.existsById(clientId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not registered");
        }
        if (body.length != 32) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Public key must be 32 bytes");
        }
        if (keys.existsByRoundIdAndClientId(roundId, clientId)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Key already submitted");
        }
        if (keys.countByRoundId(roundId) >= minClients) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Round is full");
        }
        keys.save(new PublicKeyRecord(roundId, clientId, Base64.getEncoder().encodeToString(body)));
    }

    /** Keys are only revealed once every participant has published, so the set is fixed. */
    public KeysResponse list(Long roundId) {
        if (!rounds.existsById(roundId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Round not found");
        }
        List<PublicKeyRecord> all = keys.findByRoundId(roundId);
        boolean ready = all.size() >= minClients;
        List<KeyEntry> entries = ready
                ? all.stream().map(k -> new KeyEntry(k.getClientId(), k.getPublicKey())).toList()
                : List.of();
        return new KeysResponse(ready, entries);
    }
}