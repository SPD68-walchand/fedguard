package com.fedguard.coordinator.controller;

import com.fedguard.coordinator.dto.RegisterRequest;
import com.fedguard.coordinator.dto.RegisterResponse;
import com.fedguard.coordinator.model.Client;
import com.fedguard.coordinator.repository.ClientRepository;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/clients")
public class ClientController {

    private final ClientRepository clients;

    public ClientController(ClientRepository clients) {
        this.clients = clients;
    }

    @PostMapping("/register")
    public RegisterResponse register(@Valid @RequestBody RegisterRequest req) {
        // Registering the same name twice returns the same client.
        Client client = clients.findByName(req.name())
                .orElseGet(() -> clients.save(new Client(req.name())));
        return new RegisterResponse(client.getId(), client.getName());
    }
}