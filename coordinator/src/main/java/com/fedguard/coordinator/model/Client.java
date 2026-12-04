package com.fedguard.coordinator.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "clients")
public class Client {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String name;

    @Column(nullable = false)
    private Instant registeredAt = Instant.now();

    protected Client() {}

    public Client(String name) {
        this.name = name;
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public Instant getRegisteredAt() { return registeredAt; }
}