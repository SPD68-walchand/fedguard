package com.fedguard.coordinator.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "rounds")
public class Round {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private RoundStatus status = RoundStatus.OPEN;

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public Round() {}

    public Long getId() { return id; }
    public RoundStatus getStatus() { return status; }
    public void setStatus(RoundStatus status) { this.status = status; }
    public Instant getCreatedAt() { return createdAt; }
}