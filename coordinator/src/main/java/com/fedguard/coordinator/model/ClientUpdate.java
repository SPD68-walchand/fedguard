package com.fedguard.coordinator.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "client_updates",
        uniqueConstraints = @UniqueConstraint(columnNames = {"roundId", "clientId"}))
public class ClientUpdate {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long roundId;

    @Column(nullable = false)
    private Long clientId;

    @Column(nullable = false)
    private int sampleCount;

    @Column(nullable = false)
    private String filePath;

    @Column(nullable = false)
    private Instant receivedAt = Instant.now();

    protected ClientUpdate() {}

    public ClientUpdate(Long roundId, Long clientId, int sampleCount, String filePath) {
        this.roundId = roundId;
        this.clientId = clientId;
        this.sampleCount = sampleCount;
        this.filePath = filePath;
    }

    public Long getId() { return id; }
    public Long getRoundId() { return roundId; }
    public Long getClientId() { return clientId; }
    public int getSampleCount() { return sampleCount; }
    public String getFilePath() { return filePath; }
    public Instant getReceivedAt() { return receivedAt; }
}