package com.fedguard.coordinator.model;

import jakarta.persistence.*;

@Entity
@Table(name = "public_keys",
        uniqueConstraints = @UniqueConstraint(columnNames = {"roundId", "clientId"}))
public class PublicKeyRecord {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long roundId;

    @Column(nullable = false)
    private Long clientId;

    @Column(nullable = false, length = 64)
    private String publicKey;     // base64 of the 32-byte X25519 public key

    protected PublicKeyRecord() {}

    public PublicKeyRecord(Long roundId, Long clientId, String publicKey) {
        this.roundId = roundId;
        this.clientId = clientId;
        this.publicKey = publicKey;
    }

    public Long getRoundId() { return roundId; }
    public Long getClientId() { return clientId; }
    public String getPublicKey() { return publicKey; }
}