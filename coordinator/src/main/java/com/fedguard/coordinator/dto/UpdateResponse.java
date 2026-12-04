package com.fedguard.coordinator.dto;

public record UpdateResponse(Long roundId, Long clientId, long updatesReceived) {}