package com.fedguard.coordinator.dto;

import java.util.List;

public record KeysResponse(boolean ready, List<KeyEntry> keys) {}