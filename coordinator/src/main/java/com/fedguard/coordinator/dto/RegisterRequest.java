package com.fedguard.coordinator.dto;

import jakarta.validation.constraints.NotBlank;

public record RegisterRequest(@NotBlank String name) {}