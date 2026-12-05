package com.fedguard.coordinator.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

@Service
public class ModelStorageService {

    private final Path modelDir;

    public ModelStorageService(@Value("${fedguard.storage-dir}") String storageDir) {
        this.modelDir = Path.of(storageDir, "models");
    }

    public Path pathFor(long roundNumber) {
        return modelDir.resolve("global-round-" + roundNumber + ".bin");
    }

    public boolean exists(long roundNumber) {
        return Files.exists(pathFor(roundNumber));
    }

    public byte[] load(long roundNumber) {
        try {
            return Files.readAllBytes(pathFor(roundNumber));
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read model for round " + roundNumber, e);
        }
    }

    /** Writes to a temp file first, so a crash never leaves a half-written model. */
    public void save(long roundNumber, byte[] bytes) {
        try {
            Files.createDirectories(modelDir);
            Path target = pathFor(roundNumber);
            Path tmp = target.resolveSibling(target.getFileName() + ".tmp");
            Files.write(tmp, bytes);
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot save model for round " + roundNumber, e);
        }
    }
}