package com.fedguard.coordinator.service;

import com.fedguard.coordinator.model.ClientUpdate;
import com.fedguard.coordinator.repository.ClientUpdateRepository;
import com.fedguard.coordinator.util.ByteUtil;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

@Service
public class AggregationService {

    private final ClientUpdateRepository updates;
    private final ModelStorageService models;
    private final int modelLength;

    public AggregationService(ClientUpdateRepository updates,
                              ModelStorageService models,
                              @Value("${fedguard.model-length}") int modelLength) {
        this.updates = updates;
        this.models = models;
        this.modelLength = modelLength;
    }

    /** Weighted average of all updates for a round (same maths as fedavg_simulation.py). */
    public void aggregate(long roundId) {
        List<ClientUpdate> list = updates.findByRoundId(roundId);
        if (list.isEmpty()) {
            throw new IllegalStateException("No updates to aggregate for round " + roundId);
        }

        long totalSamples = list.stream().mapToLong(ClientUpdate::getSampleCount).sum();
        double[] sum = new double[modelLength];   // double avoids float rounding drift

        for (ClientUpdate u : list) {
            float[] w;
            try {
                w = ByteUtil.toFloats(Files.readAllBytes(Path.of(u.getFilePath())));
            } catch (IOException e) {
                throw new UncheckedIOException("Cannot read update " + u.getFilePath(), e);
            }
            if (w.length != modelLength) {
                throw new IllegalStateException("Update has wrong length: " + w.length);
            }
            double share = (double) u.getSampleCount() / totalSamples;
            for (int i = 0; i < modelLength; i++) {
                sum[i] += w[i] * share;
            }
        }

        float[] result = new float[modelLength];
        for (int i = 0; i < modelLength; i++) {
            result[i] = (float) sum[i];
        }
        models.save(roundId, ByteUtil.toBytes(result));
    }
}