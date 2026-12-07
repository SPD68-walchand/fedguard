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

    /** 2^24, must match fedguard_client/fixedpoint.py */
    private static final double FIXED_SCALE = 16777216.0;

    private final ClientUpdateRepository updates;
    private final ModelStorageService models;
    private final int modelLength;
    private final boolean secure;

    public AggregationService(ClientUpdateRepository updates,
                              ModelStorageService models,
                              @Value("${fedguard.model-length}") int modelLength,
                              @Value("${fedguard.secure-aggregation:false}") boolean secure) {
        this.updates = updates;
        this.models = models;
        this.modelLength = modelLength;
        this.secure = secure;
    }

    public void aggregate(long roundId) {
        List<ClientUpdate> list = updates.findByRoundId(roundId);
        if (list.isEmpty()) {
            throw new IllegalStateException("No updates to aggregate for round " + roundId);
        }
        float[] result = secure ? aggregateMasked(list) : aggregatePlain(list);
        models.save(roundId, ByteUtil.toBytes(result));
    }

    /** Plain FedAvg: weighted average of float32 weights (same maths as fedavg_simulation.py). */
    private float[] aggregatePlain(List<ClientUpdate> list) {
        long totalSamples = list.stream().mapToLong(ClientUpdate::getSampleCount).sum();
        double[] sum = new double[modelLength];
        for (ClientUpdate u : list) {
            float[] w = ByteUtil.toFloats(read(u));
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
        return result;
    }

    /**
     * Secure aggregation: the updates are masked 64-bit integers. Java long addition wraps
     * modulo 2^64, so the pairwise masks cancel exactly in the sum. The coordinator never
     * sees any single client's real update.
     */
    private float[] aggregateMasked(List<ClientUpdate> list) {
        long[] sum = new long[modelLength];
        long totalSamples = 0;
        for (ClientUpdate u : list) {
            long[] w = ByteUtil.toLongs(read(u));
            if (w.length != modelLength) {
                throw new IllegalStateException("Update has wrong length: " + w.length);
            }
            for (int i = 0; i < modelLength; i++) {
                sum[i] += w[i];
            }
            totalSamples += u.getSampleCount();
        }
        double divisor = totalSamples * FIXED_SCALE;
        float[] result = new float[modelLength];
        for (int i = 0; i < modelLength; i++) {
            result[i] = (float) (sum[i] / divisor);
        }
        return result;
    }

    private byte[] read(ClientUpdate u) {
        try {
            return Files.readAllBytes(Path.of(u.getFilePath()));
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read update " + u.getFilePath(), e);
        }
    }
}