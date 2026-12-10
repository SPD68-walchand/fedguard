package com.fedguard.coordinator.service;

import com.fedguard.coordinator.crypto.Unmasker;
import com.fedguard.coordinator.protocol.RoundProtocol;
import com.fedguard.coordinator.protocol.RoundProtocol.Phase;
import com.fedguard.coordinator.util.ByteUtil;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * Runs the dropout-tolerant secure aggregation protocol, one RoundProtocol per round.
 *
 * It keeps the running sum of masked uploads in memory, advances phases on events
 * and on a timer, and when recovery succeeds it unmasks the sum, saves the new
 * global model and opens the next round. A coordinator restart loses a round in
 * progress.
 */
@Service
public class SecureRoundService {

    /** 2^24, must match fedguard_client/fixedpoint.py. */
    private static final double FIXED_SCALE = 16777216.0;

    public record Timeouts(Duration keys, Duration shares, Duration upload, Duration unmask) {}

    public record KeyInfo(long clientId, int rank, byte[] maskKey, byte[] encKey) {}

    public record KeysView(Phase phase, int threshold, List<KeyInfo> keys) {}

    public record Status(Phase phase, String outcome, int threshold,
                         List<Long> survivors, List<Long> dropped) {}

    private static final class Active {
        final RoundProtocol protocol;
        Phase seen = Phase.KEYS;
        Instant phaseSince;
        long[] sum;
        final Map<Long, Integer> samples = new TreeMap<>();
        boolean finished;
        String outcome = "in progress";

        Active(RoundProtocol protocol, Instant now) {
            this.protocol = protocol;
            this.phaseSince = now;
        }
    }

    private final ModelStorageService models;
    private final RoundLedger ledger;
    private final Clock clock;
    private final int modelLength;
    private final int minClients;
    private final int expectedClients;
    private final Timeouts timeouts;
    private final Map<Long, Active> rounds = new TreeMap<>();

    @Autowired
    public SecureRoundService(ModelStorageService models, RoundLedger ledger,
            @Value("${fedguard.model-length}") int modelLength,
            @Value("${fedguard.min-clients}") int minClients,
            @Value("${fedguard.expected-clients:${fedguard.min-clients}}") int expectedClients,
            @Value("${fedguard.timeout.keys:60}") long keysSeconds,
            @Value("${fedguard.timeout.shares:60}") long sharesSeconds,
            @Value("${fedguard.timeout.upload:300}") long uploadSeconds,
            @Value("${fedguard.timeout.unmask:60}") long unmaskSeconds) {
        this(models, ledger, Clock.systemUTC(), modelLength, minClients, expectedClients,
            new Timeouts(Duration.ofSeconds(keysSeconds), Duration.ofSeconds(sharesSeconds),
                Duration.ofSeconds(uploadSeconds), Duration.ofSeconds(unmaskSeconds)));
    }

    SecureRoundService(ModelStorageService models, RoundLedger ledger, Clock clock,
            int modelLength, int minClients, int expectedClients, Timeouts timeouts) {
        this.models = models;
        this.ledger = ledger;
        this.clock = clock;
        this.modelLength = modelLength;
        this.minClients = minClients;
        this.expectedClients = expectedClients;
        this.timeouts = timeouts;
    }

    // ---------------------------------------------------------------- client calls

    public synchronized void postKeys(long roundId, long clientId, byte[] maskKey, byte[] encKey) {
        Active a = active(roundId);
        a.protocol.postKeys(clientId, maskKey, encKey);
        advance(roundId, a);
    }

    public synchronized KeysView keys(long roundId) {
        Active a = active(roundId);
        Phase p = a.protocol.phase();
        List<KeyInfo> out = new ArrayList<>();
        if (p == Phase.SHARES || p == Phase.UPLOAD || p == Phase.UNMASK || p == Phase.RECOVERED) {
            List<Long> order = a.protocol.participants();
            Map<Long, RoundProtocol.PublicKeys> keys = a.protocol.publicKeys();
            for (int i = 0; i < order.size(); i++) {
                RoundProtocol.PublicKeys k = keys.get(order.get(i));
                out.add(new KeyInfo(order.get(i), i + 1, k.mask(), k.enc()));
            }
        }
        return new KeysView(p, a.protocol.threshold(), out);
    }

    public synchronized void postShares(long roundId, long clientId, Map<Long, byte[]> toPeers) {
        Active a = active(roundId);
        a.protocol.postShares(clientId, toPeers);
        advance(roundId, a);
    }

    public synchronized Map<Long, byte[]> sharesFor(long roundId, long clientId) {
        return active(roundId).protocol.sharesFor(clientId);
    }

    /** Adds a masked update (little-endian int64 values) to the running sum. */
    public synchronized int upload(long roundId, long clientId, int samples, byte[] body) {
        Active a = active(roundId);
        if (samples <= 0) {
            throw new IllegalArgumentException("samples must be positive");
        }
        if (body.length != modelLength * 8) {
            throw new IllegalArgumentException(
                "expected " + (modelLength * 8) + " bytes but got " + body.length);
        }
        a.protocol.markUploaded(clientId);      // checks phase, participant and duplicates
        long[] w = ByteUtil.toLongs(body);
        if (a.sum == null) {
            a.sum = new long[modelLength];
        }
        for (int i = 0; i < modelLength; i++) {
            a.sum[i] += w[i];                   // wraps modulo 2^64
        }
        a.samples.put(clientId, samples);
        advance(roundId, a);
        return a.samples.size();
    }

    public synchronized void postUnmask(long roundId, long clientId,
            Map<Long, byte[]> keyShares, Map<Long, byte[]> seedShares) {
        Active a = active(roundId);
        a.protocol.postUnmask(clientId, keyShares, seedShares);
        advance(roundId, a);
    }

    public synchronized Status status(long roundId) {
        Active a = active(roundId);
        return new Status(a.protocol.phase(), a.outcome, a.protocol.threshold(),
            a.protocol.survivors(), a.protocol.dropped());
    }

    // ---------------------------------------------------------------- timer

    @Scheduled(fixedDelay = 1000)
    public synchronized void tick() {
        for (Map.Entry<Long, Active> e : new ArrayList<>(rounds.entrySet())) {
            if (!e.getValue().finished) {
                advance(e.getKey(), e.getValue());
            }
        }
    }

    // ---------------------------------------------------------------- internals

    /** Only the current database round may be run. */
    private Active active(long roundId) {
        Active a = rounds.get(roundId);
        if (a != null) {
            return a;
        }
        if (ledger.currentRoundId() != roundId) {
            throw new IllegalStateException("round " + roundId + " is not the current round");
        }
        a = new Active(new RoundProtocol(roundId, minClients), clock.instant());
        rounds.put(roundId, a);
        return a;
    }

    private void touch(Active a) {
        Phase now = a.protocol.phase();
        if (now != a.seen) {
            a.seen = now;
            a.phaseSince = clock.instant();
        }
    }

    private void advance(long roundId, Active a) {
        if (a.finished) {
            return;
        }
        touch(a);                               // reset the phase timer before measuring it
        RoundProtocol p = a.protocol;
        Duration waited = Duration.between(a.phaseSince, clock.instant());
        try {
            switch (p.phase()) {
                case KEYS -> {
                    if (p.keyCount() >= expectedClients || waited.compareTo(timeouts.keys()) > 0) {
                        p.closeKeys();          // too few clients throws, which aborts below
                    }
                }
                case SHARES -> {
                    if (waited.compareTo(timeouts.shares()) > 0) {
                        abort(roundId, a, "share exchange timed out");
                    }
                }
                case UPLOAD -> {
                    if (p.uploadedCount() == p.participants().size()
                            || waited.compareTo(timeouts.upload()) > 0) {
                        p.closeUpload();        // fewer than the threshold throws and aborts
                    }
                }
                case UNMASK -> {
                    if (p.answeredCount() == p.survivors().size()) {
                        finish(roundId, a);
                    } else if (waited.compareTo(timeouts.unmask()) > 0) {
                        if (p.isReadyToRecover()) {
                            finish(roundId, a);
                        } else {
                            abort(roundId, a, "not enough unmask answers");
                        }
                    }
                }
                default -> { }
            }
        } catch (RuntimeException e) {
            abort(roundId, a, String.valueOf(e.getMessage()));
        }
        touch(a);
    }

    private void finish(long roundId, Active a) {
        RoundProtocol p = a.protocol;
        RoundProtocol.Recovery rec = p.recover();

        Map<Long, byte[]> maskKeys = new TreeMap<>();
        p.publicKeys().forEach((id, k) -> maskKeys.put(id, k.mask()));
        long[] sum = Unmasker.unmask(a.sum, roundId, p.survivors(), p.dropped(),
            rec.selfSeeds(), rec.droppedKeys(), maskKeys);

        long samples = 0;
        for (long s : p.survivors()) {
            samples += a.samples.get(s);
        }
        double divisor = samples * FIXED_SCALE;
        float[] weights = new float[modelLength];
        for (int i = 0; i < modelLength; i++) {
            weights[i] = (float) (sum[i] / divisor);   // sum[i] is a signed long, like int64 in Python
        }
        models.save(roundId, ByteUtil.toBytes(weights));
        a.outcome = "recovered";
        close(roundId, a);
    }

    /** An aborted round carries the previous model forward so the next round can download one. */
    private void abort(long roundId, Active a, String reason) {
        if (a.finished) {
            return;
        }
        a.protocol.abort(reason);
        a.outcome = "aborted: " + reason;
        if (!models.exists(roundId) && models.exists(roundId - 1)) {
            models.save(roundId, models.load(roundId - 1));
        }
        close(roundId, a);
    }

    private void close(long roundId, Active a) {
        a.sum = null;
        ledger.closeRound(roundId);
        ledger.openNextRound();
        a.finished = true;
        rounds.keySet().removeIf(id -> id < roundId - 1);
    }
}
