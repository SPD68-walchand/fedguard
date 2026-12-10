package com.fedguard.coordinator.protocol;

import com.fedguard.coordinator.crypto.Shamir;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Bookkeeping for one secure-aggregation round with dropout recovery.
 *
 * It holds no keys of its own and does no unmasking: it only enforces who may
 * send what, and when. Wrong phase or a repeat is an IllegalStateException
 * (a conflict); malformed or disallowed content is an IllegalArgumentException.
 */
public final class RoundProtocol {

    public enum Phase { KEYS, SHARES, UPLOAD, UNMASK, RECOVERED, ABORTED }

    public record PublicKeys(byte[] mask, byte[] enc) {}

    public record Recovery(Map<Long, byte[]> selfSeeds, Map<Long, byte[]> droppedKeys) {}

    private static final int KEY_BYTES = 32;
    private static final int SECRET_BYTES = 32;
    private static final int MIN_SEALED_BYTES = 12 + 16;     // AES-GCM nonce + tag

    private final long roundId;
    private final int minClients;

    private Phase phase = Phase.KEYS;
    private String abortReason;

    private final TreeMap<Long, PublicKeys> keys = new TreeMap<>();
    private List<Long> participants = List.of();
    private Map<Long, Integer> rank = Map.of();
    private int threshold;

    private final Map<Long, Map<Long, byte[]>> sealed = new TreeMap<>();
    private final TreeSet<Long> uploaded = new TreeSet<>();
    private List<Long> survivors = List.of();
    private List<Long> dropped = List.of();

    private final TreeMap<Long, Map<Long, Shamir.Share>> keyShares = new TreeMap<>();
    private final TreeMap<Long, Map<Long, Shamir.Share>> seedShares = new TreeMap<>();
    private final TreeSet<Long> answered = new TreeSet<>();

    public RoundProtocol(long roundId, int minClients) {
        if (minClients < 2) {
            throw new IllegalArgumentException("minClients must be at least 2");
        }
        this.roundId = roundId;
        this.minClients = minClients;
    }

    // ---------------------------------------------------------------- phase 0

    public synchronized void postKeys(long id, byte[] mask, byte[] enc) {
        requirePhase(Phase.KEYS);
        if (mask == null || mask.length != KEY_BYTES || enc == null || enc.length != KEY_BYTES) {
            throw new IllegalArgumentException("each public key must be 32 bytes");
        }
        if (keys.containsKey(id)) {
            throw new IllegalStateException("keys already posted by client " + id);
        }
        keys.put(id, new PublicKeys(mask.clone(), enc.clone()));
    }

    /** Fixes the set of participants. Fewer than minClients is refused and leaves the phase open. */
    public synchronized void closeKeys() {
        requirePhase(Phase.KEYS);
        if (keys.size() < minClients) {
            throw new IllegalStateException(
                "need at least " + minClients + " clients, have " + keys.size());
        }
        participants = List.copyOf(keys.keySet());
        Map<Long, Integer> r = new LinkedHashMap<>();
        for (int i = 0; i < participants.size(); i++) {
            r.put(participants.get(i), i + 1);
        }
        rank = r;
        threshold = participants.size() / 2 + 1;
        phase = Phase.SHARES;
    }

    public synchronized Map<Long, PublicKeys> publicKeys() {
        requirePhase(Phase.SHARES, Phase.UPLOAD, Phase.UNMASK, Phase.RECOVERED);
        return new TreeMap<>(keys);
    }

    // ---------------------------------------------------------------- phase 1

    /** One sealed message for every other participant. The last client to post moves the round on. */
    public synchronized void postShares(long from, Map<Long, byte[]> toPeers) {
        requirePhase(Phase.SHARES);
        requireParticipant(from);
        if (sealed.containsKey(from)) {
            throw new IllegalStateException("shares already posted by client " + from);
        }
        TreeSet<Long> expected = new TreeSet<>(participants);
        expected.remove(from);
        if (!expected.equals(toPeers.keySet())) {
            throw new IllegalArgumentException(
                "must send exactly one message to every other participant");
        }
        Map<Long, byte[]> copy = new TreeMap<>();
        for (Map.Entry<Long, byte[]> e : toPeers.entrySet()) {
            byte[] blob = e.getValue();
            if (blob == null || blob.length < MIN_SEALED_BYTES) {
                throw new IllegalArgumentException("message to " + e.getKey() + " is too short");
            }
            copy.put(e.getKey(), blob.clone());
        }
        sealed.put(from, copy);
        if (sealed.size() == participants.size()) {
            phase = Phase.UPLOAD;
        }
    }

    /** The messages other clients sent to `recipient`. Hidden until everyone has sent. */
    public synchronized Map<Long, byte[]> sharesFor(long recipient) {
        requirePhase(Phase.UPLOAD, Phase.UNMASK, Phase.RECOVERED);
        requireParticipant(recipient);
        Map<Long, byte[]> out = new TreeMap<>();
        for (Map.Entry<Long, Map<Long, byte[]>> e : sealed.entrySet()) {
            byte[] blob = e.getValue().get(recipient);
            if (blob != null) {
                out.put(e.getKey(), blob.clone());
            }
        }
        return out;
    }

    // ---------------------------------------------------------------- phase 2

    public synchronized void markUploaded(long id) {
        requirePhase(Phase.UPLOAD);
        requireParticipant(id);
        if (!uploaded.add(id)) {
            throw new IllegalStateException("client " + id + " already uploaded");
        }
    }

    /** Fixes the survivors. Fewer than the threshold aborts the round. */
    public synchronized void closeUpload() {
        requirePhase(Phase.UPLOAD);
        if (uploaded.size() < threshold) {
            abort("only " + uploaded.size() + " uploads, need " + threshold);
            throw new IllegalStateException(abortReason);
        }
        survivors = List.copyOf(uploaded);
        List<Long> d = new ArrayList<>(participants);
        d.removeAll(uploaded);
        dropped = List.copyOf(d);
        phase = Phase.UNMASK;
    }

    // ---------------------------------------------------------------- phase 3

    /**
     * A survivor's answer: its share of every dropped client's masking key, and
     * its share of every survivor's self-seed (its own included). The never-both
     * rule is checked here as a safeguard; the real protection must be in the client.
     */
    public synchronized void postUnmask(long helper,
            Map<Long, byte[]> keyShareMsgs, Map<Long, byte[]> seedShareMsgs) {
        requirePhase(Phase.UNMASK);
        if (!survivors.contains(helper)) {
            throw new IllegalArgumentException("only clients that uploaded may answer");
        }
        if (answered.contains(helper)) {
            throw new IllegalStateException("client " + helper + " already answered");
        }
        for (Long owner : keyShareMsgs.keySet()) {
            if (survivors.contains(owner)) {
                throw new IllegalArgumentException(
                    "never-both rule: key share for a client that uploaded (" + owner + ")");
            }
        }
        for (Long owner : seedShareMsgs.keySet()) {
            if (dropped.contains(owner)) {
                throw new IllegalArgumentException(
                    "never-both rule: self-seed share for a dropped client (" + owner + ")");
            }
        }
        if (!new TreeSet<>(dropped).equals(keyShareMsgs.keySet())) {
            throw new IllegalArgumentException("need a key share for every dropped client");
        }
        if (!new TreeSet<>(survivors).equals(seedShareMsgs.keySet())) {
            throw new IllegalArgumentException("need a self-seed share for every client that uploaded");
        }

        Map<Long, Shamir.Share> ks = parse(helper, keyShareMsgs);
        Map<Long, Shamir.Share> ss = parse(helper, seedShareMsgs);
        ks.forEach((owner, s) -> keyShares.computeIfAbsent(owner, o -> new TreeMap<>()).put(helper, s));
        ss.forEach((owner, s) -> seedShares.computeIfAbsent(owner, o -> new TreeMap<>()).put(helper, s));
        answered.add(helper);
    }

    public synchronized boolean isReadyToRecover() {
        return phase == Phase.UNMASK && answered.size() >= threshold;
    }

    /**
     * Rebuilds the survivors' self-seeds and the dropped clients' masking keys.
     * When more than k clients answered, two different k-subsets must agree, which
     * catches a corrupted share. It cannot catch a bad share when exactly k answered.
     */
    public synchronized Recovery recover() {
        requirePhase(Phase.UNMASK);
        if (answered.size() < threshold) {
            throw new IllegalStateException(
                "need " + threshold + " answers, have " + answered.size());
        }
        List<Long> helpers = new ArrayList<>(answered);
        List<Long> first = helpers.subList(0, threshold);
        List<Long> last = helpers.subList(helpers.size() - threshold, helpers.size());

        Map<Long, byte[]> seeds = new TreeMap<>();
        Map<Long, byte[]> droppedKeys = new TreeMap<>();
        try {
            for (long s : survivors) {
                seeds.put(s, rebuild(seedShares.get(s), first, last));
            }
            for (long d : dropped) {
                droppedKeys.put(d, rebuild(keyShares.get(d), first, last));
            }
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("shares do not rebuild a consistent secret", e);
        }
        phase = Phase.RECOVERED;
        return new Recovery(seeds, droppedKeys);
    }

    // ---------------------------------------------------------------- misc

    public synchronized void abort(String reason) {
        if (phase == Phase.RECOVERED || phase == Phase.ABORTED) {
            return;
        }
        phase = Phase.ABORTED;
        abortReason = reason;
    }

    public synchronized Phase phase() { return phase; }
    public synchronized int threshold() { return threshold; }
    public synchronized String abortReason() { return abortReason; }
    public synchronized List<Long> participants() { return participants; }
    public synchronized List<Long> survivors() { return survivors; }
    public synchronized List<Long> dropped() { return dropped; }
    public synchronized int keyCount() { return keys.size(); }
    public synchronized int uploadedCount() { return uploaded.size(); }
    public synchronized int answeredCount() { return answered.size(); }
    public long roundId() { return roundId; }

    private Map<Long, Shamir.Share> parse(long helper, Map<Long, byte[]> msgs) {
        Map<Long, Shamir.Share> out = new TreeMap<>();
        for (Map.Entry<Long, byte[]> e : msgs.entrySet()) {
            Shamir.Share s = Shamir.fromBytes(e.getValue());
            if (s.x() != rank.get(helper)) {
                throw new IllegalArgumentException(
                    "share index does not match the sender's position");
            }
            out.put(e.getKey(), s);
        }
        return out;
    }

    private static byte[] rebuild(Map<Long, Shamir.Share> byHelper, List<Long> first, List<Long> last) {
        byte[] a = Shamir.combine(pick(byHelper, first), SECRET_BYTES);
        if (!first.equals(last)) {
            byte[] b = Shamir.combine(pick(byHelper, last), SECRET_BYTES);
            if (!Arrays.equals(a, b)) {
                throw new IllegalArgumentException("inconsistent shares");
            }
        }
        return a;
    }

    private static List<Shamir.Share> pick(Map<Long, Shamir.Share> byHelper, List<Long> helpers) {
        List<Shamir.Share> out = new ArrayList<>();
        for (long h : helpers) {
            out.add(byHelper.get(h));
        }
        return out;
    }

    private void requirePhase(Phase... allowed) {
        for (Phase p : allowed) {
            if (phase == p) {
                return;
            }
        }
        throw new IllegalStateException("round is in phase " + phase
            + (abortReason != null ? " (" + abortReason + ")" : ""));
    }

    private void requireParticipant(long id) {
        if (!rank.containsKey(id)) {
            throw new IllegalArgumentException("client " + id + " is not a participant");
        }
    }
}
