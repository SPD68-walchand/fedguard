package com.fedguard.coordinator.protocol;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fedguard.coordinator.crypto.Unmasker;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class RoundProtocolTest {

    private static final Properties V = new Properties();

    @BeforeAll
    static void load() throws IOException {
        try (InputStream in = RoundProtocolTest.class
                .getResourceAsStream("/recovery-vectors.properties")) {
            if (in == null) {
                throw new IllegalStateException(
                    "run experiments/make_recovery_vectors.py first");
            }
            V.load(in);
        }
    }

    // ---------------------------------------------------------------- helpers

    private static byte[] hex(String key) {
        return HexFormat.of().parseHex(V.getProperty(key));
    }

    private static long[] longs(String key) {
        String[] parts = V.getProperty(key).split(",");
        long[] out = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            out[i] = Long.parseUnsignedLong(parts[i]);
        }
        return out;
    }

    private static List<Long> ids(String key) {
        List<Long> out = new ArrayList<>();
        for (String p : V.getProperty(key).split(",")) {
            out.add(Long.parseLong(p));
        }
        return out;
    }

    private static long round() {
        return Long.parseLong(V.getProperty("round"));
    }

    private static Map<Long, byte[]> pubs() {
        Map<Long, byte[]> out = new LinkedHashMap<>();
        for (long id : ids("ids")) {
            out.put(id, hex("pub." + id));
        }
        return out;
    }

    private static long[] summedUploads() {
        long[] total = new long[Integer.parseInt(V.getProperty("length"))];
        for (long s : ids("survivors")) {
            long[] m = longs("masked." + s);
            for (int i = 0; i < total.length; i++) {
                total[i] += m[i];
            }
        }
        return total;
    }

    private static byte[] key(long id) {
        byte[] b = new byte[32];
        Arrays.fill(b, (byte) id);
        return b;
    }

    private static byte[] blob(long from, long to) {
        byte[] b = new byte[40];
        b[0] = (byte) from;
        b[1] = (byte) to;
        return b;
    }

    private static Map<Long, byte[]> messagesFrom(long id, List<Long> all) {
        Map<Long, byte[]> out = new LinkedHashMap<>();
        for (long other : all) {
            if (other != id) {
                out.put(other, blob(id, other));
            }
        }
        return out;
    }

    private static RoundProtocol withKeys(int minClients, long... clientIds) {
        RoundProtocol p = new RoundProtocol(1L, minClients);
        for (long id : clientIds) {
            p.postKeys(id, key(id), key(id));
        }
        return p;
    }

    private static RoundProtocol toUploadPhase() {
        List<Long> all = ids("ids");
        RoundProtocol p = new RoundProtocol(round(), 3);
        for (long id : all) {
            p.postKeys(id, hex("pub." + id), hex("pub." + id));
        }
        p.closeKeys();
        for (long id : all) {
            p.postShares(id, messagesFrom(id, all));
        }
        return p;
    }

    private static RoundProtocol toUnmaskPhase() {
        RoundProtocol p = toUploadPhase();
        for (long s : ids("survivors")) {
            p.markUploaded(s);
        }
        p.closeUpload();
        return p;
    }

    private static Map<Long, byte[]> keySharesFor(long helper) {
        Map<Long, byte[]> out = new LinkedHashMap<>();
        for (long d : ids("dropped")) {
            out.put(d, hex("keyshare." + d + "." + helper));
        }
        return out;
    }

    private static Map<Long, byte[]> seedSharesFor(long helper) {
        Map<Long, byte[]> out = new LinkedHashMap<>();
        for (long s : ids("survivors")) {
            out.put(s, hex("seedshare." + s + "." + helper));
        }
        return out;
    }

    private static void answer(RoundProtocol p, long helper) {
        p.postUnmask(helper, keySharesFor(helper), seedSharesFor(helper));
    }

    // ---------------------------------------------------------------- recovery

    @Test
    void fullDropoutScenarioMatchesPython() {
        RoundProtocol p = toUnmaskPhase();
        assertEquals(RoundProtocol.Phase.UNMASK, p.phase());
        assertEquals(List.of(30L), p.dropped());
        assertEquals(3, p.threshold());

        answer(p, 10L);
        answer(p, 20L);
        assertFalse(p.isReadyToRecover());
        answer(p, 40L);
        assertTrue(p.isReadyToRecover());

        RoundProtocol.Recovery r = p.recover();
        long[] out = Unmasker.unmask(summedUploads(), round(), p.survivors(), p.dropped(),
            r.selfSeeds(), r.droppedKeys(), pubs());
        assertArrayEquals(longs("expected"), out);
        assertEquals(RoundProtocol.Phase.RECOVERED, p.phase());
    }

    @Test
    void fourAnswersAreCrossCheckedAndStillRecover() {
        RoundProtocol p = toUnmaskPhase();
        for (long h : ids("survivors")) {
            answer(p, h);
        }
        RoundProtocol.Recovery r = p.recover();
        long[] out = Unmasker.unmask(summedUploads(), round(), p.survivors(), p.dropped(),
            r.selfSeeds(), r.droppedKeys(), pubs());
        assertArrayEquals(longs("expected"), out);
    }

    @Test
    void aCorruptedShareIsDetectedWhenMoreThanKAnswer() {
        RoundProtocol p = toUnmaskPhase();
        answer(p, 10L);
        answer(p, 20L);
        answer(p, 40L);
        byte[] bad = hex("keyshare.30.50").clone();
        bad[bad.length - 1] ^= 1;
        Map<Long, byte[]> keyShares = new LinkedHashMap<>();
        keyShares.put(30L, bad);
        p.postUnmask(50L, keyShares, seedSharesFor(50L));
        assertThrows(IllegalStateException.class, p::recover);
        assertEquals(RoundProtocol.Phase.UNMASK, p.phase());
    }

    @Test
    void recoveryNeedsAtLeastKAnswers() {
        RoundProtocol p = toUnmaskPhase();
        answer(p, 10L);
        answer(p, 20L);
        assertThrows(IllegalStateException.class, p::recover);
    }

    // ---------------------------------------------------------------- answers

    @Test
    void neverBothKeyShareForASurvivorIsRefused() {
        RoundProtocol p = toUnmaskPhase();
        Map<Long, byte[]> keyShares = keySharesFor(10L);
        keyShares.put(20L, hex("seedshare.20.10"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> p.postUnmask(10L, keyShares, seedSharesFor(10L)));
        assertTrue(e.getMessage().contains("never-both"));
    }

    @Test
    void neverBothSeedShareForADroppedClientIsRefused() {
        RoundProtocol p = toUnmaskPhase();
        Map<Long, byte[]> seedShares = seedSharesFor(10L);
        seedShares.put(30L, hex("keyshare.30.10"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> p.postUnmask(10L, keySharesFor(10L), seedShares));
        assertTrue(e.getMessage().contains("never-both"));
    }

    @Test
    void aDroppedClientCannotAnswer() {
        RoundProtocol p = toUnmaskPhase();
        assertThrows(IllegalArgumentException.class,
            () -> p.postUnmask(30L, keySharesFor(10L), seedSharesFor(10L)));
    }

    @Test
    void aClientCannotAnswerTwice() {
        RoundProtocol p = toUnmaskPhase();
        answer(p, 10L);
        assertThrows(IllegalStateException.class, () -> answer(p, 10L));
    }

    @Test
    void aShareFromTheWrongPositionIsRefused() {
        RoundProtocol p = toUnmaskPhase();
        assertThrows(IllegalArgumentException.class,
            () -> p.postUnmask(20L, keySharesFor(10L), seedSharesFor(10L)));
    }

    @Test
    void anIncompleteAnswerIsRefused() {
        RoundProtocol p = toUnmaskPhase();
        Map<Long, byte[]> seeds = seedSharesFor(10L);
        seeds.remove(50L);
        assertThrows(IllegalArgumentException.class,
            () -> p.postUnmask(10L, keySharesFor(10L), seeds));
    }

    // ---------------------------------------------------------------- phases

    @Test
    void uploadsAreRefusedBeforeAllSharesArrive() {
        RoundProtocol p = withKeys(3, 10, 20, 30);
        p.closeKeys();
        assertThrows(IllegalStateException.class, () -> p.markUploaded(10L));
    }

    @Test
    void keysAreRefusedAfterTheSetIsClosed() {
        RoundProtocol p = withKeys(3, 10, 20, 30);
        p.closeKeys();
        assertThrows(IllegalStateException.class, () -> p.postKeys(40L, key(40), key(40)));
    }

    @Test
    void tooFewClientsCannotCloseTheKeyPhase() {
        RoundProtocol p = withKeys(3, 10, 20);
        assertThrows(IllegalStateException.class, p::closeKeys);
        assertEquals(RoundProtocol.Phase.KEYS, p.phase());
    }

    @Test
    void tooFewUploadsAbortTheRound() {
        RoundProtocol p = toUploadPhase();
        p.markUploaded(10L);
        p.markUploaded(20L);
        assertThrows(IllegalStateException.class, p::closeUpload);
        assertEquals(RoundProtocol.Phase.ABORTED, p.phase());
    }

    @Test
    void thresholdIsMoreThanHalf() {
        int[] sizes = {3, 4, 5, 6};
        int[] expected = {2, 3, 3, 4};
        for (int i = 0; i < sizes.length; i++) {
            long[] clientIds = new long[sizes[i]];
            for (int j = 0; j < clientIds.length; j++) {
                clientIds[j] = j + 1;
            }
            RoundProtocol p = withKeys(2, clientIds);
            p.closeKeys();
            assertEquals(expected[i], p.threshold(), "n = " + sizes[i]);
        }
    }

    // ---------------------------------------------------------------- relay

    @Test
    void sharesForReturnsOnlyMessagesAddressedToTheRecipient() {
        RoundProtocol p = toUploadPhase();
        Map<Long, byte[]> got = p.sharesFor(30L);
        assertEquals(Set.of(10L, 20L, 40L, 50L), got.keySet());
        for (Map.Entry<Long, byte[]> e : got.entrySet()) {
            assertEquals((byte) 30, e.getValue()[1]);
            assertEquals((byte) e.getKey().longValue(), e.getValue()[0]);
        }
    }

    @Test
    void sharesAreHiddenUntilEveryoneHasSent() {
        RoundProtocol p = withKeys(3, 10, 20, 30);
        p.closeKeys();
        p.postShares(10L, messagesFrom(10L, List.of(10L, 20L, 30L)));
        assertThrows(IllegalStateException.class, () -> p.sharesFor(20L));
    }

    @Test
    void publicKeysAreHiddenWhileTheKeyPhaseIsOpen() {
        RoundProtocol p = withKeys(3, 10, 20);
        assertThrows(IllegalStateException.class, p::publicKeys);
    }

    // ---------------------------------------------------------------- input checks

    @Test
    void badKeyLengthIsRejected() {
        RoundProtocol p = new RoundProtocol(1L, 3);
        assertThrows(IllegalArgumentException.class,
            () -> p.postKeys(10L, new byte[31], key(10)));
    }

    @Test
    void sharesMustGoToEveryOtherParticipant() {
        RoundProtocol p = withKeys(3, 10, 20, 30);
        p.closeKeys();
        Map<Long, byte[]> missing = messagesFrom(10L, List.of(10L, 20L, 30L));
        missing.remove(30L);
        assertThrows(IllegalArgumentException.class, () -> p.postShares(10L, missing));
        Map<Long, byte[]> toSelf = messagesFrom(10L, List.of(10L, 20L, 30L));
        toSelf.put(10L, blob(10, 10));
        assertThrows(IllegalArgumentException.class, () -> p.postShares(10L, toSelf));
    }
}
