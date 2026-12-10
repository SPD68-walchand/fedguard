package com.fedguard.coordinator.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fedguard.coordinator.protocol.RoundProtocol.Phase;
import com.fedguard.coordinator.util.ByteUtil;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SecureRoundServiceTest {

    private static final Properties V = new Properties();

    @TempDir
    Path tmp;

    private ModelStorageService models;
    private MutableClock clock;

    static class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-01-01T00:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    static class FakeLedger implements RoundLedger {
        long current;
        final List<Long> closed = new ArrayList<>();

        FakeLedger(long current) {
            this.current = current;
        }

        @Override
        public long currentRoundId() {
            return current;
        }

        @Override
        public void closeRound(long roundId) {
            closed.add(roundId);
        }

        @Override
        public void openNextRound() {
            current++;
        }
    }

    @BeforeAll
    static void load() throws IOException {
        try (InputStream in = SecureRoundServiceTest.class
                .getResourceAsStream("/recovery-vectors.properties")) {
            if (in == null) {
                throw new IllegalStateException(
                    "run experiments/make_recovery_vectors.py first");
            }
            V.load(in);
        }
    }

    @BeforeEach
    void setUp() {
        models = new ModelStorageService(tmp.toString());
        clock = new MutableClock();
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

    private static byte[] le(long[] v) {
        ByteBuffer b = ByteBuffer.allocate(v.length * 8).order(ByteOrder.LITTLE_ENDIAN);
        b.asLongBuffer().put(v);
        return b.array();
    }

    private static Map<Long, byte[]> messagesFrom(long id, List<Long> all) {
        Map<Long, byte[]> out = new LinkedHashMap<>();
        for (long other : all) {
            if (other != id) {
                byte[] b = new byte[40];
                b[0] = (byte) id;
                b[1] = (byte) other;
                out.put(other, b);
            }
        }
        return out;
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

    private SecureRoundService service(FakeLedger ledger, int expected) {
        Duration t = Duration.ofSeconds(10);
        return new SecureRoundService(models, ledger, clock, 32, 3, expected,
            new SecureRoundService.Timeouts(t, t, t, t));
    }

    private void keysOnly(SecureRoundService s, List<Long> who) {
        for (long id : who) {
            s.postKeys(round(), id, hex("pub." + id), hex("pub." + id));
        }
    }

    private void keysAndShares(SecureRoundService s) {
        List<Long> all = ids("ids");
        keysOnly(s, all);
        for (long id : all) {
            s.postShares(round(), id, messagesFrom(id, all));
        }
    }

    private void toUnmask(SecureRoundService s) {
        keysAndShares(s);
        for (long id : ids("survivors")) {
            s.upload(round(), id, 100 + (int) id, le(longs("masked." + id)));
        }
        clock.advance(Duration.ofSeconds(11));
        s.tick();
    }

    private void answer(SecureRoundService s, long helper) {
        s.postUnmask(round(), helper, keySharesFor(helper), seedSharesFor(helper));
    }

    private byte[] previousModel() {
        byte[] prev = new byte[128];
        Arrays.fill(prev, (byte) 7);
        models.save(round() - 1, prev);
        return prev;
    }

    private static boolean aborted(SecureRoundService.Status st) {
        return st.phase() == Phase.ABORTED && st.outcome().startsWith("aborted");
    }

    // ---------------------------------------------------------------- tests

    @Test
    void roundWithOneDropoutIsRecoveredAndSavedAsTheNewModel() {
        FakeLedger ledger = new FakeLedger(round());
        SecureRoundService s = service(ledger, 5);
        keysAndShares(s);
        assertEquals(Phase.UPLOAD, s.status(round()).phase());

        for (long id : ids("survivors")) {
            s.upload(round(), id, 100 + (int) id, le(longs("masked." + id)));
        }
        clock.advance(Duration.ofSeconds(11));
        s.tick();
        assertEquals(Phase.UNMASK, s.status(round()).phase());
        assertEquals(List.of(30L), s.status(round()).dropped());

        answer(s, 10L);
        answer(s, 20L);
        answer(s, 40L);
        assertEquals(Phase.UNMASK, s.status(round()).phase());   // 3 of 4 answered
        clock.advance(Duration.ofSeconds(11));
        s.tick();

        SecureRoundService.Status st = s.status(round());
        assertEquals(Phase.RECOVERED, st.phase());
        assertEquals("recovered", st.outcome());

        float[] got = ByteUtil.toFloats(models.load(round()));
        long[] expected = longs("expected");
        double divisor = (110 + 120 + 140 + 150) * 16777216.0;
        assertEquals(32, got.length);
        for (int i = 0; i < got.length; i++) {
            assertEquals((float) (expected[i] / divisor), got[i]);
        }
        assertEquals(List.of(round()), ledger.closed);
        assertEquals(round() + 1, ledger.current);
    }

    @Test
    void finishesAtOnceWhenEverySurvivorAnswers() {
        FakeLedger ledger = new FakeLedger(round());
        SecureRoundService s = service(ledger, 5);
        toUnmask(s);
        for (long h : ids("survivors")) {
            answer(s, h);
        }
        assertEquals(Phase.RECOVERED, s.status(round()).phase());
        assertTrue(models.exists(round()));
    }

    @Test
    void keysCloseAsSoonAsTheExpectedClientsArrive() {
        SecureRoundService s = service(new FakeLedger(round()), 5);
        keysOnly(s, ids("ids").subList(0, 4));
        assertEquals(Phase.KEYS, s.status(round()).phase());
        keysOnly(s, ids("ids").subList(4, 5));
        assertEquals(Phase.SHARES, s.status(round()).phase());
    }

    @Test
    void tooFewKeysAtTheDeadlineAbortAndCarryTheModelForward() {
        byte[] prev = previousModel();
        FakeLedger ledger = new FakeLedger(round());
        SecureRoundService s = service(ledger, 5);
        keysOnly(s, ids("ids").subList(0, 2));
        clock.advance(Duration.ofSeconds(11));
        s.tick();

        assertTrue(aborted(s.status(round())));
        assertArrayEquals(prev, models.load(round()));
        assertEquals(List.of(round()), ledger.closed);
        assertEquals(round() + 1, ledger.current);
    }

    @Test
    void missingSharesAbortTheRound() {
        FakeLedger ledger = new FakeLedger(round());
        SecureRoundService s = service(ledger, 5);
        List<Long> all = ids("ids");
        keysOnly(s, all);
        for (long id : all.subList(0, 4)) {
            s.postShares(round(), id, messagesFrom(id, all));
        }
        clock.advance(Duration.ofSeconds(11));
        s.tick();
        assertTrue(aborted(s.status(round())));
    }

    @Test
    void tooFewUploadsAbortTheRoundAndCarryTheModelForward() {
        byte[] prev = previousModel();
        FakeLedger ledger = new FakeLedger(round());
        SecureRoundService s = service(ledger, 5);
        keysAndShares(s);
        for (long id : List.of(10L, 20L)) {
            s.upload(round(), id, 100 + (int) id, le(longs("masked." + id)));
        }
        clock.advance(Duration.ofSeconds(11));
        s.tick();

        assertTrue(aborted(s.status(round())));
        assertArrayEquals(prev, models.load(round()));
        assertEquals(round() + 1, ledger.current);
    }

    @Test
    void tooFewUnmaskAnswersAbortTheRound() {
        FakeLedger ledger = new FakeLedger(round());
        SecureRoundService s = service(ledger, 5);
        toUnmask(s);
        answer(s, 10L);
        answer(s, 20L);
        clock.advance(Duration.ofSeconds(11));
        s.tick();
        assertTrue(aborted(s.status(round())));
        assertEquals(List.of(round()), ledger.closed);
    }

    @Test
    void anUploadOfTheWrongSizeIsRejected() {
        SecureRoundService s = service(new FakeLedger(round()), 5);
        keysAndShares(s);
        assertThrows(IllegalArgumentException.class,
            () -> s.upload(round(), 10L, 110, new byte[100]));
    }

    @Test
    void aRoundThatIsNotTheCurrentOneIsRefused() {
        SecureRoundService s = service(new FakeLedger(round()), 5);
        assertThrows(IllegalStateException.class,
            () -> s.postKeys(round() + 5, 10L, hex("pub.10"), hex("pub.10")));
    }

    @Test
    void anAbortedRoundRefusesFurtherMessages() {
        SecureRoundService s = service(new FakeLedger(round()), 5);
        keysOnly(s, ids("ids").subList(0, 2));
        clock.advance(Duration.ofSeconds(11));
        s.tick();
        assertThrows(IllegalStateException.class,
            () -> s.postKeys(round(), 40L, hex("pub.40"), hex("pub.40")));
    }
}
