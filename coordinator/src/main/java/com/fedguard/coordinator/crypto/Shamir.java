package com.fedguard.coordinator.crypto;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Java twin of fedguard_client/crypto/shamir.py (prime field GF(2^521 - 1)). */
public final class Shamir {

    public static final BigInteger PRIME =
        BigInteger.ONE.shiftLeft(521).subtract(BigInteger.ONE);
    public static final int X_BYTES = 2;
    public static final int Y_BYTES = 66;
    public static final int SHARE_BYTES = X_BYTES + Y_BYTES;

    public record Share(int x, BigInteger y) {}

    private Shamir() {}

    /** Same layout as Python: 2-byte big-endian index, then 66-byte big-endian value. */
    public static Share fromBytes(byte[] data) {
        if (data.length != SHARE_BYTES) {
            throw new IllegalArgumentException("bad share length");
        }
        int x = ((data[0] & 0xff) << 8) | (data[1] & 0xff);
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(data, X_BYTES, SHARE_BYTES));
        return new Share(x, y);
    }

    /**
     * Rebuilds a secret of `length` bytes from at least k shares (Lagrange at x = 0).
     * With fewer than k shares the result is a meaningless number: Shamir cannot
     * tell you that you had too few, and it cannot detect a tampered share.
     */
    public static byte[] combine(List<Share> shares, int length) {
        Set<Integer> seen = new HashSet<>();
        for (Share s : shares) {
            if (s.x() == 0) {
                throw new IllegalArgumentException("share index 0 is not allowed");
            }
            if (!seen.add(s.x())) {
                throw new IllegalArgumentException("duplicate share index");
            }
        }
        BigInteger total = BigInteger.ZERO;
        for (int i = 0; i < shares.size(); i++) {
            BigInteger xi = BigInteger.valueOf(shares.get(i).x());
            BigInteger num = BigInteger.ONE;
            BigInteger den = BigInteger.ONE;
            for (int j = 0; j < shares.size(); j++) {
                if (i != j) {
                    BigInteger xj = BigInteger.valueOf(shares.get(j).x());
                    num = num.multiply(xj.negate()).mod(PRIME);
                    den = den.multiply(xi.subtract(xj)).mod(PRIME);
                }
            }
            BigInteger term = shares.get(i).y().multiply(num)
                .multiply(den.modInverse(PRIME));
            total = total.add(term).mod(PRIME);
        }
        if (total.bitLength() > 8 * length) {
            throw new IllegalArgumentException("shares do not rebuild a valid secret");
        }
        byte[] raw = total.toByteArray();         // may carry a leading sign byte
        byte[] out = new byte[length];
        int from = Math.max(0, raw.length - length);
        int copy = raw.length - from;
        System.arraycopy(raw, from, out, length - copy, copy);
        return out;
    }
}
