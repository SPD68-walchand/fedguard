package com.fedguard.coordinator.crypto;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;

/** Java twin of unmask_sum in fedguard_client/crypto/masking.py. */
public final class Unmasker {

    private Unmasker() {}

    /**
     * Turns the sum of the survivors' masked updates into the sum of their real updates:
     *   minus each survivor's self-mask,
     *   plus the pairwise masks that each dropped client's partners left behind.
     *
     * @param survivors    ids whose masked update was received
     * @param dropped      ids that took part in the key exchange but never uploaded
     * @param selfSeeds    survivor id to its self-seed
     * @param droppedPrivs dropped id to its rebuilt masking private key
     * @param pubs         id to masking public key, for every participant
     */
    public static long[] unmask(long[] total, long roundId,
            Collection<Long> survivors, Collection<Long> dropped,
            Map<Long, byte[]> selfSeeds, Map<Long, byte[]> droppedPrivs,
            Map<Long, byte[]> pubs) {
        int length = total.length;
        long[] out = total.clone();

        for (long s : survivors) {
            byte[] seed = selfSeeds.get(s);
            if (seed == null) {
                throw new IllegalArgumentException("missing self-seed for " + s);
            }
            long[] m = MaskCrypto.deriveSelfMask(seed, roundId, length);
            for (int i = 0; i < length; i++) {
                out[i] -= m[i];
            }
        }

        Map<Long, byte[]> survivorPubs = new LinkedHashMap<>();
        for (long s : survivors) {
            survivorPubs.put(s, pubs.get(s));
        }
        for (long d : dropped) {
            byte[] priv = droppedPrivs.get(d);
            if (priv == null) {
                throw new IllegalArgumentException("missing private key for " + d);
            }
            long[] t = MaskCrypto.pairwiseMaskTotal(d, priv, survivorPubs, roundId, length);
            for (int i = 0; i < length; i++) {
                out[i] += t[i];
            }
        }
        return out;
    }
}
