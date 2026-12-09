package com.fedguard.coordinator.crypto;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Java twin of fedguard_client/crypto/masking.py. It must produce exactly the
 * same bytes as the Python client, or dropout recovery would give garbage.
 */
public final class MaskCrypto {

    private static final String PAIR_INFO = "fedguard-mask-round-";
    private static final String SELF_INFO = "fedguard-self-mask-round-";

    private MaskCrypto() {}

    /** X25519 Diffie-Hellman. Keys and the result use the RFC 7748 byte order. */
    public static byte[] x25519(byte[] privateKey, byte[] peerPublic) {
        try {
            KeyFactory kf = KeyFactory.getInstance("XDH");
            PrivateKey priv = kf.generatePrivate(
                new XECPrivateKeySpec(NamedParameterSpec.X25519, privateKey.clone()));

            byte[] u = peerPublic.clone();
            u[31] &= 0x7f;                       // RFC 7748: ignore the top bit
            for (int i = 0, j = u.length - 1; i < j; i++, j--) {
                byte t = u[i];
                u[i] = u[j];
                u[j] = t;                        // little-endian -> big-endian
            }
            PublicKey pub = kf.generatePublic(
                new XECPublicKeySpec(NamedParameterSpec.X25519, new BigInteger(1, u)));

            KeyAgreement ka = KeyAgreement.getInstance("XDH");
            ka.init(priv);
            ka.doPhase(pub, true);
            return ka.generateSecret();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 failed", e);
        }
    }

    /** HKDF-SHA256 with no salt (so 32 zero bytes), producing 32 bytes. */
    static byte[] hkdfSha256(byte[] ikm, byte[] info) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(new byte[32], "HmacSHA256"));
            byte[] prk = mac.doFinal(ikm);
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            mac.update(info);
            mac.update((byte) 1);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HKDF failed", e);
        }
    }

    /** ChaCha20 keystream (counter 0, zero nonce) read as little-endian longs. */
    static long[] expand(byte[] secret, String info, int length) {
        try {
            byte[] key = hkdfSha256(secret, info.getBytes(StandardCharsets.US_ASCII));
            Cipher c = Cipher.getInstance("ChaCha20");
            c.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(key, "ChaCha20"),
                new ChaCha20ParameterSpec(new byte[12], 0));
            byte[] stream = c.doFinal(new byte[8 * length]);
            long[] out = new long[length];
            ByteBuffer.wrap(stream).order(ByteOrder.LITTLE_ENDIAN)
                .asLongBuffer().get(out);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ChaCha20 failed", e);
        }
    }

    public static long[] deriveMask(byte[] secret, long roundId, int length) {
        return expand(secret, PAIR_INFO + roundId, length);
    }

    public static long[] deriveSelfMask(byte[] seed, long roundId, int length) {
        return expand(seed, SELF_INFO + roundId, length);
    }

    /** What client myId adds for its pairwise masks: + for higher ids, - for lower ids. */
    public static long[] pairwiseMaskTotal(long myId, byte[] myPrivate,
            Map<Long, byte[]> peerKeys, long roundId, int length) {
        long[] total = new long[length];
        for (Map.Entry<Long, byte[]> e : peerKeys.entrySet()) {
            long peerId = e.getKey();
            if (peerId == myId) {
                continue;
            }
            long[] mask = deriveMask(x25519(myPrivate, e.getValue()), roundId, length);
            if (myId < peerId) {
                for (int i = 0; i < length; i++) {
                    total[i] += mask[i];         // long arithmetic wraps mod 2^64
                }
            } else {
                for (int i = 0; i < length; i++) {
                    total[i] -= mask[i];
                }
            }
        }
        return total;
    }
}
