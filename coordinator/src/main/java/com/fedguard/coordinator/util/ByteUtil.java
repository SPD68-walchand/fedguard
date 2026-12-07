package com.fedguard.coordinator.util;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class ByteUtil {

    private ByteUtil() {}

    /** Reads little-endian float32 values (the format Python sends). */
    public static float[] toFloats(byte[] bytes) {
        float[] out = new float[bytes.length / 4];
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).asFloatBuffer().get(out);
        return out;
    }

    public static byte[] toBytes(float[] floats) {
        ByteBuffer buf = ByteBuffer.allocate(floats.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        buf.asFloatBuffer().put(floats);
        return buf.array();
    }
    /** Reads little-endian 64-bit integers (masked updates). */
    public static long[] toLongs(byte[] bytes) {
        long[] out = new long[bytes.length / 8];
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).asLongBuffer().get(out);
        return out;
    }
}