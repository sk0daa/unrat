package dev.unrat.engine.archive;

/** Little-endian reads. */
public final class Le {
    private Le() {}

    public static int u16(byte[] b, int i) {
        return b[i] & 0xFF | (b[i + 1] & 0xFF) << 8;
    }

    public static int i32(byte[] b, int i) {
        return u16(b, i) | u16(b, i + 2) << 16;
    }

    public static long i64(byte[] b, int i) {
        return i32(b, i) & 0xFFFFFFFFL | (long) i32(b, i + 4) << 32;
    }

    public static long u32(byte[] b, int i) {
        return i32(b, i) & 0xFFFFFFFFL;
    }
}
