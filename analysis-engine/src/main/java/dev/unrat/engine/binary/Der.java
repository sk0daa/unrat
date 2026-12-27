package dev.unrat.engine.binary;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** One value of the encoding that certificates and signatures use. */
final class Der {
    final int tag;
    private final byte[] data;
    private final int start;
    private final int body;
    final int end;

    private Der(byte[] data, int start, int limit) {
        if (start + 2 > limit) throw new IndexOutOfBoundsException();
        this.data = data;
        this.start = start;
        tag = data[start] & 0xFF;
        int length = data[start + 1] & 0xFF;
        int at = start + 2;
        if (length > 0x80) {
            int bytes = length & 0x7F;
            if (bytes > 4 || at + bytes > limit) throw new IndexOutOfBoundsException();
            length = 0;
            for (int i = 0; i < bytes; i++) length = length << 8 | data[at++] & 0xFF;
        }
        body = at;
        if (length < 0 || length > limit - at) throw new IndexOutOfBoundsException();
        end = at + length;
    }

    static Der of(byte[] data) {
        return new Der(data, 0, data.length);
    }

    List<Der> children() {
        List<Der> out = new ArrayList<>();
        for (int at = body; at < end; at = out.getLast().end) out.add(new Der(data, at, end));
        return out;
    }

    Der child(int index) {
        return children().get(index);
    }

    /** The first child with a tag, or null. */
    Der tagged(int wanted) {
        for (Der c : children()) if (c.tag == wanted) return c;
        return null;
    }

    byte[] content() {
        return Arrays.copyOfRange(data, body, end);
    }

    byte[] whole() {
        return Arrays.copyOfRange(data, start, end);
    }

    /** "1.2.840..." for an object identifier. */
    String oid() {
        byte[] b = content();
        if (tag != 6 || b.length == 0) return "";
        StringBuilder s = new StringBuilder();
        long value = 0;
        boolean first = true;
        for (byte x : b) {
            value = value << 7 | x & 0x7F;
            if (x < 0) continue;
            if (first) {
                long head = Math.min(2, value / 40);
                s.append(head).append('.').append(value - head * 40);
                first = false;
            } else {
                s.append('.').append(value);
            }
            value = 0;
        }
        return s.toString();
    }
}
