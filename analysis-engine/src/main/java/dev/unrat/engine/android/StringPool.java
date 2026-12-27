package dev.unrat.engine.android;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.Le;
import java.nio.charset.StandardCharsets;

/** The table of texts at the start of Android's compiled XML and resource files. */
final class StringPool {
    private final byte[] data;
    private final int start;
    private final int count;
    private final int texts;
    private final boolean utf8;

    StringPool(byte[] data, int start) throws ArchiveException {
        this.data = data;
        this.start = start;
        if (start + 28 > data.length) throw new ArchiveException("Truncated string table");
        int size = Le.i32(data, start + 8);
        texts = start + Le.i32(data, start + 20);
        utf8 = (Le.i32(data, start + 16) & 0x100) != 0;
        count = Math.max(0, Math.min(size, (data.length - start - 28) / 4));
    }

    String get(int index) {
        if (index < 0 || index >= count) return null;
        int at = texts + Le.i32(data, start + 28 + index * 4);
        if (at < start || at + 2 > data.length) return null;
        if (utf8) {
            at += (data[at] & 0x80) != 0 ? 2 : 1;
            if (at + 2 > data.length) return null;
            int length = data[at] & 0xFF;
            at++;
            if ((length & 0x80) != 0) length = (length & 0x7F) << 8 | data[at++] & 0xFF;
            return new String(data, at, Math.min(length, data.length - at), StandardCharsets.UTF_8);
        }
        int length = Le.u16(data, at);
        at += 2;
        if ((length & 0x8000) != 0 && at + 2 <= data.length) {
            length = (length & 0x7FFF) << 16 | Le.u16(data, at);
            at += 2;
        }
        return new String(data, at, (int) Math.min(length * 2L, (data.length - at) & ~1), StandardCharsets.UTF_16LE);
    }
}
