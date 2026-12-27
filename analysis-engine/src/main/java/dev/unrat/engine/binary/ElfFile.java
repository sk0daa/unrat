package dev.unrat.engine.binary;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.Le;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Reads the structure of a native library for Android or Linux. */
public final class ElfFile {
    private record Segment(int type, int flags, long offset, long address, long size) {}

    private static final int MAX_NAMES = 200_000;

    public final ByteSource source;
    public final long size;
    public final boolean wide;
    public final int machine;
    public final boolean library;
    public String name;
    public final List<String> libraries = new ArrayList<>();
    public final List<String> imports = new ArrayList<>();
    public final List<String> exports = new ArrayList<>();
    public final List<String> problems = new ArrayList<>();
    private final List<Segment> segments = new ArrayList<>();

    public ElfFile(ByteSource source) throws IOException {
        this.source = source;
        size = source.size();
        byte[] h = source.read(0, (int) Math.min(size, 64));
        if (h.length < 52 || h[0] != 0x7F || h[1] != 'E') throw new ArchiveException("Not a native library");
        if (h[5] != 1) throw new ArchiveException("The library is for a big-endian processor, which is not supported");
        wide = h[4] == 2;
        library = Le.u16(h, 16) == 3;
        machine = Le.u16(h, 18);
        try {
            long table = wide ? Le.i64(h, 32) : Le.u32(h, 28);
            int step = Le.u16(h, wide ? 54 : 42);
            int count = Le.u16(h, wide ? 56 : 44);
            if (step < 32) throw new ArchiveException("The library header is damaged");
            byte[] rows = source.read(table, Math.min(count, 256) * step);
            for (int i = 0; i + step <= rows.length; i += step) {
                segments.add(wide ? new Segment(Le.i32(rows, i), Le.i32(rows, i + 4), Le.i64(rows, i + 8), Le.i64(rows, i + 16), Le.i64(rows, i + 32))
                        : new Segment(Le.i32(rows, i), Le.i32(rows, i + 24), Le.u32(rows, i + 4), Le.u32(rows, i + 8), Le.u32(rows, i + 16)));
            }
            dynamic();
        } catch (IOException | IndexOutOfBoundsException ex) {
            problems.add("The table of functions could not be read in full");
        }
    }

    private long place(long address) {
        for (Segment s : segments) if (s.type == 1 && address >= s.address && address < s.address + s.size) return s.offset + address - s.address;
        return -1;
    }

    private void dynamic() throws IOException {
        Segment d = segments.stream().filter(s -> s.type == 2).findFirst().orElse(null);
        if (d == null) return;
        byte[] b = source.read(d.offset, (int) Math.min(d.size, 1 << 16));
        int step = wide ? 16 : 8;
        long texts = 0;
        long textSize = 0;
        long symbols = 0;
        long hash = 0;
        long modern = 0;
        List<Long> needed = new ArrayList<>();
        long own = -1;
        for (int i = 0; i + step <= b.length; i += step) {
            long tag = wide ? Le.i64(b, i) : Le.i32(b, i);
            long value = wide ? Le.i64(b, i + 8) : Le.u32(b, i + 4);
            if (tag == 0) break;
            if (tag == 1) needed.add(value);
            if (tag == 4) hash = value;
            if (tag == 5) texts = value;
            if (tag == 6) symbols = value;
            if (tag == 10) textSize = value;
            if (tag == 14) own = value;
            if (tag == 0x6ffffef5L) modern = value;
        }
        long at = place(texts);
        if (at < 0 || textSize <= 0) return;
        byte[] pool = source.read(at, (int) Math.min(textSize, Math.min(size - at, 256L << 20)));
        for (long n : needed) libraries.add(text(pool, n));
        if (own >= 0) name = text(pool, own);
        long rows = place(symbols);
        if (rows < 0) return;
        int width = wide ? 24 : 16;
        long count = hash != 0 && place(hash) >= 0 ? Le.u32(source.read(place(hash) + 4, 4), 0)
                : modern != 0 && place(modern) >= 0 ? modernCount(place(modern)) : texts > symbols ? (texts - symbols) / width : 0;
        count = Math.min(count, Math.min(MAX_NAMES * 4L, (size - rows) / width));
        byte[] s = source.read(rows, (int) (count * width));
        for (int i = width; i + width <= s.length; i += width) {
            int info = s[i + (wide ? 4 : 12)] & 0xF;
            int section = Le.u16(s, i + (wide ? 6 : 14));
            String symbol = text(pool, Le.u32(s, i));
            if (symbol.isEmpty()) continue;
            if (section == 0 && imports.size() < MAX_NAMES) imports.add(symbol);
            else if (section != 0 && info == 2 && exports.size() < MAX_NAMES) exports.add(symbol);
        }
    }

    /** The newer hash table does not say how many symbols there are, so the end of its last chain has to be found. */
    private long modernCount(long at) throws IOException {
        byte[] h = source.read(at, 16);
        long buckets = Le.u32(h, 0);
        long first = Le.u32(h, 4);
        long start = at + 16 + Le.u32(h, 8) * (wide ? 8 : 4);
        if (buckets > 1 << 22) return 0;
        byte[] b = source.read(start, (int) buckets * 4);
        long last = 0;
        for (int i = 0; i < b.length; i += 4) last = Math.max(last, Le.u32(b, i));
        if (last < first) return first;
        long chain = start + buckets * 4 + (last - first) * 4;
        for (int i = 0; i < 1 << 20; i++) {
            if ((Le.i32(source.read(chain + i * 4L, 4), 0) & 1) != 0) return last + i + 1;
        }
        return last;
    }

    private static String text(byte[] pool, long at) {
        if (at < 0 || at >= pool.length) return "";
        int n = (int) at;
        while (n < pool.length && pool[n] != 0 && n - at < 2000) n++;
        return ArchiveReader.printable(new String(pool, (int) at, n - (int) at, StandardCharsets.UTF_8));
    }

    /** True when some part may be changed and run at the same time, which unpacking code needs. */
    public boolean selfModifying() {
        return segments.stream().anyMatch(s -> s.type == 1 && (s.flags & 3) == 3);
    }

    public String architecture() {
        return switch (machine) {
            case 3 -> "x86 (32-bit)";
            case 62 -> "x64";
            case 40 -> "ARM (32-bit)";
            case 183 -> "ARM64";
            default -> "machine " + machine;
        };
    }
}
