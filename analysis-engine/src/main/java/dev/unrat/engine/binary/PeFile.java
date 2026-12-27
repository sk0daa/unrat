package dev.unrat.engine.binary;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.FileKind;
import dev.unrat.engine.archive.Le;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Reads the structure of a Windows program or library. */
public final class PeFile {
    public record Section(String name, long address, long virtualSize, long offset, long size, int flags, double entropy) {
        @com.fasterxml.jackson.annotation.JsonProperty
        public boolean executable() {
            return (flags & 0x20000000) != 0;
        }

        public boolean writable() {
            return (flags & 0x80000000) != 0;
        }
    }

    /** {@code slot} is where the loader puts the address of the function, relative to the image. */
    public record Import(String library, String name, long slot, boolean delayed) {}

    public record Export(String name, long address) {}

    public record Embedded(String type, String name, long offset, long size) {}

    /** Data that the program carries behind its last section. */
    public record Range(long offset, long size) {}

    private static final int MAX_NAMES = 60_000;

    public final ByteSource source;
    public final long size;
    public final int machine;
    public final boolean wide;
    public final boolean library;
    public final int subsystem;
    public final long base;
    public final long entry;
    public final long checksumAt;
    public final long certificateEntryAt;
    public final List<Section> sections = new ArrayList<>();
    public final List<Import> imports = new ArrayList<>();
    public final List<Export> exports = new ArrayList<>();
    public final List<Embedded> resources = new ArrayList<>();
    public final Map<String, String> version = new LinkedHashMap<>();
    public String manifest;
    public Range certificate;
    public Range overlay;
    public final Range clr;
    public final Range functions;
    public final boolean earlyCode;
    public final List<String> problems = new ArrayList<>();
    private final Range[] directories = new Range[16];

    public PeFile(ByteSource source) throws IOException {
        this.source = source;
        size = source.size();
        byte[] dos = source.read(0, (int) Math.min(size, 64));
        if (dos.length < 64 || dos[0] != 'M' || dos[1] != 'Z') throw new ArchiveException("Not a Windows program");
        long at = Le.u32(dos, 60);
        if (at + 264 > size) throw new ArchiveException("The program is cut off or only a DOS program");
        byte[] head = source.read(at, 24);
        if (Le.i32(head, 0) != 0x4550) throw new ArchiveException("The program header is damaged");
        machine = Le.u16(head, 4);
        int count = Le.u16(head, 6);
        int optionalSize = Le.u16(head, 20);
        library = (Le.u16(head, 22) & 0x2000) != 0;
        byte[] o = source.read(at + 24, (int) Math.min(Math.max(optionalSize, 96), size - at - 24));
        wide = Le.u16(o, 0) == 0x20b;
        entry = Le.u32(o, 16);
        base = wide ? Le.i64(o, 24) : Le.u32(o, 28);
        subsystem = Le.u16(o, 68);
        checksumAt = at + 24 + 64;
        int table = wide ? 112 : 96;
        certificateEntryAt = at + 24 + table + 32;
        int known = o.length >= table ? (int) Math.min(16, Le.u32(o, table - 4)) : 0;
        for (int i = 0; i < 16; i++) {
            boolean there = i < known && table + i * 8 + 8 <= o.length;
            directories[i] = there ? new Range(Le.u32(o, table + i * 8), Le.u32(o, table + i * 8 + 4)) : new Range(0, 0);
        }
        byte[] rows = source.read(at + 24 + optionalSize, (int) Math.min(count * 40L, Math.max(0, size - at - 24 - optionalSize)));
        long last = at + 24 + optionalSize + count * 40L;
        for (int i = 0; i + 40 <= rows.length; i += 40) {
            String name = new String(rows, i, 8, StandardCharsets.ISO_8859_1).replaceAll("\0.*", "");
            long rawSize = Le.u32(rows, i + 16);
            long offset = Le.u32(rows, i + 20);
            long there = Math.max(0, Math.min(rawSize, size - offset));
            if (there < rawSize) problems.add("Section " + ArchiveReader.printable(name) + " runs past the end of the file");
            double entropy = there >= 1024 ? entropy(offset, there) : 0;
            sections.add(new Section(ArchiveReader.printable(name), Le.u32(rows, i + 12), Le.u32(rows, i + 8), offset, there, Le.i32(rows, i + 36), entropy));
            if (there > 0) last = Math.max(last, offset + there);
        }
        clr = directories[14].size > 0 ? directories[14] : null;
        functions = directories[3].size > 0 && wide ? directories[3] : null;
        // The certificate directory holds a place in the file, unlike every other one.
        Range c = directories[4];
        if (c.size > 8 && c.offset > 0 && c.offset + c.size <= size) certificate = c;
        long end = certificate != null && certificate.offset >= last ? certificate.offset : size;
        if (end > last + 16) overlay = new Range(last, end - last);
        read("imports", () -> imports(directories[1].offset, 20, false));
        read("delayed imports", () -> imports(directories[13].offset, 32, true));
        read("exports", this::exports);
        read("resources", () -> resources(directories[2].offset, 0, 0, new String[3], new HashSet<>()));
        read("version", this::describe);
        boolean[] early = {false};
        read("startup callbacks", () -> early[0] = callbacks());
        earlyCode = early[0];
    }

    private interface Part {
        void run() throws IOException;
    }

    private void read(String what, Part part) {
        try {
            part.run();
        } catch (IOException | IndexOutOfBoundsException ex) {
            problems.add("The " + what + " could not be read in full");
        }
    }

    /** Measured on samples, because sections of games can be very large. */
    private double entropy(long offset, long length) throws IOException {
        int part = 1 << 18;
        if (length <= part * 4L) return round(FileKind.entropy(source.read(offset, (int) length)));
        byte[] all = new byte[part * 4];
        for (int i = 0; i < 4; i++) System.arraycopy(source.read(offset + (length - part) / 3 * i, part), 0, all, part * i, part);
        return round(FileKind.entropy(all));
    }

    private static double round(double d) {
        return Math.round(d * 100) / 100.0;
    }

    public Section section(long rva) {
        for (Section s : sections) if (rva >= s.address && rva < s.address + Math.max(s.size, s.virtualSize)) return s;
        return null;
    }

    /** Where an address of the loaded image is stored in the file, or -1. */
    public long place(long rva) {
        Section s = section(rva);
        return s == null || rva - s.address >= s.size ? -1 : s.offset + rva - s.address;
    }

    /** The address in the loaded image of a place in the file, or -1. */
    public long address(long offset) {
        for (Section s : sections) if (offset >= s.offset && offset < s.offset + s.size) return s.address + offset - s.offset;
        return -1;
    }

    byte[] at(long rva, int length) throws IOException {
        long p = place(rva);
        if (p < 0) throw new ArchiveException("An address lies outside the file");
        return source.read(p, (int) Math.min(length, size - p));
    }

    private String text(long rva) throws IOException {
        byte[] b = at(rva, 512);
        int n = 0;
        while (n < b.length && b[n] != 0) n++;
        return ArchiveReader.printable(new String(b, 0, n, StandardCharsets.ISO_8859_1));
    }

    private void imports(long table, int step, boolean delayed) throws IOException {
        if (table == 0) return;
        for (int i = 0; i < 4096; i++) {
            byte[] d = at(table + (long) i * step, step);
            if (d.length < step) return;
            // Old delay-load tables hold full addresses instead of relative ones.
            long shift = delayed && (Le.i32(d, 0) & 1) == 0 ? base : 0;
            long name = Le.u32(d, delayed ? 4 : 12);
            if (name == 0) return;
            String library = text(name - shift).toLowerCase(Locale.ROOT);
            long slots = Le.u32(d, delayed ? 12 : 16) - shift;
            long names = Le.u32(d, delayed ? 16 : 0);
            names = names == 0 ? slots : names - shift;
            int width = wide ? 8 : 4;
            for (int n = 0; n < 20_000 && imports.size() < MAX_NAMES; n++) {
                byte[] t = at(names + (long) n * width, width);
                long value = wide ? Le.i64(t, 0) : Le.u32(t, 0);
                if (value == 0) break;
                boolean ordinal = wide ? value < 0 : (value & 0x80000000L) != 0;
                imports.add(new Import(library, ordinal ? "#" + (value & 0xFFFF) : text((value & 0x7FFFFFFFL) + 2 - shift), slots + (long) n * width, delayed));
            }
        }
    }

    private void exports() throws IOException {
        if (directories[0].size == 0) return;
        byte[] d = at(directories[0].offset, 40);
        int names = (int) Math.min(Le.u32(d, 24), MAX_NAMES);
        long addresses = Le.u32(d, 28);
        long table = Le.u32(d, 32);
        long ordinals = Le.u32(d, 36);
        for (int i = 0; i < names; i++) {
            int index = Le.u16(at(ordinals + i * 2L, 2), 0);
            exports.add(new Export(text(Le.u32(at(table + i * 4L, 4), 0)), Le.u32(at(addresses + index * 4L, 4), 0)));
        }
    }

    private static final Map<Integer, String> TYPES = Map.of(1, "cursor", 2, "bitmap", 3, "icon", 4, "menu", 5, "dialog", 6, "strings", 10, "data", 16, "version", 24, "manifest");

    private void resources(long root, long offset, int depth, String[] path, Set<Long> seen) throws IOException {
        if (root == 0 || depth > 2 || !seen.add(offset) || resources.size() > 20_000) return;
        byte[] d = at(root + offset, 16);
        int count = Math.min(Le.u16(d, 12) + Le.u16(d, 14), 10_000);
        byte[] rows = at(root + offset + 16, count * 8);
        for (int i = 0; i + 8 <= rows.length; i += 8) {
            long id = Le.u32(rows, i);
            long next = Le.u32(rows, i + 4);
            if ((id & 0x80000000L) != 0) {
                long p = root + (id & 0x7FFFFFFFL);
                int n = Math.min(Le.u16(at(p, 2), 0), 200);
                path[depth] = ArchiveReader.printable(new String(at(p + 2, n * 2), StandardCharsets.UTF_16LE)).replace('/', '_');
            } else {
                path[depth] = depth == 0 ? TYPES.getOrDefault((int) id, "type " + id) : String.valueOf(id);
            }
            if ((next & 0x80000000L) != 0) {
                resources(root, next & 0x7FFFFFFFL, depth + 1, path, seen);
            } else {
                byte[] leaf = at(root + next, 16);
                long place = place(Le.u32(leaf, 0));
                long length = Le.u32(leaf, 4);
                if (place >= 0 && length > 0 && place + length <= size) resources.add(new Embedded(path[0], path[1] == null ? path[0] : path[1], place, length));
            }
        }
    }

    private void describe() throws IOException {
        for (Embedded r : resources) {
            if (r.type.equals("version") && version.isEmpty() && r.size < (1 << 20)) version(source.read(r.offset, (int) r.size));
            if (r.type.equals("manifest") && manifest == null && r.size < (1 << 20)) manifest = new String(source.read(r.offset, (int) r.size), StandardCharsets.UTF_8);
        }
    }

    /** Blocks of a length, a value length, a type, a name, and then a value or more blocks. */
    private void version(byte[] b) {
        walk(b, 0, b.length, 0);
    }

    private void walk(byte[] b, int start, int end, int depth) {
        int at = start;
        while (at + 6 < end && depth < 5) {
            int length = Le.u16(b, at);
            if (length < 6 || at + length > end) return;
            int value = Le.u16(b, at + 2);
            boolean text = Le.u16(b, at + 4) == 1;
            int name = at + 6;
            int stop = name;
            while (stop + 2 <= at + length && Le.u16(b, stop) != 0) stop += 2;
            String key = new String(b, name, stop - name, StandardCharsets.UTF_16LE);
            int body = (stop + 2 + 3) & ~3;
            if (depth == 3) {
                int n = body;
                while (n + 2 <= at + length && Le.u16(b, n) != 0) n += 2;
                if (n > body && version.size() < 40) version.put(ArchiveReader.printable(key), ArchiveReader.printable(new String(b, body, n - body, StandardCharsets.UTF_16LE)).trim());
            } else if (!key.equals("VarFileInfo")) {
                walk(b, (body + (text ? 0 : value) + 3) & ~3, at + length, depth + 1);
            }
            at = (at + length + 3) & ~3;
        }
    }

    /** True when the file asks Windows to run code before its normal start. */
    private boolean callbacks() throws IOException {
        if (directories[9].size == 0) return false;
        byte[] d = at(directories[9].offset, wide ? 40 : 24);
        long list = (wide ? Le.i64(d, 24) : Le.u32(d, 12)) - base;
        if (list <= 0) return false;
        byte[] first = at(list, wide ? 8 : 4);
        return !Arrays.equals(first, new byte[first.length]);
    }

    public String architecture() {
        return switch (machine) {
            case 0x14c -> "x86 (32-bit)";
            case 0x8664 -> "x64";
            case 0xaa64 -> "ARM64";
            case 0x1c0, 0x1c4 -> "ARM (32-bit)";
            default -> "0x" + Integer.toHexString(machine);
        };
    }
}
