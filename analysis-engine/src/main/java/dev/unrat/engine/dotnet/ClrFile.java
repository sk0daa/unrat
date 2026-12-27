package dev.unrat.engine.dotnet;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.Le;
import dev.unrat.engine.binary.PeFile;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** The tables of a .NET program: its types, members and what they refer to. */
final class ClrFile {
    static final int TYPE_REF = 1, TYPE_DEF = 2, FIELD = 4, METHOD = 6, PARAM = 8, INTERFACE = 9, MEMBER_REF = 0xA, CONSTANT = 0xB, ATTRIBUTE = 0xC,
            SIGNATURE = 0x11, MODULE_REF = 0x1A, TYPE_SPEC = 0x1B, IMPL_MAP = 0x1C, ASSEMBLY = 0x20, ASSEMBLY_REF = 0x23, RESOURCE = 0x28, NESTED = 0x29, METHOD_SPEC = 0x2B;

    /** Columns per table: a number of bytes, S text, G id, B data, t a row of one table, c one of several tables. */
    private static final String[] COLUMNS = {
        "2 S G G G", "cR S S", "4 S S cT t4 t6", "t4", "2 S B", "t6", "4 2 2 S B t8", "t8", "2 2 S", "t2 cT", "cM S B", "2 cC B", "cA cK B", "cF B", "2 cD B",
        "2 4 t2", "4 t4", "B", "t2 t20", "t20", "2 S cT", "t2 t23", "t23", "2 S B", "2 t6 cS", "t2 cO cO", "S", "B", "2 cW S t26", "4 t4", "4 4", "4",
        "4 2 2 2 2 4 B S S", "4", "4 4 4", "2 2 2 2 4 B S S B", "4 t35", "4 4 4 t35", "4 S B", "4 4 S S cI", "4 4 S cI", "t2 t2", "2 2 cG S", "cO B", "t42 cT"};

    private static final Map<Character, int[]> CODED = Map.ofEntries(
            Map.entry('T', new int[] {2, 1, 27}), Map.entry('C', new int[] {4, 8, 23}), Map.entry('F', new int[] {4, 8}), Map.entry('D', new int[] {2, 6, 32}),
            Map.entry('A', new int[] {6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43}), Map.entry('M', new int[] {2, 1, 26, 6, 27}),
            Map.entry('S', new int[] {20, 23}), Map.entry('O', new int[] {6, 10}), Map.entry('W', new int[] {4, 6}), Map.entry('I', new int[] {38, 35, 39}),
            Map.entry('K', new int[] {-1, -1, 6, 10, -1}), Map.entry('R', new int[] {0, 26, 35, 1}), Map.entry('G', new int[] {2, 6}));

    final PeFile pe;
    final long entryToken;
    final long resourcesAt;
    final String runtime;
    private final byte[] data;
    private int texts = -1;
    private int blobs = -1;
    private int userTexts = -1;
    private int textsEnd;
    private int blobsEnd;
    private int userEnd;
    private final int[] rows = new int[64];
    private final int[] starts = new int[64];
    private final int[][] widths = new int[64][];
    private boolean wideText;
    private boolean wideId;
    private boolean wideBlob;
    private final Map<Integer, String> names = new HashMap<>();
    private int[] outer;

    ClrFile(PeFile pe) throws IOException {
        this.pe = pe;
        byte[] h = read(pe.clr.offset(), 72);
        entryToken = Le.u32(h, 20);
        resourcesAt = Le.u32(h, 24);
        long size = Le.u32(h, 12);
        if (size > (256L << 20)) throw new ArchiveException("The .NET tables are too large", true);
        data = read(Le.u32(h, 8), (int) size);
        try {
            if (Le.i32(data, 0) != 0x424A5342) throw new ArchiveException("The .NET tables are damaged or encrypted");
            int n = Math.min(Le.i32(data, 12), 255);
            runtime = ArchiveReader.printable(new String(data, 16, n, StandardCharsets.UTF_8).replaceAll("\0.*", ""));
            streams(16 + n);
        } catch (IndexOutOfBoundsException ex) {
            throw new ArchiveException("The .NET tables are damaged or encrypted");
        }
    }

    byte[] read(long rva, int length) throws IOException {
        long p = pe.place(rva);
        if (p < 0 || length < 0) throw new ArchiveException("A .NET table lies outside the file");
        return pe.source.read(p, (int) Math.min(length, pe.size - p));
    }

    private void streams(int at) throws ArchiveException {
        int count = Le.u16(data, at + 2);
        at += 4;
        int tables = -1;
        for (int i = 0; i < Math.min(count, 32); i++) {
            int offset = Le.i32(data, at);
            int size = Le.i32(data, at + 4);
            int n = at + 8;
            while (data[n] != 0) n++;
            String name = new String(data, at + 8, n - at - 8, StandardCharsets.ISO_8859_1);
            int end = (int) Math.min(data.length, offset + (long) size);
            if (offset >= 0 && offset < data.length) {
                // Obfuscators add decoys with the same name. The runtime uses the first of each.
                if (name.equals("#Strings") && texts < 0) {
                    texts = offset;
                    textsEnd = end;
                } else if (name.equals("#Blob") && blobs < 0) {
                    blobs = offset;
                    blobsEnd = end;
                } else if (name.equals("#US") && userTexts < 0) {
                    userTexts = offset;
                    userEnd = end;
                } else if ((name.equals("#~") || name.equals("#-")) && tables < 0) {
                    tables = offset;
                }
            }
            at = at + 8 + ((n - at - 8) / 4 + 1) * 4;
        }
        if (tables < 0 || texts < 0) throw new ArchiveException("The .NET tables are missing");
        int heaps = data[tables + 6] & 0xFF;
        wideText = (heaps & 1) != 0;
        wideId = (heaps & 2) != 0;
        wideBlob = (heaps & 4) != 0;
        long valid = Le.i64(data, tables + 8);
        int p = tables + 24;
        for (int i = 0; i < 64; i++) {
            if ((valid >>> i & 1) == 0) continue;
            rows[i] = Math.max(0, Le.i32(data, p));
            p += 4;
        }
        if ((heaps & 0x40) != 0) p += 4;
        for (int i = 0; i < 64; i++) {
            if ((valid >>> i & 1) == 0) continue;
            if (i >= COLUMNS.length) break;
            String[] columns = COLUMNS[i].split(" ");
            widths[i] = new int[columns.length];
            int width = 0;
            for (int c = 0; c < columns.length; c++) width += widths[i][c] = width(columns[c]);
            starts[i] = p;
            rows[i] = Math.min(rows[i], Math.max(0, (data.length - p) / width));
            p += rows[i] * width;
        }
    }

    private int width(String column) {
        return switch (column.charAt(0)) {
            case 'S' -> wideText ? 4 : 2;
            case 'G' -> wideId ? 4 : 2;
            case 'B' -> wideBlob ? 4 : 2;
            case 't' -> rows[Integer.parseInt(column.substring(1))] > 0xFFFF ? 4 : 2;
            case 'c' -> {
                int[] tables = CODED.get(column.charAt(1));
                int bits = 32 - Integer.numberOfLeadingZeros(tables.length - 1);
                int most = 0;
                for (int t : tables) if (t >= 0) most = Math.max(most, rows[t]);
                yield most >= 1 << 16 - bits ? 4 : 2;
            }
            default -> Integer.parseInt(column);
        };
    }

    int count(int table) {
        return rows[table];
    }

    /** The value of a column. Rows start at 1. */
    int get(int table, int row, int column) {
        if (row < 1 || row > rows[table] || widths[table] == null) return 0;
        int total = 0;
        int before = 0;
        for (int i = 0; i < widths[table].length; i++) {
            if (i < column) before += widths[table][i];
            total += widths[table][i];
        }
        int at = starts[table] + (row - 1) * total + before;
        return widths[table][column] == 4 ? Le.i32(data, at) : Le.u16(data, at);
    }

    /** A token for a column that can refer to several tables. */
    int coded(int table, int row, int column) {
        return token(COLUMNS[table].split(" ")[column].charAt(1), get(table, row, column));
    }

    private static int token(char kind, int value) {
        int[] tables = CODED.get(kind);
        int bits = 32 - Integer.numberOfLeadingZeros(tables.length - 1);
        int which = value & (1 << bits) - 1;
        return which >= tables.length || tables[which] < 0 ? 0 : tables[which] << 24 | value >>> bits;
    }

    String text(int table, int row, int column) {
        int at = texts + get(table, row, column);
        if (at < texts || at >= textsEnd) return "";
        int n = at;
        while (n < textsEnd && data[n] != 0 && n - at < 1024) n++;
        return clean(new String(data, at, n - at, StandardCharsets.UTF_8));
    }

    /** Escapes what cannot be shown, and the characters that mark symbols while source is written. */
    static String clean(String s) {
        String p = ArchiveReader.printable(s);
        for (int i = 0; i < p.length(); i++) {
            if (p.charAt(i) >= '\uE000' && p.charAt(i) <= '\uF8FF') return p.replaceAll("[\uE000-\uF8FF]", "?");
        }
        return p;
    }

    byte[] blob(int offset) {
        return packed(blobs, blobsEnd, offset);
    }

    private byte[] packed(int start, int end, int offset) {
        int at = start + offset;
        if (start < 0 || at < start || at >= end) return new byte[0];
        int[] p = {at};
        int n = number(data, p);
        return n < 0 || n > end - p[0] ? new byte[0] : Arrays.copyOfRange(data, p[0], p[0] + n);
    }

    static int number(byte[] b, int[] at) {
        int x = b[at[0]++] & 0xFF;
        if ((x & 0x80) == 0) return x;
        if ((x & 0x40) == 0) return (x & 0x3F) << 8 | b[at[0]++] & 0xFF;
        return (x & 0x1F) << 24 | (b[at[0]++] & 0xFF) << 16 | (b[at[0]++] & 0xFF) << 8 | b[at[0]++] & 0xFF;
    }

    String userText(int offset) {
        byte[] b = packed(userTexts, userEnd, offset);
        return new String(b, 0, b.length & ~1, StandardCharsets.UTF_16LE);
    }

    /** "Name/Space/Outer$Inner" for a type of any kind. */
    String type(int token) {
        String known = names.get(token);
        if (known != null) return known;
        String name = type(token, 0);
        names.put(token, name);
        return name;
    }

    private String type(int token, int depth) {
        int row = token & 0xFFFFFF;
        if (depth > 16) return "Unknown";
        switch (token >>> 24) {
            case TYPE_DEF -> {
                if (outer == null) {
                    outer = new int[rows[TYPE_DEF] + 1];
                    for (int i = 1; i <= rows[NESTED]; i++) {
                        int inner = get(NESTED, i, 0);
                        if (inner > 0 && inner < outer.length) outer[inner] = get(NESTED, i, 1);
                    }
                }
                int parent = row > 0 && row < outer.length ? outer[row] : 0;
                return join(parent > 0 && parent != row ? type(TYPE_DEF << 24 | parent, depth + 1) : null, text(TYPE_DEF, row, 2), text(TYPE_DEF, row, 1));
            }
            case TYPE_REF -> {
                int scope = coded(TYPE_REF, row, 0);
                return join(scope >>> 24 == TYPE_REF ? type(scope, depth + 1) : null, text(TYPE_REF, row, 2), text(TYPE_REF, row, 1));
            }
            case TYPE_SPEC -> {
                try {
                    return new Signature(this, blob(get(TYPE_SPEC, row, 0))).type().owner();
                } catch (IndexOutOfBoundsException ex) {
                    return "Unknown";
                }
            }
            default -> {
                return "Unknown";
            }
        }
    }

    private static String join(String parent, String space, String name) {
        String own = name.replace('/', '_').replace('.', '_').replaceAll("`\\d+$", "");
        if (own.isEmpty()) own = "Unnamed";
        return parent != null ? parent + "$" + own : space.isEmpty() ? own : space.replace('/', '_').replace('.', '/') + "/" + own;
    }

    /** The row of the type around a type, or 0. */
    int outer(int row) {
        type(TYPE_DEF << 24 | row);
        int parent = outer == null || row >= outer.length ? 0 : outer[row];
        return parent == row ? 0 : parent;
    }

    /** The rows of another table that belong to a row, given as a range. */
    int[] range(int table, int row, int column, int target) {
        int from = get(table, row, column);
        int to = row < rows[table] ? get(table, row + 1, column) : rows[target] + 1;
        from = Math.max(1, from);
        return new int[] {from, Math.min(Math.max(from, to), rows[target] + 1)};
    }

    record Embedded(String name, long offset, long size) {}

    List<Embedded> resources() throws IOException {
        List<Embedded> out = new ArrayList<>();
        for (int i = 1; i <= rows[RESOURCE]; i++) {
            if (get(RESOURCE, i, 3) >>> 2 != 0) continue;
            long place = pe.place(resourcesAt + (get(RESOURCE, i, 0) & 0xFFFFFFFFL));
            if (place < 0 || place + 4 > pe.size) continue;
            long size = Le.u32(pe.source.read(place, 4), 0);
            if (place + 4 + size <= pe.size) out.add(new Embedded(text(RESOURCE, i, 2), place + 4, size));
        }
        return out;
    }
}
