package dev.unrat.engine.binary;

import com.fasterxml.jackson.databind.JsonNode;
import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.Le;
import dev.unrat.engine.models.Json;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/** Lists the files that some tools pack into one file. Nothing is written to disk or started. */
public final class Bundles {
    private Bundles() {}

    /** {@code compression} is null, "zlib" or "deflate". {@code size} is the size after unpacking. */
    public record Part(String path, ByteSource stored, String compression, long size, long packed) {
        public byte[] read(long most) throws IOException {
            if (size > most || packed > most) throw new ArchiveException("Entry exceeds the size limit", true);
            byte[] raw = stored.read(0, (int) packed);
            if (compression == null) return raw;
            Inflater inflater = new Inflater(compression.equals("deflate"));
            try (InputStream in = new InflaterInputStream(new ByteArrayInputStream(raw), inflater)) {
                byte[] out = in.readNBytes((int) size);
                if (in.read() >= 0) throw new ArchiveException("The data is larger than announced");
                return out;
            } finally {
                inflater.end();
            }
        }

        public byte[] head(int length) throws IOException {
            if (compression == null) return stored.read(0, (int) Math.min(length, packed));
            byte[] raw = stored.read(0, (int) Math.min(packed, length * 2L + 1024));
            Inflater inflater = new Inflater(compression.equals("deflate"));
            try {
                inflater.setInput(raw);
                byte[] out = new byte[(int) Math.min(length, size)];
                int n = 0;
                while (n < out.length) {
                    int got = inflater.inflate(out, n, out.length - n);
                    if (got == 0) break;
                    n += got;
                }
                return n == out.length ? out : java.util.Arrays.copyOf(out, n);
            } catch (java.util.zip.DataFormatException ex) {
                throw new ArchiveException("The data is damaged");
            } finally {
                inflater.end();
            }
        }
    }

    private static final int MOST = 50_000;

    private static int be(byte[] b, int i) {
        return Integer.reverseBytes(Le.i32(b, i));
    }

    /** Python programs made with PyInstaller. Returns null when this is not one. */
    public static List<Part> python(ByteSource file) throws IOException {
        long size = file.size();
        int tail = (int) Math.min(size, 1 << 16);
        byte[] b = file.read(size - tail, tail);
        byte[] magic = {'M', 'E', 'I', 12, 11, 10, 11, 14};
        int at = find(b, magic);
        if (at < 0 || at + 24 > b.length) return null;
        long whole = be(b, at + 8) & 0xFFFFFFFFL;
        long toc = be(b, at + 12) & 0xFFFFFFFFL;
        long tocSize = be(b, at + 16) & 0xFFFFFFFFL;
        long cookie = at + 88 <= b.length && b[at + 24] != 0 ? 88 : 24;
        long start = size - tail + at + cookie - whole;
        if (start < 0 || tocSize > (64 << 20)) return null;
        byte[] t = file.read(start + toc, (int) tocSize);
        List<Part> out = new ArrayList<>();
        for (int i = 0; i + 18 < t.length && out.size() < MOST; ) {
            int length = be(t, i);
            if (length < 19 || i + length > t.length) break;
            long offset = be(t, i + 4) & 0xFFFFFFFFL;
            long packed = be(t, i + 8) & 0xFFFFFFFFL;
            long full = be(t, i + 12) & 0xFFFFFFFFL;
            boolean compressed = t[i + 16] == 1;
            char kind = (char) t[i + 17];
            String name = new String(t, i + 18, length - 18, StandardCharsets.UTF_8).replaceAll("\0.*", "").replace('\\', '/');
            if (offset + packed <= whole && !name.isEmpty()) {
                String path = kind == 's' ? "scripts/" + name + ".pyc" : kind == 'z' || kind == 'Z' ? name + (name.endsWith(".pyz") ? "" : ".pyz") : name;
                out.add(new Part(path, ByteSource.slice(file, start + offset, packed), compressed ? "zlib" : null, full, packed));
            }
            i += length;
        }
        return out;
    }

    private static final byte[] DOTNET = java.util.HexFormat.of().parseHex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae");

    /** .NET programs published as a single file. Returns null when this is not one. */
    public static List<Part> dotnet(PeFile pe) throws IOException {
        long header = 0;
        for (PeFile.Section s : pe.sections) {
            if (s.executable()) continue;
            for (long at = 0; at < s.size() && header == 0; at += 4 << 20) {
                byte[] b = pe.source.read(s.offset() + at, (int) Math.min((4 << 20) + 64, s.size() - at));
                int found = find(b, DOTNET);
                if (found >= 8) header = Le.i64(b, found - 8);
            }
        }
        if (header <= 0 || header >= pe.size) return null;
        byte[] b = pe.source.read(header, (int) Math.min(16 << 20, pe.size - header));
        int major = Le.i32(b, 0);
        int count = Le.i32(b, 8);
        int[] at = {12};
        text(b, at);
        if (major >= 2) at[0] += 40;
        List<Part> out = new ArrayList<>();
        for (int i = 0; i < Math.min(count, MOST); i++) {
            long offset = Le.i64(b, at[0]);
            long size = Le.i64(b, at[0] + 8);
            long packed = major >= 6 ? Le.i64(b, at[0] + 16) : 0;
            at[0] += major >= 6 ? 25 : 17;
            String name = text(b, at);
            long stored = packed > 0 ? packed : size;
            if (offset < 0 || stored < 0 || size < 0 || offset > pe.size - stored) throw new ArchiveException("The list of packed files is damaged");
            out.add(new Part(name.replace('\\', '/'), ByteSource.slice(pe.source, offset, stored), packed > 0 ? "deflate" : null, size, stored));
        }
        return out;
    }

    private static String text(byte[] b, int[] at) {
        int length = 0;
        for (int shift = 0; shift < 28; shift += 7) {
            int x = b[at[0]++];
            length |= (x & 0x7F) << shift;
            if (x >= 0) break;
        }
        String s = new String(b, at[0], length, StandardCharsets.UTF_8);
        at[0] += length;
        return s;
    }

    /** Electron keeps the JavaScript of a program in one file with a list at the start. */
    public static boolean isAsar(byte[] head) {
        if (head.length < 17 || Le.i32(head, 0) != 4) return false;
        int json = Le.i32(head, 12);
        return json > 0 && json <= Le.i32(head, 4) && head[16] == '{';
    }

    public static List<Part> asar(ByteSource file) throws IOException {
        byte[] h = file.read(0, 16);
        int json = Le.i32(h, 12);
        if (json <= 0 || json > (128 << 20) || json > file.size() - 16) throw new ArchiveException("The list of packed files is damaged");
        JsonNode root = Json.LENIENT.readTree(file.read(16, json));
        List<Part> out = new ArrayList<>();
        asar(file, root.path("files"), "", 8L + Le.i32(h, 4), out, 0);
        return out;
    }

    private static void asar(ByteSource file, JsonNode files, String prefix, long base, List<Part> out, int depth) throws IOException {
        if (depth > 64) return;
        for (var e : files.properties()) {
            JsonNode n = e.getValue();
            String path = prefix + e.getKey();
            if (n.has("files")) {
                asar(file, n.path("files"), path + "/", base, out, depth + 1);
            } else if (n.has("offset") && out.size() < MOST) {
                long offset = base + n.path("offset").asLong();
                long size = n.path("size").asLong();
                if (size >= 0 && offset >= 0 && offset <= file.size() - size) out.add(new Part(path, ByteSource.slice(file, offset, size), null, size, size));
            }
        }
    }

    private static int find(byte[] b, byte[] what) {
        outer:
        for (int i = b.length - what.length; i >= 0; i--) {
            for (int k = 0; k < what.length; k++) if (b[i + k] != what[k]) continue outer;
            return i;
        }
        return -1;
    }
}
