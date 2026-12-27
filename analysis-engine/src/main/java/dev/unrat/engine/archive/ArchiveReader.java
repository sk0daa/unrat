package dev.unrat.engine.archive;

import java.io.Closeable;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * A ZIP reader written for hostile input.
 *
 * <p>The JDK reader hides exactly the irregularities an investigator cares about: duplicate names,
 * disagreement between the central directory and local headers, and classes disguised as directories.
 * This reader keeps every central-directory record, reports such anomalies, never touches the
 * filesystem by entry name and bounds every read.
 */
public final class ArchiveReader implements Closeable {

    /** A structural irregularity. {@code entry} is null when it concerns the whole archive. */
    public record Anomaly(String kind, String entry, String detail) {}

    public record Entry(
            int index,
            String path,
            String rawName,
            long compressedSize,
            long size,
            int method,
            long crc,
            long localOffset,
            boolean directory,
            boolean encrypted,
            boolean symlink) {}

    private static final int EOCD = 0x06054b50;
    private static final int CEN = 0x02014b50;
    private static final int LOC = 0x04034b50;
    private static final Set<String> RESERVED = Set.of(
            "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
            "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9");

    private final ByteSource source;
    private final Limits limits;
    private final List<Entry> entries = new ArrayList<>();
    private final List<Anomaly> anomalies = Collections.synchronizedList(new ArrayList<>());
    private long base;

    public ArchiveReader(ByteSource source, Limits limits) throws IOException {
        this.source = source;
        this.limits = limits;
        if (source.size() > limits.maxArchiveSize()) {
            throw new ArchiveException("Archive exceeds the size limit", true);
        }
        readDirectory();
    }

    public ByteSource source() {
        return source;
    }

    public List<Entry> entries() {
        return entries;
    }

    public List<Anomaly> anomalies() {
        synchronized (anomalies) {
            return List.copyOf(anomalies);
        }
    }

    public static boolean looksLikeZip(byte[] head) {
        return head.length >= 4 && head[0] == 'P' && head[1] == 'K'
                && ((head[2] == 3 && head[3] == 4) || (head[2] == 5 && head[3] == 6));
    }

    private void readDirectory() throws IOException {
        long size = source.size();
        if (size < 22) throw new ArchiveException("This is not a JAR or ZIP archive: the file is too small.");
        int tailLength = (int) Math.min(size, 65_557);
        long tailStart = size - tailLength;
        byte[] tail = source.read(tailStart, tailLength);
        int at = -1;
        for (int i = tailLength - 22; i >= 0; i--) {
            if (i32(tail, i) == EOCD && i + 22 + u16(tail, i + 20) <= tailLength) {
                at = i;
                break;
            }
        }
        if (at < 0) throw new ArchiveException("The archive is incomplete, damaged or not a ZIP file.");

        long eocd = tailStart + at;
        long count = u16(tail, at + 10);
        long directorySize = u32(tail, at + 12);
        long directoryOffset = u32(tail, at + 16);
        long directoryEnd = eocd;

        if (count == 0xFFFF || directorySize == 0xFFFFFFFFL || directoryOffset == 0xFFFFFFFFL) {
            long locator = eocd - 20;
            if (locator >= 0) {
                byte[] loc = source.read(locator, 20);
                if (i32(loc, 0) == 0x07064b50) {
                    long pos = i64(loc, 8);
                    if (pos < 0 || pos + 56 > size) throw new ArchiveException("Damaged ZIP64 directory record");
                    byte[] end = source.read(pos, 56);
                    if (i32(end, 0) != 0x06064b50) throw new ArchiveException("Damaged ZIP64 directory record");
                    count = i64(end, 32);
                    directorySize = i64(end, 40);
                    directoryOffset = i64(end, 48);
                    directoryEnd = pos;
                }
            }
        }
        if (count < 0 || count > limits.maxEntries()) {
            throw new ArchiveException("Archive declares " + count + " entries, above the limit", true);
        }
        long start = directoryEnd - directorySize;
        if (directorySize < 0 || directorySize > (256L << 20) || start < 0) {
            throw new ArchiveException("Damaged ZIP central directory");
        }
        base = start - directoryOffset;
        if (base < 0) throw new ArchiveException("Damaged ZIP central directory offset");
        if (base > 0) {
            anomalies.add(new Anomaly("prefixed-data", null, base + " bytes precede the ZIP data"));
        }
        if (eocd + 22 + u16(tail, at + 20) < size) {
            anomalies.add(new Anomaly("trailing-data", null,
                    (size - eocd - 22 - u16(tail, at + 20)) + " bytes follow the ZIP data"));
        }

        byte[] dir = source.read(start, (int) directorySize);
        Map<String, Integer> seen = new HashMap<>();
        int p = 0;
        int index = 0;
        while (p + 46 <= dir.length && i32(dir, p) == CEN) {
            if (index >= limits.maxEntries()) throw new ArchiveException("Archive has too many entries", true);
            int madeBy = u16(dir, p + 4) >> 8;
            int flags = u16(dir, p + 8);
            int method = u16(dir, p + 10);
            long crc = u32(dir, p + 16);
            long compressed = u32(dir, p + 20);
            long expanded = u32(dir, p + 24);
            int nameLength = u16(dir, p + 28);
            int extraLength = u16(dir, p + 30);
            int commentLength = u16(dir, p + 32);
            long external = u32(dir, p + 38);
            long local = u32(dir, p + 42);
            int next = p + 46 + nameLength + extraLength + commentLength;
            if (next > dir.length) throw new ArchiveException("Truncated ZIP central directory");

            byte[] nameBytes = Arrays.copyOfRange(dir, p + 46, p + 46 + nameLength);
            long[] wide = zip64(dir, p + 46 + nameLength, extraLength, expanded, compressed, local);
            expanded = wide[0];
            compressed = wide[1];
            local = wide[2];

            String raw = new String(nameBytes, StandardCharsets.UTF_8);
            // The JVM resolves "A.class" to an entry named "A.class/", so such an entry is a class.
            boolean slash = raw.endsWith("/");
            String trimmed = slash ? raw.replaceAll("/+$", "") : raw;
            boolean disguised = slash && (compressed > 0 && expanded > 0 || trimmed.endsWith(".class"));
            String path = printable(disguised ? trimmed : raw);
            boolean symlink = madeBy == 3 && ((external >> 16) & 0xF000) == 0xA000;

            if (disguised) anomalies.add(new Anomaly("disguised-directory", path, "Entry carries data but is named like a directory"));
            if (symlink) anomalies.add(new Anomaly("symlink", path, "Entry is a symbolic link; it was not followed"));
            if ((flags & 1) != 0) anomalies.add(new Anomaly("encrypted", path, "Entry is flagged as encrypted"));
            String unsafe = unsafeName(raw);
            if (unsafe != null) anomalies.add(new Anomaly("unsafe-name", path, unsafe));
            Integer previous = seen.put(path, index);
            if (previous != null && !(slash && !disguised)) {
                anomalies.add(new Anomaly("duplicate", path, "More than one entry uses this name"));
            }
            entries.add(new Entry(index, path, raw, compressed, expanded, method, crc, local,
                    slash && !disguised, (flags & 1) != 0, symlink));
            index++;
            p = next;
        }
        if (index == 0 && count > 0) throw new ArchiveException("Damaged ZIP central directory");
        if (index != count && (index & 0xFFFF) != count) {
            anomalies.add(new Anomaly("entry-count", null, "Directory declares " + count + " entries but holds " + index));
        }
    }

    private static long[] zip64(byte[] d, int at, int length, long size, long compressed, long offset) {
        long[] out = {size, compressed, offset};
        int end = at + length;
        while (at + 4 <= end) {
            int id = u16(d, at);
            int len = u16(d, at + 2);
            int q = at + 4;
            if (q + len > end) break;
            if (id == 1) {
                int stop = q + len;
                for (int i = 0; i < 3; i++) {
                    if (out[i] == 0xFFFFFFFFL && q + 8 <= stop) {
                        out[i] = i64(d, q);
                        q += 8;
                    }
                }
                break;
            }
            at = q + len;
        }
        return out;
    }

    /** Reads an entry, refusing to expand beyond {@code cap} or the configured limits. */
    public byte[] read(Entry e, long cap) throws IOException {
        long limit = Math.min(cap, limits.maxEntrySize());
        if (e.encrypted()) throw new ArchiveException("Entry is encrypted");
        if (e.size() < 0 || e.compressedSize() < 0) throw new ArchiveException("Entry has an invalid size");
        if (e.size() > limit) throw new ArchiveException("Entry exceeds the size limit", true);
        byte[] data = expand(e, (int) limit, true);
        CRC32 crc = new CRC32();
        crc.update(data);
        if (crc.getValue() != e.crc()) {
            anomalies.add(new Anomaly("crc-mismatch", e.path(), "Stored checksum does not match the content"));
        }
        return data;
    }

    /** Reads at most {@code length} leading bytes without failing on large entries. */
    public byte[] head(Entry e, int length) throws IOException {
        if (e.encrypted()) throw new ArchiveException("Entry is encrypted");
        return expand(e, length, false);
    }

    /** The content of an entry that is stored without compression, read in place, or null for any other entry. */
    public ByteSource stored(Entry e) throws IOException {
        if (e.method() != 0 || e.encrypted()) return null;
        long local = base + e.localOffset();
        byte[] header = source.read(local, 30);
        if (i32(header, 0) != LOC) return null;
        long data = local + 30 + u16(header, 26) + u16(header, 28);
        return e.compressedSize() < 0 || e.compressedSize() > source.size() - data ? null : ByteSource.slice(source, data, e.compressedSize());
    }

    private byte[] expand(Entry e, int limit, boolean strict) throws IOException {
        long local = base + e.localOffset();
        byte[] header = source.read(local, 30);
        if (i32(header, 0) != LOC) throw new ArchiveException("Entry points at an invalid local header");
        int nameLength = u16(header, 26);
        long data = local + 30 + nameLength + u16(header, 28);
        if (strict) {
            String localName = new String(source.read(local + 30, nameLength), StandardCharsets.UTF_8);
            if (!localName.equals(e.rawName())) {
                anomalies.add(new Anomaly("header-mismatch", e.path(),
                        "Local header names this entry \"" + printable(localName) + "\""));
            }
        }
        if (e.compressedSize() > source.size() - data) throw new ArchiveException("Entry data runs past the end of the archive");

        if (e.method() == 0) {
            long n = Math.min(e.compressedSize(), limit);
            if (strict && e.compressedSize() > limit) throw new ArchiveException("Entry exceeds the size limit", true);
            return source.read(data, (int) n);
        }
        if (e.method() != 8) throw new ArchiveException("Unsupported compression method " + e.method());

        Inflater inflater = new Inflater(true);
        try {
            byte[] out = new byte[(int) Math.min(limit, Math.max(64, Math.min(e.size(), 1 << 20)))];
            int filled = 0;
            long consumed = 0;
            while (!inflater.finished()) {
                if (inflater.needsInput()) {
                    int n = (int) Math.min(1 << 16, e.compressedSize() - consumed);
                    if (n <= 0) {
                        if (strict) throw new ArchiveException("Compressed data ends early");
                        break;
                    }
                    inflater.setInput(source.read(data + consumed, n));
                    consumed += n;
                }
                if (filled == out.length) {
                    if (filled >= limit) {
                        if (strict) throw new ArchiveException("Entry expands beyond the size limit", true);
                        break;
                    }
                    out = Arrays.copyOf(out, (int) Math.min(limit, Math.max(out.length * 2L, 1024)));
                }
                int n = inflater.inflate(out, filled, out.length - filled);
                filled += n;
                if (strict && consumed > 0 && filled > (1 << 20) && filled / (double) inflater.getBytesRead() > limits.maxRatio()) {
                    throw new ArchiveException("Entry has a suspicious compression ratio", true);
                }
                if (n == 0 && inflater.needsDictionary()) throw new ArchiveException("Entry needs an external dictionary");
            }
            return filled == out.length ? out : Arrays.copyOf(out, filled);
        } catch (DataFormatException ex) {
            throw new ArchiveException("Compressed data is corrupt");
        } finally {
            inflater.end();
        }
    }

    private static String unsafeName(String raw) {
        String name = raw.replace('\\', '/');
        if (name.isEmpty()) return "Entry has an empty name";
        if (name.startsWith("/") || (name.length() > 1 && name.charAt(1) == ':')) return "Entry uses an absolute path";
        for (String part : name.split("/")) {
            if (part.equals("..")) return "Entry name climbs out of the archive root";
            String stem = part.contains(".") ? part.substring(0, part.indexOf('.')) : part;
            // Reserved device names are common for obfuscated classes ("aux.class"), so only flag resources.
            if (RESERVED.contains(stem.toLowerCase(Locale.ROOT)) && !name.endsWith(".class")) {
                return "Entry uses a reserved Windows device name";
            }
        }
        if (raw.indexOf('\\') >= 0) return "Entry name contains backslashes";
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == 0x7F || Character.getType(c) == Character.FORMAT) {
                return "Entry name contains control or text-direction characters";
            }
        }
        return null;
    }

    /** Makes a name safe to display by escaping control and formatting characters. */
    public static String printable(String s) {
        StringBuilder b = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean bad = c < 0x20 || c == 0x7F || Character.getType(c) == Character.FORMAT
                    || c == '\u2028' || c == '\u2029';
            if (bad && b == null) b = new StringBuilder(s.length() + 16).append(s, 0, i);
            if (b != null) {
                if (bad) b.append(String.format("\\u%04x", (int) c));
                else b.append(c);
            }
        }
        return b == null ? s : b.toString();
    }

    @Override
    public void close() throws IOException {
        source.close();
    }

    private static int u16(byte[] b, int i) {
        return (b[i] & 0xFF) | (b[i + 1] & 0xFF) << 8;
    }

    private static int i32(byte[] b, int i) {
        return u16(b, i) | u16(b, i + 2) << 16;
    }

    private static long u32(byte[] b, int i) {
        return i32(b, i) & 0xFFFFFFFFL;
    }

    private static long i64(byte[] b, int i) {
        return u32(b, i) | u32(b, i + 4) << 32;
    }
}
