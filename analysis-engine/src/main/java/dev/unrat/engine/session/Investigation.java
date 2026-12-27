package dev.unrat.engine.session;

import dev.unrat.engine.android.AndroidApp;
import dev.unrat.engine.android.ResourceTable;
import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.binary.Bundles;
import dev.unrat.engine.binary.Program;
import dev.unrat.engine.bytecode.CodeText;
import dev.unrat.engine.findings.Finding;
import dev.unrat.engine.findings.Signal;
import dev.unrat.engine.game.Game;
import dev.unrat.engine.metadata.MetadataReader.Metadata;
import dev.unrat.engine.models.ClassInfo;
import java.io.Closeable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.DataFormatException;
import java.util.zip.Deflater;
import java.util.zip.Inflater;

/** In-memory model of one opened archive. Content is re-read from the archive on demand. */
public final class Investigation implements Closeable {
    public record Resource(String id, String archive, String path, long size, long compressed, String kind,
                           String extension, boolean mismatch, double entropy) {}

    public record Nested(String id, int depth, long size, String sha256, boolean declared, int classes, String error, String kind) {}

    public record Failure(String id, String stage, String reason, boolean limit) {}

    public record TextRef(String value, String resourceId, int line) {}

    /** Something in a script or other readable file that a rule looks for. */
    public record FileHit(Signal signal, String resourceId, int line, String text) {}

    /** Where the bytes of an entry come from. Exactly one of the first three is set. */
    record Location(ArchiveReader.Entry entry, ArchiveReader reader, byte[] direct, ByteSource slice, Bundles.Part part, byte[] deflated, int size) {
        static Location of(ArchiveReader reader, ArchiveReader.Entry entry) {
            return new Location(entry, reader, null, null, null, null, 0);
        }

        static Location of(byte[] direct) {
            return new Location(null, null, direct, null, null, null, 0);
        }

        static Location of(ByteSource slice) {
            return new Location(null, null, null, slice, null, null, 0);
        }

        static Location of(Bundles.Part part) {
            return new Location(null, null, null, null, part, null, 0);
        }

        /** Keeps converted code small in memory. */
        static Location packed(byte[] data) {
            Deflater d = new Deflater(Deflater.BEST_SPEED);
            try {
                d.setInput(data);
                d.finish();
                byte[] out = new byte[data.length + 64];
                int n = 0;
                while (!d.finished()) {
                    if (n == out.length) out = Arrays.copyOf(out, n * 2);
                    n += d.deflate(out, n, out.length - n);
                }
                return new Location(null, null, null, null, null, Arrays.copyOf(out, n), data.length);
            } finally {
                d.end();
            }
        }

        byte[] bytes(long most) throws IOException {
            if (direct != null) return direct;
            if (part != null) return part.read(most);
            if (reader != null) return reader.read(entry, most);
            if (slice != null) {
                if (slice.size() > most) throw new ArchiveException("Entry exceeds the size limit", true);
                return slice.read(0, (int) slice.size());
            }
            Inflater i = new Inflater();
            try {
                i.setInput(deflated);
                byte[] out = new byte[size];
                for (int n = 0; n < size; ) n += i.inflate(out, n, size - n);
                return out;
            } catch (DataFormatException ex) {
                throw new ArchiveException("Converted code is damaged");
            } finally {
                i.end();
            }
        }

        byte[] head(int length) throws IOException {
            if (slice != null) return slice.read(0, (int) Math.min(length, slice.size()));
            if (reader != null) return reader.head(entry, length);
            if (part != null) return part.head(length);
            byte[] all = bytes(Integer.MAX_VALUE);
            return Arrays.copyOf(all, Math.min(length, all.length));
        }

        /** The bytes for reading here and there, without copying when they are stored as they are. */
        ByteSource open(long most) throws IOException {
            if (slice != null) return slice;
            if (part != null && part.compression() == null) return part.stored();
            ByteSource stored = reader == null ? null : reader.stored(entry);
            return stored != null ? stored : ByteSource.of(bytes(most));
        }
    }

    public final String id;
    public final String fileName;
    public final long size;
    public final String sha256;
    public final Limits limits;

    public final Map<String, ClassInfo> classes = new LinkedHashMap<>();
    public final Map<String, List<ClassInfo>> byName = new HashMap<>();
    public final List<Resource> resources = new ArrayList<>();
    public final List<Nested> nested = new ArrayList<>();
    public final List<Failure> failures = new ArrayList<>();
    public final List<ArchiveReader.Anomaly> anomalies = new ArrayList<>();
    /** Metadata of the root archive; nested archives keep their own. */
    public final Metadata metadata = new Metadata();
    public final Map<String, Metadata> nestedMetadata = new LinkedHashMap<>();
    public final List<TextRef> texts = new ArrayList<>();
    public final List<FileHit> fileHits = new ArrayList<>();
    /** Android apps in the file. The first one is the app itself when it comes in several parts. */
    public final List<AndroidApp> apps = new ArrayList<>();
    public final Map<String, ResourceTable> tables = new HashMap<>();
    public final List<Program> programs = new ArrayList<>();
    public Game game;
    /** Source and listing for classes that are not Java class files. */
    public final Map<String, CodeText> code = new HashMap<>();
    public List<Finding> findings = List.of();
    public boolean cancelled;
    public long durationMs;
    public int enumeratedClasses;

    final Map<String, Location> locations = new HashMap<>();
    final List<ArchiveReader> readers = new ArrayList<>();
    /** The opened file when it is not an archive. */
    ByteSource source;
    private Map<String, Set<String>> incoming;
    private Map<String, List<ClassInfo>> nestedByTop;

    Investigation(String id, String fileName, long size, String sha256, Limits limits) {
        this.id = id;
        this.fileName = fileName;
        this.size = size;
        this.sha256 = sha256;
        this.limits = limits;
    }

    public byte[] bytes(String entryId) throws IOException {
        Location l = locations.get(entryId);
        if (l == null) throw new ArchiveException("No such entry");
        return l.bytes(limits.maxEntrySize());
    }

    public byte[] head(String entryId, int length) throws IOException {
        Location l = locations.get(entryId);
        if (l == null) throw new ArchiveException("No such entry");
        return l.head(length);
    }

    /** Finds a class by internal name, preferring one from the same archive as {@code near}. */
    public ClassInfo find(String name, String near) {
        List<ClassInfo> all = byName.get(name);
        if (all == null) return null;
        for (ClassInfo c : all) if (c.archive.equals(near)) return c;
        return all.get(0);
    }

    public ClassInfo require(String classId) throws ArchiveException {
        ClassInfo c = classes.get(classId);
        if (c == null) throw new ArchiveException("No such class");
        return c;
    }

    /** Internal names of archive classes that refer to {@code name}. */
    public synchronized Set<String> incoming(String name) {
        if (incoming == null) {
            Map<String, Set<String>> map = new HashMap<>();
            for (ClassInfo c : classes.values()) {
                for (String r : c.references) {
                    if (byName.containsKey(r)) map.computeIfAbsent(r, k -> new HashSet<>()).add(c.name);
                }
            }
            incoming = map;
        }
        return incoming.getOrDefault(name, Set.of());
    }

    /** Classes of one archive whose name places them inside {@code top}. */
    public synchronized List<ClassInfo> nested(String archive, String top) {
        if (nestedByTop == null) {
            Map<String, List<ClassInfo>> map = new HashMap<>();
            for (ClassInfo c : classes.values()) {
                if (!c.name.equals(c.topLevel())) map.computeIfAbsent(c.archive + "!" + c.topLevel(), k -> new ArrayList<>()).add(c);
            }
            nestedByTop = map;
        }
        return nestedByTop.getOrDefault(archive + "!" + top, List.of());
    }

    /** True when the opened file is a program or library itself and not an archive. */
    public boolean program() {
        return source != null;
    }

    public Collection<ClassInfo> all() {
        return classes.values();
    }

    public boolean complete() {
        return !cancelled && failures.isEmpty()
                && classes.values().stream().allMatch(c -> c.status == ClassInfo.Status.OK);
    }

    @Override
    public void close() {
        List<Closeable> all = new ArrayList<>(readers);
        if (source != null) all.add(source);
        for (Closeable r : all) {
            try {
                r.close();
            } catch (IOException ignored) {
                // Closing a read-only handle has no consequence for the investigation.
            }
        }
    }
}
