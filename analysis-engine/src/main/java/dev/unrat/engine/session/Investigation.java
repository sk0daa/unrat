package dev.unrat.engine.session;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.findings.Finding;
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

/** In-memory model of one opened archive. Content is re-read from the archive on demand. */
public final class Investigation implements Closeable {
    public record Resource(String id, String archive, String path, long size, long compressed, String kind,
                           String extension, boolean mismatch, double entropy) {}

    public record Nested(String id, int depth, long size, String sha256, boolean declared, int classes, String error) {}

    public record Failure(String id, String stage, String reason, boolean limit) {}

    public record TextRef(String value, String resourceId, int line) {}

    record Location(ArchiveReader reader, ArchiveReader.Entry entry, byte[] direct) {}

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
    public List<Finding> findings = List.of();
    public boolean cancelled;
    public long durationMs;
    public int enumeratedClasses;

    final Map<String, Location> locations = new HashMap<>();
    final List<ArchiveReader> readers = new ArrayList<>();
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
        return l.direct != null ? l.direct : l.reader.read(l.entry, limits.maxEntrySize());
    }

    public byte[] head(String entryId, int length) throws IOException {
        Location l = locations.get(entryId);
        if (l == null) throw new ArchiveException("No such entry");
        if (l.direct != null) return Arrays.copyOf(l.direct, Math.min(length, l.direct.length));
        return l.reader.head(l.entry, length);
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

    public Collection<ClassInfo> all() {
        return classes.values();
    }

    public boolean complete() {
        return !cancelled && failures.isEmpty()
                && classes.values().stream().allMatch(c -> c.status == ClassInfo.Status.OK);
    }

    @Override
    public void close() {
        for (ArchiveReader r : readers) {
            try {
                r.close();
            } catch (IOException ignored) {
                // Closing a read-only handle has no consequence for the investigation.
            }
        }
    }
}
