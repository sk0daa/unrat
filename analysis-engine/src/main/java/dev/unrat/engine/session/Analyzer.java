package dev.unrat.engine.session;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.FileKind;
import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.bytecode.ClassScanner;
import dev.unrat.engine.findings.FindingEngine;
import dev.unrat.engine.findings.StringClassifier;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.metadata.MetadataReader.Metadata;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.session.Investigation.Failure;
import dev.unrat.engine.session.Investigation.Location;
import dev.unrat.engine.session.Investigation.Nested;
import dev.unrat.engine.session.Investigation.Resource;
import dev.unrat.engine.session.Investigation.TextRef;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

/** Runs the import pipeline: hash, enumerate, read metadata, parse classes, evaluate findings. */
public final class Analyzer {
    private final Limits limits;
    private final Cancel cancel;
    private final Progress progress;
    private Investigation inv;
    private long expanded;
    private final List<String> pending = new ArrayList<>();

    private Analyzer(Limits limits, Cancel cancel, Progress progress) {
        this.limits = limits;
        this.cancel = cancel;
        this.progress = progress;
    }

    public static Investigation run(String id, Path file, String fileName, Limits limits, Cancel cancel, Progress progress)
            throws IOException {
        return new Analyzer(limits, cancel, progress).analyze(id, file, fileName);
    }

    private Investigation analyze(String id, Path file, String fileName) throws IOException {
        long started = System.nanoTime();
        long size = Files.size(file);
        if (size > limits.maxArchiveSize()) throw new ArchiveException("File exceeds the size limit", true);
        inv = new Investigation(id, fileName, size, hash(file, size), limits);
        boolean ok = false;
        try {
            ByteSource source = ByteSource.of(file);
            byte[] head = Arrays.copyOf(source.read(0, (int) Math.min(size, 16)), 16);
            if (FileKind.detect(head).equals("class")) {
                try (source) {
                    if (size > limits.maxClassSize()) throw new ArchiveException("Class exceeds the size limit", true);
                    String path = fileName.endsWith(".class") ? fileName : fileName + ".class";
                    inv.locations.put(path, new Location(null, null, source.read(0, (int) size)));
                    pending.add(path);
                }
            } else {
                enumerate(open(source), "", 0, inv.metadata);
            }
            inv.enumeratedClasses = pending.size();
            try {
                parse();
                cancel.check();
                progress.update("findings", 0, 1);
                inv.findings = FindingEngine.evaluate(inv, cancel);
                progress.update("findings", 1, 1);
            } catch (CancellationException ex) {
                // Whatever was parsed so far stays available and is labelled as incomplete.
                inv.cancelled = true;
                inv.findings = FindingEngine.evaluate(inv, new Cancel());
            }
            inv.durationMs = (System.nanoTime() - started) / 1_000_000;
            ok = true;
            return inv;
        } finally {
            if (!ok) inv.close();
        }
    }

    private ArchiveReader open(ByteSource source) throws IOException {
        try {
            ArchiveReader reader = new ArchiveReader(source, limits);
            inv.readers.add(reader);
            return reader;
        } catch (IOException ex) {
            source.close();
            throw ex;
        }
    }

    private String hash(Path file, long size) throws IOException {
        MessageDigest digest = sha();
        try (InputStream in = Files.newInputStream(file)) {
            byte[] buffer = new byte[1 << 20];
            long done = 0;
            int n;
            while ((n = in.read(buffer)) > 0) {
                cancel.check();
                digest.update(buffer, 0, n);
                progress.update("hashing", done += n, size);
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    private void enumerate(ArchiveReader reader, String prefix, int depth, Metadata metadata) throws IOException {
        String archive = prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 2);
        List<ArchiveReader.Entry> entries = reader.entries();
        List<ArchiveReader.Entry> archives = new ArrayList<>();
        List<ArchiveReader.Entry> metadataEntries = new ArrayList<>();
        Set<String> used = new HashSet<>();
        int done = 0;
        for (ArchiveReader.Entry e : entries) {
            cancel.check();
            if (depth == 0 && (++done & 127) == 0) progress.update("enumerating", done, entries.size());
            if (e.directory()) continue;
            String id = prefix + e.path();
            for (int n = 2; !used.add(id); n++) id = prefix + e.path() + "#" + n;
            inv.locations.put(id, new Location(reader, e, null));
            if (e.symlink()) continue;
            boolean named = e.path().endsWith(".class");
            if (named) {
                pending.add(id);
                continue;
            }
            byte[] head;
            try {
                head = reader.head(e, 4096);
            } catch (IOException ex) {
                inv.failures.add(failure(id, "read", ex));
                continue;
            }
            String kind = FileKind.detect(head);
            // A class under another extension is analysed like any other class.
            if (kind.equals("class")) pending.add(id);
            String ext = FileKind.extension(e.path());
            double entropy = 0;
            if (kind.equals("binary") && e.size() >= 4096 && e.size() <= (32L << 20) && account(id, e.size())) {
                try {
                    entropy = Math.round(FileKind.entropy(reader.read(e, 32L << 20)) * 100) / 100.0;
                } catch (IOException ex) {
                    inv.failures.add(failure(id, "read", ex));
                }
            }
            inv.resources.add(new Resource(id, archive, e.path(), e.size(), e.compressedSize(), kind, ext,
                    FileKind.mismatch(ext, kind), entropy));
            if (kind.equals("zip")) archives.add(e);
            if (MetadataReader.isMetadata(e.path())) metadataEntries.add(e);
            if (kind.equals("text") && e.size() < (2L << 20) && !e.path().startsWith("assets/minecraft/")) scanText(reader, e, id);
        }
        if (depth == 0) progress.update("enumerating", entries.size(), entries.size());

        // Mod descriptors first, so bundled-library metadata can attach to them.
        metadataEntries.sort((a, b) -> Boolean.compare(a.path().contains("jarjar"), b.path().contains("jarjar")));
        for (ArchiveReader.Entry e : metadataEntries) {
            try {
                MetadataReader.read(metadata, e.path(), reader.read(e, 4L << 20));
            } catch (IOException ex) {
                metadata.warnings.add(e.path() + ": " + ex.getMessage());
            }
        }

        Set<String> declared = new HashSet<>();
        metadata.mods.forEach(m -> declared.addAll(m.nested));
        for (ArchiveReader.Entry e : archives) {
            cancel.check();
            String id = prefix + e.path();
            boolean isDeclared = declared.contains(e.path());
            if (depth + 1 > limits.maxNesting()) {
                String reason = "Nesting depth limit reached";
                inv.failures.add(new Failure(id, "nested archive", reason, true));
                inv.nested.add(new Nested(id, depth + 1, e.size(), null, isDeclared, 0, reason));
                continue;
            }
            int before = pending.size();
            try {
                if (!account(id, e.size())) throw new ArchiveException("Expanded size limit reached", true);
                byte[] data = reader.read(e, limits.maxEntrySize());
                String sha = HexFormat.of().formatHex(sha().digest(data));
                Metadata inner = new Metadata();
                enumerate(open(ByteSource.of(data)), id + "!/", depth + 1, inner);
                inv.nestedMetadata.put(id, inner);
                inv.nested.add(new Nested(id, depth + 1, e.size(), sha, isDeclared, pending.size() - before, null));
            } catch (IOException ex) {
                inv.failures.add(failure(id, "nested archive", ex));
                inv.nested.add(new Nested(id, depth + 1, e.size(), null, isDeclared, pending.size() - before, ex.getMessage()));
            }
        }
    }

    private static Failure failure(String id, String stage, IOException ex) {
        String reason = ex instanceof ArchiveException ? ex.getMessage() : "Unreadable data (" + ex.getClass().getSimpleName() + ")";
        return new Failure(id, stage, reason, ex instanceof ArchiveException a && a.limit);
    }

    /** Records web addresses from readable resources, line by line. */
    private void scanText(ArchiveReader reader, ArchiveReader.Entry e, String id) {
        if (inv.texts.size() > 50_000 || !account(id, e.size())) return;
        try {
            int line = 0;
            for (String s : new String(reader.read(e, 2L << 20), StandardCharsets.UTF_8).split("\\R", 20_000)) {
                line++;
                var m = StringClassifier.URL.matcher(s.length() > 4096 ? s.substring(0, 4096) : s);
                while (m.find()) inv.texts.add(new TextRef(m.group(), id, line));
            }
        } catch (IOException ex) {
            inv.failures.add(failure(id, "read", ex));
        }
    }

    private boolean account(String id, long bytes) {
        if (expanded + bytes > limits.maxExpandedSize()) {
            inv.failures.add(new Failure(id, "read", "Expanded size limit reached", true));
            return false;
        }
        expanded += bytes;
        return true;
    }

    private void parse() throws IOException {
        int total = pending.size();
        AtomicInteger done = new AtomicInteger();
        int workers = Math.max(1, Math.min(8, Runtime.getRuntime().availableProcessors() - 1));
        ExecutorService pool = Executors.newFixedThreadPool(workers, r -> new Thread(null, r, "parse", 4L << 20));
        try {
            int batch = 64;
            List<Future<List<Object>>> futures = new ArrayList<>();
            for (int i = 0; i < total; i += batch) {
                List<String> ids = pending.subList(i, Math.min(total, i + batch));
                long size = 0;
                for (String id : ids) {
                    Location l = inv.locations.get(id);
                    size += l.entry() == null ? 0 : l.entry().size();
                }
                if (!account(ids.get(0), size)) break;
                futures.add(pool.submit(() -> {
                    List<Object> out = new ArrayList<>();
                    for (String id : ids) {
                        if (cancel.requested()) break;
                        out.add(scan(id));
                        int n = done.incrementAndGet();
                        if (n % 100 == 0 || n == total) progress.update("parsing", n, total);
                    }
                    return out;
                }));
            }
            for (Future<List<Object>> f : futures) {
                for (Object o : f.get()) {
                    if (o instanceof ClassInfo c) inv.classes.put(c.id, c);
                    else inv.failures.add((Failure) o);
                }
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new CancellationException("Interrupted");
        } catch (ExecutionException ex) {
            throw new IOException("Class parsing failed: " + ex.getCause(), ex.getCause());
        } finally {
            pool.shutdownNow();
        }
        index();
    }

    private Object scan(String id) {
        String archive = id.contains("!/") ? id.substring(0, id.lastIndexOf("!/")) : "";
        Location l = inv.locations.get(id);
        try {
            byte[] bytes = l.direct() != null ? l.direct() : l.reader().read(l.entry(), limits.maxClassSize());
            return ClassScanner.scan(id, archive, bytes);
        } catch (IOException ex) {
            return failure(id, "class", ex);
        }
    }

    private void index() {
        for (ClassInfo c : inv.classes.values()) inv.byName.computeIfAbsent(c.name, k -> new ArrayList<>(1)).add(c);
        for (ArchiveReader r : inv.readers) inv.anomalies.addAll(r.anomalies());
        resolve(inv.metadata, "");
        inv.nestedMetadata.forEach((path, m) -> resolve(m, path));
    }

    /** Links declared entrypoints to classes and adds those observed through mod annotations. */
    private void resolve(Metadata m, String archive) {
        List<MetadataReader.Entrypoint> all = new ArrayList<>();
        for (MetadataReader.Entrypoint e : m.entrypoints) {
            ClassInfo c = inv.find(e.className().replace('.', '/'), archive);
            all.add(new MetadataReader.Entrypoint(e.source(), e.key(), e.className(), e.member(), c == null ? null : c.id));
        }
        m.entrypoints.clear();
        m.entrypoints.addAll(all);
        for (ClassInfo c : inv.classes.values()) {
            if (!c.archive.equals(archive)) continue;
            for (String a : c.annotations) {
                if (a.equals("Lnet/minecraftforge/fml/common/Mod;") || a.equals("Lnet/neoforged/fml/common/Mod;")) {
                    m.loaders.add(a.contains("neoforged") ? "neoforge" : "forge");
                    if (m.entrypoints.stream().noneMatch(e -> c.id.equals(e.classId()))) {
                        m.entrypoints.add(new MetadataReader.Entrypoint("bytecode", "@Mod", c.name.replace('/', '.'), null, c.id));
                    }
                }
            }
        }
    }

    private static MessageDigest sha() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
