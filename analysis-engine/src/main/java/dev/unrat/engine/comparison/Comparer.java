package dev.unrat.engine.comparison;

import dev.unrat.engine.findings.Finding;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.metadata.MetadataReader.Metadata;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.session.Investigation;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/** Compares a subject archive with a reference the user trusts. */
public final class Comparer {
    private Comparer() {}

    /** Status: added, removed, modified, rebuilt (same code, different bytes) or identical. */
    public record ClassDiff(String name, String status, String subjectId, String referenceId, long subjectSize, long referenceSize,
                            List<String> addedMethods, List<String> removedMethods) {}

    public record ResourceDiff(String path, String status, String subjectId, String referenceId, long subjectSize, long referenceSize) {}

    public record Change(String field, String subject, String reference) {}

    public record Result(String subjectSha, String referenceSha, boolean identicalFiles, Map<String, Integer> classCounts,
                         Map<String, Integer> resourceCounts, List<ClassDiff> classes, List<ResourceDiff> resources,
                         List<Change> metadata, List<Finding> newFindings, List<String> notes) {}

    public static Result compare(Investigation subject, Investigation reference) throws IOException {
        List<ClassDiff> classes = new ArrayList<>();
        Map<String, Integer> classCounts = counts();
        var ids = new TreeSet<>(subject.classes.keySet());
        ids.addAll(reference.classes.keySet());
        int renamed = 0;
        for (String id : ids) {
            ClassInfo a = subject.classes.get(id);
            ClassInfo b = reference.classes.get(id);
            String status = a == null ? "removed" : b == null ? "added" : a.sha256.equals(b.sha256) ? "identical"
                    : a.status == ClassInfo.Status.OK && b.status == ClassInfo.Status.OK && a.structure.equals(b.structure) ? "rebuilt" : "modified";
            classCounts.merge(status, 1, Integer::sum);
            if (status.equals("added") || status.equals("removed")) renamed++;
            if (status.equals("identical")) continue;
            List<String> plus = List.of();
            List<String> minus = List.of();
            if (status.equals("modified")) {
                var ma = members(a);
                var mb = members(b);
                plus = ma.stream().filter(m -> !mb.contains(m)).toList();
                minus = mb.stream().filter(m -> !ma.contains(m)).toList();
            }
            classes.add(new ClassDiff((a == null ? b : a).name, status, a == null ? null : a.id, b == null ? null : b.id,
                    a == null ? 0 : a.size, b == null ? 0 : b.size, plus, minus));
        }

        List<ResourceDiff> resources = new ArrayList<>();
        Map<String, Integer> resourceCounts = counts();
        Map<String, Investigation.Resource> ra = byId(subject);
        Map<String, Investigation.Resource> rb = byId(reference);
        var paths = new TreeSet<>(ra.keySet());
        paths.addAll(rb.keySet());
        for (String p : paths) {
            var a = ra.get(p);
            var b = rb.get(p);
            String status = a == null ? "removed" : b == null ? "added" : a.size() == b.size() && same(subject, reference, p) ? "identical" : "modified";
            resourceCounts.merge(status, 1, Integer::sum);
            if (!status.equals("identical")) {
                resources.add(new ResourceDiff(p, status, a == null ? null : p, b == null ? null : p, a == null ? 0 : a.size(), b == null ? 0 : b.size()));
            }
        }

        List<Finding> fresh = subject.findings.stream()
                .filter(f -> reference.findings.stream().noneMatch(r -> r.id().equals(f.id()))).toList();
        List<String> notes = new ArrayList<>();
        int identical = classCounts.get("identical");
        if (classCounts.get("rebuilt") > 0) {
            notes.add(classCounts.get("rebuilt") + " classes contain the same instructions and members in different bytes. A different compiler setting or debug option usually explains this.");
        }
        if (identical == 0 && renamed > 0 && renamed >= (subject.classes.size() + reference.classes.size()) * 0.6) {
            notes.add("Most class names differ between the files. They may use different mappings or obfuscation, or be unrelated projects, so class-by-class results mean little.");
        }
        if (!subject.complete() || !reference.complete()) notes.add("At least one archive was not fully analysed, so differences may be missing.");
        notes.add("A difference is not evidence of malware. Different versions of the same project differ too.");
        return new Result(subject.sha256, reference.sha256, subject.sha256.equals(reference.sha256), classCounts, resourceCounts,
                classes, resources, metadata(subject.metadata, reference.metadata), fresh, notes);
    }

    private static Map<String, Integer> counts() {
        Map<String, Integer> m = new HashMap<>();
        for (String s : List.of("added", "removed", "modified", "rebuilt", "identical")) m.put(s, 0);
        return m;
    }

    private static TreeSet<String> members(ClassInfo c) {
        TreeSet<String> s = new TreeSet<>();
        for (ClassInfo.MethodInfo m : c.methods) if (!m.synthesized) s.add(m.name + m.desc);
        return s;
    }

    private static Map<String, Investigation.Resource> byId(Investigation inv) {
        Map<String, Investigation.Resource> m = new HashMap<>();
        for (var r : inv.resources) m.put(r.id(), r);
        return m;
    }

    private static boolean same(Investigation a, Investigation b, String id) {
        try {
            return MessageDigest.isEqual(digest(a.bytes(id)), digest(b.bytes(id)));
        } catch (IOException ex) {
            // Unreadable content cannot be called identical.
            return false;
        }
    }

    private static byte[] digest(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static List<Change> metadata(Metadata a, Metadata b) {
        Map<String, String> left = flatten(a);
        Map<String, String> right = flatten(b);
        var keys = new TreeSet<>(left.keySet());
        keys.addAll(right.keySet());
        List<Change> out = new ArrayList<>();
        for (String k : keys) {
            String x = left.get(k);
            String y = right.get(k);
            if (x == null || !x.equals(y)) out.add(new Change(k, x, y));
        }
        return out;
    }

    private static Map<String, String> flatten(Metadata m) {
        Map<String, String> out = new TreeMap<>();
        for (MetadataReader.Mod mod : m.mods) {
            String p = "Mod " + mod.id + ": ";
            put(out, p + "version", mod.version);
            put(out, p + "name", mod.name);
            put(out, p + "authors", String.join(", ", mod.authors));
            put(out, p + "description", mod.description);
            put(out, p + "environment", mod.environment);
            for (var d : mod.dependencies) put(out, p + d.kind() + " " + d.id(), d.range() == null ? "any" : d.range());
        }
        m.entrypoints.forEach(e -> put(out, "Entrypoint " + e.key() + ": " + e.className(), "declared"));
        m.mixins.forEach(x -> put(out, "Mixin configuration " + x.file(), x.common().size() + x.client().size() + x.server().size() + " mixins"));
        m.manifest.forEach((k, v) -> put(out, "Manifest " + k, v));
        return out;
    }

    private static void put(Map<String, String> out, String key, String value) {
        if (value != null && !value.isEmpty()) out.put(key, value);
    }
}
