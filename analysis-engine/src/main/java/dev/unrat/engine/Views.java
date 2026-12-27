package dev.unrat.engine;

import dev.unrat.engine.android.BinaryXml;
import dev.unrat.engine.archive.FileKind;
import dev.unrat.engine.bytecode.BytecodePrinter;
import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.findings.Finding;
import dev.unrat.engine.findings.FindingEngine;
import dev.unrat.engine.findings.Redactor;
import dev.unrat.engine.findings.StringClassifier;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Text;
import dev.unrat.engine.session.Investigation;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.WeakHashMap;

/** Shapes investigation data into the JSON documents the desktop application consumes. */
final class Views {
    private Views() {}

    private static final int TEXT_PREVIEW = 512 << 10;
    private static final int IMAGE_PREVIEW = 8 << 20;
    private static final int HEX_PAGE = 4096;

    record ClassRow(String id, String archive, String name, String kind, String access, int methods, int fields, String status,
                    String severity, int findings, boolean entrypoint, boolean mixin, String language) {}

    static Map<String, Object> summary(Investigation inv) {
        Map<String, Object> m = brief(inv);
        Map<String, Finding.Severity> worst = new HashMap<>();
        Map<String, Integer> count = new HashMap<>();
        for (Finding f : inv.findings) {
            if (f.classId() == null) continue;
            worst.merge(f.classId(), f.severity(), (a, b) -> a.compareTo(b) <= 0 ? a : b);
            count.merge(f.classId(), 1, Integer::sum);
        }
        Set<String> entries = new HashSet<>();
        Set<String> mixins = new HashSet<>();
        List<MetadataReader.Metadata> all = new ArrayList<>(inv.nestedMetadata.values());
        all.add(inv.metadata);
        for (MetadataReader.Metadata meta : all) {
            meta.entrypoints.forEach(e -> { if (e.classId() != null) entries.add(e.classId()); });
        }
        for (ClassInfo c : inv.all()) if (c.annotations.contains("Lorg/spongepowered/asm/mixin/Mixin;")) mixins.add(c.id);
        List<ClassRow> rows = new ArrayList<>(inv.classes.size());
        for (ClassInfo c : inv.all()) {
            Finding.Severity s = worst.get(c.id);
            rows.add(new ClassRow(c.id, c.archive, c.name, c.kind(), BytecodePrinter.flags(c.access & 0xF7DF & ~0x0200, 'C').trim(),
                    c.methods.size(), c.fields.size(), c.status.name().toLowerCase(Locale.ROOT), s == null ? null : s.name(),
                    count.getOrDefault(c.id, 0), entries.contains(c.id), mixins.contains(c.id), c.language.equals("java") ? null : c.language));
        }
        m.put("classes", rows);
        m.put("resources", inv.resources);
        m.put("nested", inv.nested);
        m.put("nestedMetadata", inv.nestedMetadata);
        m.put("findings", inv.findings);
        m.put("failures", inv.failures);
        m.put("anomalies", inv.anomalies);
        m.put("observed", observed(inv));
        m.put("apps", inv.apps);
        m.put("programs", inv.programs);
        m.put("game", inv.game);
        return m;
    }

    /** Totals and metadata without per-class data; used for folder scans. */
    static Map<String, Object> brief(Investigation inv) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("session", inv.id);
        m.put("fileName", inv.fileName);
        m.put("sha256", inv.sha256);
        m.put("size", inv.size);
        m.put("engine", Main.VERSION);
        m.put("durationMs", inv.durationMs);
        m.put("complete", inv.complete());
        m.put("cancelled", inv.cancelled);
        String priority = FindingEngine.priority(inv.findings);
        // The rules read compiled code. Without any, "no findings" would sound like a result.
        m.put("priority", inv.enumeratedClasses == 0 && priority.equals("low") ? "unchecked" : priority);
        m.put("metadata", inv.metadata);
        Map<String, Integer> severity = new LinkedHashMap<>();
        for (Finding.Severity s : Finding.Severity.values()) severity.put(s.name(), 0);
        inv.findings.forEach(f -> severity.merge(f.severity().name(), 1, Integer::sum));
        m.put("severities", severity);
        long methods = 0;
        long instructions = 0;
        int partial = 0;
        int failed = 0;
        for (ClassInfo c : inv.all()) {
            if (c.status == ClassInfo.Status.PARTIAL) partial++;
            if (c.status == ClassInfo.Status.FAILED) failed++;
            for (MethodInfo x : c.methods) {
                if (x.synthesized) continue;
                methods++;
                instructions += x.instructions;
            }
        }
        int unread = inv.enumeratedClasses - inv.classes.size();
        m.put("counts", Map.of("classes", inv.enumeratedClasses, "parsed", inv.classes.size() - partial - failed, "partial", partial,
                "failed", failed + unread, "resources", inv.resources.size(), "nested", inv.nested.size(), "methods", methods, "instructions", instructions));
        m.put("topFindings", inv.findings.stream().filter(f -> f.severity().ordinal() <= 2).limit(5)
                .map(f -> Map.of("title", f.title(), "severity", f.severity().name(), "confidence", f.confidence().name())).toList());
        return m;
    }

    /** Facts taken from bytecode rather than from what the metadata says. */
    private static Map<String, Object> observed(Investigation inv) {
        Map<String, Integer> api = new TreeMap<>();
        Map<Integer, Integer> versions = new TreeMap<>();
        Map<String, String> prefixes = Map.of("net/fabricmc/", "Fabric API", "net/minecraftforge/", "Forge API", "net/neoforged/", "NeoForge API",
                "org/quiltmc/", "Quilt API", "org/spongepowered/asm/", "Mixin", "net/minecraft/", "Minecraft");
        for (ClassInfo c : inv.all()) {
            if (c.language.equals("java")) versions.merge(c.major, 1, Integer::sum);
            Set<String> seen = new HashSet<>();
            for (String r : c.references) {
                for (var e : prefixes.entrySet()) if (r.startsWith(e.getKey()) && seen.add(e.getKey())) api.merge(e.getValue(), 1, Integer::sum);
            }
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("api", api);
        m.put("classVersions", versions);
        return m;
    }

    static Map<String, Object> classDetail(Investigation inv, String id) throws IOException {
        ClassInfo c = inv.require(id);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", c.id);
        m.put("archive", c.archive);
        m.put("name", c.name);
        m.put("kind", c.kind());
        m.put("language", c.language);
        m.put("major", c.major);
        m.put("access", BytecodePrinter.flags(c.access & 0xF7DF & ~0x0200, 'C').trim());
        m.put("superName", c.superName);
        m.put("interfaces", c.interfaces);
        m.put("sourceFile", c.sourceFile);
        m.put("size", c.size);
        m.put("sha256", c.sha256);
        m.put("status", c.status.name().toLowerCase(Locale.ROOT));
        m.put("error", c.error);
        m.put("annotations", c.annotations);
        m.put("fields", c.fields.stream().map(f -> Map.of("name", f.name(), "desc", f.desc(), "access", BytecodePrinter.flags(f.access(), 'F').trim())).toList());
        m.put("methods", c.methods.stream().filter(x -> !x.synthesized).map(x -> Map.of("name", x.name, "desc", x.desc,
                "access", BytecodePrinter.flags(x.access, 'M').trim(), "instructions", x.instructions)).toList());
        List<Map<String, Object>> outgoing = new ArrayList<>();
        c.references.stream().sorted().forEach(r -> outgoing.add(reference(inv, r, c.archive)));
        m.put("references", outgoing);
        m.put("referencedBy", inv.incoming(c.name).stream().sorted().limit(2000).map(r -> reference(inv, r, c.archive)).toList());
        return m;
    }

    private static Map<String, Object> reference(Investigation inv, String name, String near) {
        ClassInfo t = inv.find(name, near);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("id", t == null ? null : t.id);
        return m;
    }

    static Map<String, Object> source(SourceDecompiler.Source s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("unit", s.unitId());
        m.put("text", s.text());
        m.put("error", s.error());
        m.put("lines", s.lines());
        // Lets the host restart a worker whose decompiler threads no longer respond.
        m.put("stuck", SourceDecompiler.stuck());
        // Arrays keep large files compact: start, length, type, declaration, owner, name, descriptor.
        m.put("tokens", s.tokens().stream().map(t -> Arrays.asList(t.start(), t.length(), t.type(), t.declaration() ? 1 : 0, t.owner(), t.name(), t.desc())).toList());
        return m;
    }

    static Map<String, Object> bytecode(Investigation inv, String id) throws IOException {
        var text = inv.code.get(inv.require(id).id);
        BytecodePrinter.Listing l = text != null ? text.listing() : BytecodePrinter.print(inv.bytes(id), inv.require(id));
        return Map.of("text", l.text(), "anchors", l.anchors().stream().map(a -> List.of(a.method(), a.desc(), a.offset(), a.line())).toList());
    }

    static Map<String, Object> resource(Investigation inv, String id, long offset, boolean hex) throws IOException {
        Investigation.Resource r = inv.resources.stream().filter(x -> x.id().equals(id)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("No such resource"));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("kind", r.kind());
        m.put("size", r.size());
        if (!hex && r.kind().equals("axml") && r.size() < (32 << 20)) {
            // Android stores XML files in a compiled form. This is what they say.
            try {
                String text = BinaryXml.print(BinaryXml.parse(inv.bytes(id)), inv.tables.get(r.archive()));
                m.put("mode", "text");
                m.put("text", text.length() > TEXT_PREVIEW ? text.substring(0, TEXT_PREVIEW) : text);
                m.put("truncated", text.length() > TEXT_PREVIEW);
                return m;
            } catch (IOException | RuntimeException ex) {
                // Damaged on purpose or by accident. The bytes can still be looked at.
            }
        }
        if (!hex && r.kind().equals("text")) {
            byte[] data = inv.head(id, TEXT_PREVIEW);
            m.put("mode", "text");
            m.put("text", new String(data, StandardCharsets.UTF_8));
            m.put("truncated", r.size() > data.length);
            return m;
        }
        if (!hex && (r.kind().equals("png") || r.kind().equals("jpeg")) && r.size() <= IMAGE_PREVIEW) {
            byte[] data = inv.bytes(id);
            int[] size = dimensions(data, r.kind());
            if (size != null && size[0] > 0 && size[1] > 0 && (long) size[0] * size[1] <= 64_000_000L) {
                m.put("mode", "image");
                m.put("width", size[0]);
                m.put("height", size[1]);
                m.put("data", Base64.getEncoder().encodeToString(data));
                return m;
            }
        }
        long start = Math.max(0, offset - offset % 16);
        byte[] data = inv.head(id, (int) Math.min(Integer.MAX_VALUE - 8L, Math.min(inv.limits.maxEntrySize(), start + HEX_PAGE)));
        byte[] page = start >= data.length ? new byte[0] : Arrays.copyOfRange(data, (int) start, data.length);
        m.put("mode", "hex");
        m.put("offset", start);
        m.put("page", HEX_PAGE);
        m.put("data", Base64.getEncoder().encodeToString(page));
        return m;
    }

    /** Reads image dimensions from the header so oversized images are never decoded. */
    private static int[] dimensions(byte[] d, String kind) {
        if (kind.equals("png")) return d.length < 24 ? null : new int[] {i32(d, 16), i32(d, 20)};
        int i = 2;
        while (i + 9 < d.length && (d[i] & 0xFF) == 0xFF) {
            int marker = d[i + 1] & 0xFF;
            if (marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC) {
                return new int[] {(d[i + 7] & 0xFF) << 8 | d[i + 8] & 0xFF, (d[i + 5] & 0xFF) << 8 | d[i + 6] & 0xFF};
            }
            i += 2 + ((d[i + 2] & 0xFF) << 8 | d[i + 3] & 0xFF);
        }
        return null;
    }

    private static int i32(byte[] d, int i) {
        return (d[i] & 0xFF) << 24 | (d[i + 1] & 0xFF) << 16 | (d[i + 2] & 0xFF) << 8 | d[i + 3] & 0xFF;
    }

    private record Place(String classId, String className, String method, String desc, Integer offset, Integer line, String resource) {}

    private static final class StringRow {
        String category;
        final List<Place> places = new ArrayList<>();
        int count;
    }

    private static final Map<Investigation, Map<String, StringRow>> STRING_INDEX = Collections.synchronizedMap(new WeakHashMap<>());

    private static Map<String, StringRow> index(Investigation inv) {
        return STRING_INDEX.computeIfAbsent(inv, k -> {
            Map<String, StringRow> map = new TreeMap<>();
            for (ClassInfo c : inv.all()) {
                for (MethodInfo m : c.methods) {
                    for (Text t : m.strings) {
                        add(map, t.value(), new Place(c.id, c.name, m.name, m.desc, t.offset() < 0 ? null : t.offset(), t.line() < 0 ? null : t.line(), null));
                    }
                }
            }
            for (Investigation.TextRef t : inv.texts) add(map, t.value(), new Place(null, null, null, null, null, t.line(), t.resourceId()));
            return map;
        });
    }

    private static void add(Map<String, StringRow> map, String value, Place place) {
        StringRow r = map.computeIfAbsent(value, k -> new StringRow());
        if (r.category == null) r.category = StringClassifier.classify(value);
        r.count++;
        if (r.places.size() < 50) r.places.add(place);
    }

    static Map<String, Object> strings(Investigation inv, String query, String category, int offset, int limit, boolean reveal) {
        String q = query.toLowerCase(Locale.ROOT);
        Map<String, Integer> counts = new TreeMap<>();
        List<Map<String, Object>> items = new ArrayList<>();
        Map<String, List<String>> byClass = new HashMap<>();
        for (Finding f : inv.findings) {
            for (Finding.Evidence e : f.evidence()) if (e.kind().equals("string")) byClass.computeIfAbsent(e.targetId() + e.offset(), k -> new ArrayList<>()).add(f.id());
        }
        int total = 0;
        for (var e : index(inv).entrySet()) {
            StringRow r = e.getValue();
            if (!q.isEmpty() && !e.getKey().toLowerCase(Locale.ROOT).contains(q)) continue;
            counts.merge(r.category, 1, Integer::sum);
            if (!category.isEmpty() && !category.equals(r.category)) continue;
            if (total++ < offset || items.size() >= Math.min(limit, 1000)) continue;
            String shown = reveal ? e.getKey() : Redactor.redact(e.getKey());
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("value", shown.length() > 600 ? shown.substring(0, 600) + "..." : shown);
            m.put("length", e.getKey().length());
            m.put("redacted", !reveal && Redactor.isSensitive(e.getKey()));
            m.put("category", r.category);
            m.put("count", r.count);
            m.put("places", r.places);
            Set<String> findings = new HashSet<>();
            for (Place p : r.places) if (p.classId() != null && p.offset() != null) findings.addAll(byClass.getOrDefault(p.classId() + p.offset(), List.of()));
            m.put("findings", findings);
            items.add(m);
        }
        return Map.of("total", total, "counts", counts, "items", items);
    }

    static Map<String, Object> search(Investigation inv, String query, int limit) {
        String q = query.toLowerCase(Locale.ROOT);
        String path = q.replace('.', '/');
        List<Map<String, Object>> out = new ArrayList<>();
        if (q.isEmpty()) return Map.of("items", out, "truncated", false);
        int cap = Math.min(limit, 1000);
        // Exact and prefix matches on the simple name come first.
        inv.all().stream().filter(c -> c.name.toLowerCase(Locale.ROOT).contains(path))
                .sorted(java.util.Comparator.comparingInt((ClassInfo c) -> rank(c, path)).thenComparing(c -> c.name)).limit(cap)
                .forEach(c -> out.add(hit("class", c, c.name.replace('/', '.'), null, null, null)));
        outer:
        for (ClassInfo c : inv.all()) {
            for (MethodInfo m : c.methods) {
                if (out.size() >= cap) break outer;
                if (!m.synthesized && m.name.toLowerCase(Locale.ROOT).contains(q)) out.add(hit("method", c, m.name, m.name, m.desc, null));
                for (Text t : m.strings) {
                    if (out.size() < cap && t.value().toLowerCase(Locale.ROOT).contains(q)) {
                        String s = Redactor.redact(t.value());
                        out.add(hit("string", c, s.length() > 200 ? s.substring(0, 200) : s, m.name, m.desc, t.offset() < 0 ? null : t.offset()));
                    }
                }
            }
            for (ClassInfo.FieldInfo f : c.fields) {
                if (out.size() < cap && f.name().toLowerCase(Locale.ROOT).contains(q)) out.add(hit("field", c, f.name(), f.name(), f.desc(), null));
            }
        }
        for (Investigation.Resource r : inv.resources) {
            if (out.size() < cap && r.path().toLowerCase(Locale.ROOT).contains(q)) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("type", "resource");
                m.put("label", r.path());
                m.put("resource", r.id());
                out.add(m);
            }
        }
        return Map.of("items", out, "truncated", out.size() >= cap);
    }

    private static int rank(ClassInfo c, String q) {
        String simple = c.name.substring(c.name.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        return simple.equals(q) ? 0 : simple.startsWith(q) ? 1 : simple.contains(q) ? 2 : 3;
    }

    private static Map<String, Object> hit(String type, ClassInfo c, String label, String member, String desc, Integer offset) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("type", type);
        m.put("label", label);
        m.put("classId", c.id);
        m.put("className", c.name);
        m.put("member", member);
        m.put("desc", desc);
        m.put("offset", offset);
        return m;
    }

    static Map<String, Object> references(Investigation inv, String owner, String name, String desc, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        Collection<ClassInfo> candidates = inv.all();
        for (ClassInfo c : candidates) {
            if (!c.name.equals(owner) && !c.references.contains(owner)) continue;
            boolean found = false;
            for (MethodInfo m : c.methods) {
                for (List<Call> list : List.of(m.calls, m.fieldRefs)) {
                    for (Call call : list) {
                        if (!call.owner().equals(owner) || name != null && !call.name().equals(name) || desc != null && !call.desc().equals(desc)) continue;
                        if (name == null && c.name.equals(owner)) continue;
                        found = true;
                        if (out.size() < limit) {
                            Map<String, Object> h = hit(list == m.calls ? "call" : "field access", c, owner.replace('/', '.') + "." + call.name(), m.name, m.desc, call.offset() < 0 ? null : call.offset());
                            h.put("line", call.line() < 0 ? null : call.line());
                            out.add(h);
                        }
                    }
                }
            }
            if (!found && name == null && !c.name.equals(owner) && out.size() < limit) {
                out.add(hit("type", c, owner.replace('/', '.'), null, null, null));
            }
        }
        return Map.of("items", out, "truncated", out.size() >= limit);
    }
}
