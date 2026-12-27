package dev.unrat.engine.graph;

import dev.unrat.engine.findings.Finding;
import dev.unrat.engine.findings.Finding.Severity;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.session.Investigation;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Builds bounded graph views of static references. Edges show what code refers to, not what ran. */
public final class GraphBuilder {
    /** {@code ref} is a class id, package name or resource id depending on {@code type}. */
    public record Node(String id, String type, String label, String detail, String ref, String member, String severity, int weight) {}

    /** Kind: call, reference, extends, implements, entrypoint, contains or resource. */
    public record Edge(String id, String source, String target, String kind, int count) {}

    /** {@code hidden} counts nodes left out by the limit. */
    public record Graph(String mode, List<Node> nodes, List<Edge> edges, int hidden) {}

    private final Investigation inv;
    private final int limit;
    private final Map<String, Node> nodes = new LinkedHashMap<>();
    private final Map<String, Edge> edges = new LinkedHashMap<>();
    private final Map<String, Severity> severities = new HashMap<>();
    private final Set<String> hidden = new HashSet<>();

    public GraphBuilder(Investigation inv, int limit) {
        this.inv = inv;
        this.limit = Math.max(10, Math.min(600, limit));
        for (Finding f : inv.findings) {
            if (f.classId() != null) severities.merge(f.classId(), f.severity(), (a, b) -> a.compareTo(b) <= 0 ? a : b);
        }
    }

    public Graph build(String mode, String focus, int depth) {
        switch (mode) {
            case "packages" -> packages(focus == null ? "" : focus);
            case "classes" -> classes(focus);
            case "methods" -> methods(focus);
            case "entrypoints" -> entrypoints();
            case "findings" -> findings();
            case "neighbourhood" -> neighbourhood(focus, Math.max(1, Math.min(3, depth)));
            default -> throw new IllegalArgumentException("Unknown graph mode");
        }
        return new Graph(mode, List.copyOf(nodes.values()), List.copyOf(edges.values()), hidden.size());
    }

    private static String apiCategory(String owner) {
        if (owner.startsWith("net/minecraft/") || owner.startsWith("com/mojang/")) return "Minecraft";
        if (owner.startsWith("net/fabricmc/") || owner.startsWith("net/minecraftforge/") || owner.startsWith("net/neoforged/")
                || owner.startsWith("org/quiltmc/") || owner.startsWith("org/spongepowered/")) return "Mod loader";
        if (owner.startsWith("android/telephony/") || owner.startsWith("android/provider/")) return "Messages and contacts";
        if (owner.startsWith("dalvik/system/") || owner.startsWith("System/Reflection/")) return "Reflection and loading";
        if (owner.startsWith("android/net/") || owner.startsWith("android/webkit/") || owner.startsWith("System/Net/") || owner.startsWith("UnityEngine/Networking/")) return "Network";
        if (owner.equals("ws2_32.dll") || owner.equals("winhttp.dll") || owner.equals("wininet.dll") || owner.equals("urlmon.dll")) return "Network";
        if (owner.startsWith("System/IO/")) return "Filesystem";
        if (owner.startsWith("System/Security/Cryptography/") || owner.equals("crypt32.dll") || owner.equals("bcrypt.dll")) return "Cryptography";
        if (owner.startsWith("System/Diagnostics/Process")) return "Process";
        if (owner.startsWith("Microsoft/Win32/")) return "Registry";
        if (owner.startsWith("android/")) return "Android";
        if (owner.startsWith("UnityEngine/")) return "Unity";
        if (owner.endsWith(".dll")) return "Windows";
        if (owner.equals("java/lang/Runtime") || owner.startsWith("java/lang/Process")) return "Process";
        if (owner.startsWith("java/net/") || owner.startsWith("javax/net/") || owner.startsWith("java/nio/channels/Socket")
                || owner.startsWith("io/netty/") || owner.startsWith("okhttp3/") || owner.startsWith("org/apache/http/")) return "Network";
        if (owner.startsWith("java/io/File") || owner.startsWith("java/nio/file/") || owner.equals("java/io/RandomAccessFile")) return "Filesystem";
        if (owner.startsWith("java/lang/reflect/") || owner.startsWith("java/lang/invoke/MethodHandle") || owner.equals("java/lang/ClassLoader")
                || owner.equals("java/net/URLClassLoader")) return "Reflection and loading";
        if (owner.startsWith("javax/crypto/")) return "Cryptography";
        if (owner.startsWith("com/sun/jna/") || owner.startsWith("java/lang/foreign/")) return "Native access";
        if (owner.startsWith("java/awt/") || owner.startsWith("javax/swing/")) return "Desktop";
        return null;
    }

    private Node put(Node n) {
        Node known = nodes.get(n.id);
        if (known != null) return known;
        if (nodes.size() >= limit) {
            hidden.add(n.id);
            return null;
        }
        nodes.put(n.id, n);
        return n;
    }

    private void link(Node a, Node b, String kind, int count) {
        if (a == null || b == null || a == b) return;
        String id = kind + ":" + a.id + ">" + b.id;
        edges.merge(id, new Edge(id, a.id, b.id, kind, count), (x, y) -> new Edge(id, x.source, x.target, kind, x.count + y.count));
    }

    private Node classNode(ClassInfo c) {
        Severity s = severities.get(c.id);
        String simple = c.name.substring(c.name.lastIndexOf('/') + 1);
        return put(new Node("class:" + c.id, "class", simple, c.kind(), c.id, null, s == null ? null : s.name(), c.methods.size()));
    }

    private Node api(String category) {
        return put(new Node("api:" + category, "api", category, "External API", null, null, null, 0));
    }

    private static String cut(String pkg, int depth) {
        int at = -1;
        for (int i = 0; i < depth; i++) {
            at = pkg.indexOf('/', at + 1);
            if (at < 0) return pkg;
        }
        return pkg.substring(0, at);
    }

    private void packages(String root) {
        List<ClassInfo> in = inv.all().stream().filter(c -> c.archive.isEmpty() || !c.language.equals("java") || inv.classes.size() < 4000)
                .filter(c -> root.isEmpty() || ClassInfo.packageOf(c.name).equals(root) || c.name.startsWith(root + "/")).toList();
        // Use the deepest grouping that still gives a readable number of packages.
        int depth = 1;
        for (int d = 12; d >= 1; d--) {
            int at = d;
            if (in.stream().map(c -> cut(ClassInfo.packageOf(c.name), at)).distinct().count() <= Math.min(limit, 48)) {
                depth = d;
                break;
            }
        }
        Map<String, List<ClassInfo>> groups = new LinkedHashMap<>();
        for (ClassInfo c : in) groups.computeIfAbsent(cut(ClassInfo.packageOf(c.name), depth), k -> new ArrayList<>()).add(c);
        Map<String, Node> byPackage = new HashMap<>();
        groups.entrySet().stream().sorted(Comparator.comparingInt(e -> -e.getValue().size())).forEach(e -> {
            Severity worst = e.getValue().stream().map(c -> severities.get(c.id)).filter(s -> s != null).min(Comparator.naturalOrder()).orElse(null);
            String label = e.getKey().isEmpty() ? "(default package)" : e.getKey().replace('/', '.');
            Node n = put(new Node("package:" + e.getKey(), "package", label, e.getValue().size() + " classes", e.getKey(), null,
                    worst == null ? null : worst.name(), e.getValue().size()));
            if (n != null) byPackage.put(e.getKey(), n);
        });
        for (ClassInfo c : in) {
            Node from = byPackage.get(cut(ClassInfo.packageOf(c.name), depth));
            if (from == null) continue;
            for (String r : c.references) {
                if (inv.byName.containsKey(r)) {
                    Node to = byPackage.get(cut(ClassInfo.packageOf(r), depth));
                    if (to != null) link(from, to, "reference", 1);
                } else {
                    String category = apiCategory(r);
                    if (category != null) link(from, api(category), "reference", 1);
                }
            }
        }
    }

    private void classes(String pkg) {
        String p = pkg == null ? "" : pkg;
        List<ClassInfo> in = inv.all().stream()
                .filter(c -> p.isEmpty() || ClassInfo.packageOf(c.name).equals(p) || c.name.startsWith(p + "/"))
                .filter(c -> !c.name.contains("$") || severities.containsKey(c.id))
                .sorted(Comparator.comparingInt((ClassInfo c) -> severities.containsKey(c.id) ? severities.get(c.id).ordinal() : 9)
                        .thenComparingInt(c -> -(inv.incoming(c.name).size() + c.references.size())))
                .toList();
        for (ClassInfo c : in) classNode(c);
        relations();
    }

    /** Adds every relation between class nodes already present. */
    private void relations() {
        for (Node n : List.copyOf(nodes.values())) {
            if (!n.type.equals("class")) continue;
            ClassInfo c = inv.classes.get(n.ref);
            Map<String, Integer> calls = new HashMap<>();
            for (MethodInfo m : c.methods) for (Call call : m.calls) calls.merge(call.owner(), 1, Integer::sum);
            for (String r : c.references) {
                ClassInfo t = inv.find(r, c.archive);
                Node to = t == null ? null : nodes.get("class:" + t.id);
                if (to == null) continue;
                String kind = r.equals(c.superName) ? "extends" : c.interfaces.contains(r) ? "implements" : calls.containsKey(r) ? "call" : "reference";
                link(n, to, kind, calls.getOrDefault(r, 1));
            }
        }
    }

    private Node methodNode(ClassInfo c, MethodInfo m) {
        String simple = c.name.substring(c.name.lastIndexOf('/') + 1);
        return put(new Node("method:" + c.id + "#" + m.name + m.desc, "method", m.name, simple, c.id, m.name + m.desc, null, m.instructions));
    }

    private void methods(String classId) {
        ClassInfo c = inv.classes.get(classId);
        if (c == null) throw new IllegalArgumentException("Select a class first");
        for (MethodInfo m : c.methods) if (!m.synthesized) methodNode(c, m);
        for (MethodInfo m : c.methods) {
            Node from = nodes.get("method:" + c.id + "#" + m.name + m.desc);
            if (from == null) continue;
            for (Call call : m.calls) {
                ClassInfo t = inv.find(call.owner(), c.archive);
                if (t != null) {
                    t.methods.stream().filter(x -> x.name.equals(call.name()) && x.desc.equals(call.desc())).findFirst()
                            .ifPresent(x -> link(from, methodNode(t, x), "call", 1));
                } else if (apiCategory(call.owner()) != null) {
                    link(from, api(apiCategory(call.owner())), "call", 1);
                }
            }
        }
        for (String name : inv.incoming(c.name)) {
            ClassInfo caller = inv.find(name, c.archive);
            if (caller == null || caller == c) continue;
            for (MethodInfo m : caller.methods) {
                for (Call call : m.calls) {
                    Node to = call.owner().equals(c.name) ? nodes.get("method:" + c.id + "#" + call.name() + call.desc()) : null;
                    if (to != null) link(methodNode(caller, m), to, "call", 1);
                }
            }
        }
    }

    private void entrypoints() {
        Node root = put(new Node("archive", "archive", inv.fileName, "Archive", null, null, null, 0));
        List<ClassInfo> starts = new ArrayList<>();
        for (MetadataReader.Entrypoint e : inv.metadata.entrypoints) {
            Node hook = put(new Node("entry:" + e.key(), "entrypoint", e.key(), e.source(), null, null, null, 0));
            link(root, hook, "contains", 1);
            ClassInfo c = e.classId() == null ? null : inv.classes.get(e.classId());
            if (c != null) {
                link(hook, classNode(c), "entrypoint", 1);
                starts.add(c);
            } else {
                link(hook, put(new Node("missing:" + e.className(), "missing", e.className(), "Not in this archive", null, null, null, 0)), "entrypoint", 1);
            }
        }
        for (Investigation.Nested n : inv.nested) {
            link(root, put(new Node("library:" + n.id(), "library", n.id().substring(n.id().lastIndexOf('/') + 1), n.classes() + " classes", n.id(), null, null, n.classes())), "contains", 1);
        }
        for (ClassInfo c : starts) expand(c, 40);
        relations();
    }

    private void expand(ClassInfo c, int cap) {
        int used = 0;
        for (String r : c.references) {
            ClassInfo t = inv.find(r, c.archive);
            if (t != null) {
                if (used++ < cap) classNode(t);
                else hidden.add("class:" + t.id);
            } else {
                String category = apiCategory(r);
                if (category != null) link(nodes.get("class:" + c.id), api(category), "reference", 1);
            }
        }
    }

    private void findings() {
        for (Finding f : inv.findings) {
            if (f.severity() == Severity.INFO || f.severity() == Severity.UNKNOWN) continue;
            if (f.classId() != null) {
                classNode(inv.classes.get(f.classId()));
                for (String r : f.related()) if (inv.classes.containsKey(r)) classNode(inv.classes.get(r));
            } else {
                for (Finding.Evidence e : f.evidence()) {
                    if (e.targetId() == null || inv.classes.containsKey(e.targetId())) continue;
                    put(new Node("resource:" + e.targetId(), "resource", e.targetId().substring(e.targetId().lastIndexOf('/') + 1),
                            f.title(), e.targetId(), null, f.severity().name(), 0));
                }
            }
        }
        for (Node n : List.copyOf(nodes.values())) {
            if (!n.type.equals("class")) continue;
            Set<String> categories = new LinkedHashSet<>();
            for (String r : inv.classes.get(n.ref).references) if (!inv.byName.containsKey(r) && apiCategory(r) != null) categories.add(apiCategory(r));
            for (String category : categories) link(n, api(category), "reference", 1);
        }
        relations();
    }

    private void neighbourhood(String classId, int depth) {
        ClassInfo start = inv.classes.get(classId);
        if (start == null) throw new IllegalArgumentException("Select a class first");
        List<ClassInfo> frontier = List.of(start);
        classNode(start);
        for (int d = 0; d < depth; d++) {
            List<ClassInfo> next = new ArrayList<>();
            for (ClassInfo c : frontier) {
                Set<String> names = new LinkedHashSet<>(inv.incoming(c.name));
                names.addAll(c.references);
                for (String name : names) {
                    ClassInfo t = inv.find(name, c.archive);
                    if (t != null && !nodes.containsKey("class:" + t.id) && classNode(t) != null) next.add(t);
                }
                for (String r : c.references) {
                    String category = inv.byName.containsKey(r) ? null : apiCategory(r);
                    if (category != null && d == 0) link(nodes.get("class:" + c.id), api(category), "reference", 1);
                }
            }
            frontier = next;
        }
        relations();
    }
}
