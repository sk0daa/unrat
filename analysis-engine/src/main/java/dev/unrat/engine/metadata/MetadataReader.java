package dev.unrat.engine.metadata;

import com.fasterxml.jackson.databind.JsonNode;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.findings.Redactor;
import dev.unrat.engine.models.Json;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.Manifest;

/** Parses the metadata an archive declares about itself. Every value here is an unverified claim. */
public final class MetadataReader {
    private MetadataReader() {}

    public record Dependency(String id, String range, String kind) {}

    public static final class Mod {
        public String loader;
        public String file;
        public String id;
        public String name;
        public String version;
        public String description;
        public String license;
        public String minecraft;
        public String environment;
        public List<String> authors = new ArrayList<>();
        public List<Dependency> dependencies = new ArrayList<>();
        public List<String> nested = new ArrayList<>();
    }

    /** {@code key} is the loader's name for the hook, such as "client" or "Main-Class". */
    public record Entrypoint(String source, String key, String className, String member, String classId) {}

    public record MixinConfig(String file, String pkg, String plugin, List<String> client, List<String> common, List<String> server, boolean required) {}

    public record Access(String file, String type, int entries, List<String> sample) {}

    public static final class Metadata {
        public final Set<String> loaders = new LinkedHashSet<>();
        public final List<Mod> mods = new ArrayList<>();
        public final Map<String, String> manifest = new LinkedHashMap<>();
        public final List<Entrypoint> entrypoints = new ArrayList<>();
        public final List<MixinConfig> mixins = new ArrayList<>();
        public final List<Access> access = new ArrayList<>();
        public final List<String> warnings = new ArrayList<>();
    }

    /** Paths worth handing to {@link #read}. */
    public static boolean isMetadata(String path) {
        return switch (path) {
            case "fabric.mod.json", "quilt.mod.json", "META-INF/mods.toml", "META-INF/neoforge.mods.toml", "mcmod.info",
                    "META-INF/MANIFEST.MF", "META-INF/accesstransformer.cfg", "META-INF/jarjar/metadata.json" -> true;
            default -> path.startsWith("META-INF/services/") || path.endsWith(".accesswidener") || path.endsWith(".classtweaker")
                    || path.endsWith("_at.cfg") || (path.endsWith(".json") && path.contains("mixin") && !path.contains("assets/"));
        };
    }

    public static void read(Metadata out, String path, byte[] data) {
        try {
            switch (path) {
                case "fabric.mod.json" -> fabric(out, path, Json.LENIENT.readTree(data));
                case "quilt.mod.json" -> quilt(out, path, Json.LENIENT.readTree(data));
                case "META-INF/mods.toml" -> forge(out, path, "forge", Json.TOML.readTree(data));
                case "META-INF/neoforge.mods.toml" -> forge(out, path, "neoforge", Json.TOML.readTree(data));
                case "mcmod.info" -> legacy(out, path, Json.LENIENT.readTree(data));
                case "META-INF/MANIFEST.MF" -> manifest(out, data);
                case "META-INF/jarjar/metadata.json" -> jarJar(out, Json.LENIENT.readTree(data));
                default -> other(out, path, data);
            }
        } catch (IOException | RuntimeException ex) {
            out.warnings.add(path + " could not be parsed: " + ex.getClass().getSimpleName());
        }
    }

    private static void fabric(Metadata out, String path, JsonNode n) {
        Mod m = mod(out, "fabric", path);
        m.id = text(n, "id");
        m.version = text(n, "version");
        m.name = text(n, "name");
        m.description = text(n, "description");
        m.license = join(n.path("license"));
        m.environment = n.path("environment").asText("*");
        for (JsonNode a : n.path("authors")) m.authors.add(clean(a.isTextual() ? a.asText() : a.path("name").asText()));
        for (String kind : List.of("depends", "recommends", "suggests", "breaks", "conflicts")) {
            n.path(kind).properties().forEach(e -> dependency(m, e.getKey(), join(e.getValue()), kind));
        }
        for (JsonNode j : n.path("jars")) m.nested.add(clean(j.path("file").asText()));
        n.path("entrypoints").properties().forEach(e -> {
            for (JsonNode v : list(e.getValue())) entry(out, path, e.getKey(), v.isTextual() ? v.asText() : v.path("value").asText());
        });
    }

    private static void quilt(Metadata out, String path, JsonNode root) {
        JsonNode n = root.path("quilt_loader");
        Mod m = mod(out, "quilt", path);
        m.id = text(n, "id");
        m.version = text(n, "version");
        JsonNode meta = n.path("metadata");
        m.name = text(meta, "name");
        m.description = text(meta, "description");
        m.license = join(meta.path("license"));
        m.environment = root.path("minecraft").path("environment").asText("*");
        meta.path("contributors").properties().forEach(e -> m.authors.add(clean(e.getKey())));
        for (String kind : List.of("depends", "breaks")) {
            for (JsonNode d : list(n.path(kind))) {
                if (d.isTextual()) dependency(m, d.asText(), "*", kind);
                else dependency(m, d.path("id").asText(), join(d.path("versions")), kind);
            }
        }
        for (JsonNode j : n.path("jars")) m.nested.add(clean(j.asText()));
        n.path("entrypoints").properties().forEach(e -> {
            for (JsonNode v : list(e.getValue())) entry(out, path, e.getKey(), v.isTextual() ? v.asText() : v.path("value").asText());
        });
    }

    private static void forge(Metadata out, String path, String loader, JsonNode root) {
        for (JsonNode n : root.path("mods")) {
            Mod m = mod(out, loader, path);
            m.id = text(n, "modId");
            m.version = text(n, "version");
            m.name = text(n, "displayName");
            m.description = text(n, "description");
            m.license = text(root, "license");
            if (n.has("authors")) m.authors.add(join(n.path("authors")));
            for (JsonNode d : list(root.path("dependencies").path(m.id == null ? "" : m.id))) {
                String kind = d.has("type") ? d.path("type").asText() : d.path("mandatory").asBoolean(true) ? "required" : "optional";
                dependency(m, d.path("modId").asText(), d.path("versionRange").asText(""), kind);
            }
        }
    }

    private static void legacy(Metadata out, String path, JsonNode root) {
        for (JsonNode n : root.isArray() ? root : root.path("modList")) {
            Mod m = mod(out, "forge", path);
            m.id = text(n, "modid");
            m.name = text(n, "name");
            m.version = text(n, "version");
            m.description = text(n, "description");
            m.minecraft = text(n, "mcversion");
            for (JsonNode a : n.has("authorList") ? n.path("authorList") : n.path("authors")) m.authors.add(clean(a.asText()));
            for (JsonNode d : n.path("dependencies")) dependency(m, d.asText(), "", "required");
        }
    }

    private static void manifest(Metadata out, byte[] data) throws IOException {
        Manifest mf = new Manifest(new ByteArrayInputStream(data));
        mf.getMainAttributes().forEach((k, v) -> {
            if (out.manifest.size() < 200) out.manifest.put(clean(k.toString()), cut(Redactor.redact(clean(v.toString())), 2000));
        });
        for (String key : List.of("Main-Class", "Premain-Class", "Agent-Class", "Launcher-Agent-Class", "FMLCorePlugin", "TweakClass")) {
            String v = mf.getMainAttributes().getValue(key);
            if (v != null) entry(out, "META-INF/MANIFEST.MF", key, v.trim());
        }
    }

    private static void jarJar(Metadata out, JsonNode n) {
        Mod target = out.mods.isEmpty() ? null : out.mods.get(0);
        for (JsonNode j : n.path("jars")) {
            if (target == null) {
                target = mod(out, "forge", "META-INF/jarjar/metadata.json");
                target.name = "Bundled libraries";
            }
            target.nested.add(clean(j.path("path").asText()));
        }
    }

    private static void other(Metadata out, String path, byte[] data) throws IOException {
        String text = new String(data, StandardCharsets.UTF_8);
        if (path.startsWith("META-INF/services/")) {
            for (String line : text.split("\\R")) {
                String s = line.replaceFirst("#.*", "").trim();
                if (!s.isEmpty()) entry(out, path, "service " + path.substring(18), s);
            }
        } else if (path.endsWith(".json")) {
            JsonNode n = Json.LENIENT.readTree(data);
            if (n.has("package") && (n.has("mixins") || n.has("client") || n.has("server") || n.has("plugin"))) {
                MixinConfig c = new MixinConfig(path, text(n, "package"), text(n, "plugin"),
                        strings(n.path("client")), strings(n.path("mixins")), strings(n.path("server")), n.path("required").asBoolean(false));
                out.mixins.add(c);
                if (c.plugin() != null) entry(out, path, "mixin plugin", c.plugin());
            }
        } else {
            List<String> lines = new ArrayList<>();
            int count = 0;
            for (String line : text.split("\\R")) {
                String s = line.replaceFirst("#.*", "").trim();
                if (s.isEmpty()) continue;
                count++;
                if (lines.size() < 200) lines.add(clean(s));
            }
            boolean transformer = path.endsWith(".cfg");
            out.access.add(new Access(path, transformer ? "access transformer" : "access widener", transformer ? count : Math.max(0, count - 1), lines));
        }
    }

    private static Mod mod(Metadata out, String loader, String path) {
        Mod m = new Mod();
        m.loader = loader;
        m.file = path;
        out.loaders.add(loader);
        out.mods.add(m);
        return m;
    }

    private static void dependency(Mod m, String id, String range, String kind) {
        m.dependencies.add(new Dependency(clean(id), clean(range), kind));
        if (id.equals("minecraft") && (kind.equals("depends") || kind.equals("required"))) m.minecraft = clean(range);
    }

    /** Accepts "pkg.Class", "pkg.Class::member" and the "adapter:value" form. */
    private static void entry(Metadata out, String source, String key, String value) {
        if (value == null || value.isBlank() || out.entrypoints.size() > 2000) return;
        String[] parts = value.split("::", 2);
        out.entrypoints.add(new Entrypoint(source, key, clean(parts[0].trim()), parts.length > 1 ? clean(parts[1]) : null, null));
    }

    private static Iterable<JsonNode> list(JsonNode n) {
        return n.isArray() ? n : n.isMissingNode() || n.isNull() ? List.of() : List.of(n);
    }

    private static List<String> strings(JsonNode n) {
        List<String> r = new ArrayList<>();
        for (JsonNode v : n) r.add(clean(v.asText()));
        return r;
    }

    private static String join(JsonNode n) {
        if (n.isArray()) return String.join(" || ", strings(n));
        return n.isMissingNode() || n.isNull() ? null : clean(n.isValueNode() ? n.asText() : n.toString());
    }

    private static String text(JsonNode n, String key) {
        JsonNode v = n.path(key);
        return v.isMissingNode() || v.isNull() ? null : cut(clean(v.isValueNode() ? v.asText() : v.toString()), 4000);
    }

    private static String cut(String s, int max) {
        return s.length() > max ? s.substring(0, max) + "..." : s;
    }

    /** Keeps line breaks but escapes other control characters. */
    private static String clean(String s) {
        if (s == null) return null;
        StringBuilder b = new StringBuilder();
        for (String line : s.split("\\R", -1)) {
            if (!b.isEmpty()) b.append('\n');
            b.append(ArchiveReader.printable(line.replace('\t', ' ')));
        }
        return b.toString();
    }
}
