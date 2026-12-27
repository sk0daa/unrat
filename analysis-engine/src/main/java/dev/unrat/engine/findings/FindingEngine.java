package dev.unrat.engine.findings;

import static dev.unrat.engine.findings.Signal.*;

import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.FileKind;
import dev.unrat.engine.findings.Finding.Confidence;
import dev.unrat.engine.findings.Finding.Evidence;
import dev.unrat.engine.findings.Finding.Severity;
import dev.unrat.engine.findings.SignalScanner.Hit;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.session.Cancel;
import dev.unrat.engine.session.Investigation;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Evaluates rules over signals. Severity depends on which behaviours occur together and how close
 * they are: in one method, in one class (including inner classes), or in directly linked classes.
 */
public final class FindingEngine {
    private static final int MAX_FINDINGS = 3000;

    /** Widely shaded packages. Names can be forged, so this lowers noise but never hides evidence. */
    private static final List<String> LIBRARIES = List.of(
            "org/apache/", "com/google/", "org/slf4j/", "org/objectweb/asm/", "org/spongepowered/", "com/llamalad7/", "kotlin/",
            "kotlinx/", "org/jetbrains/", "io/netty/", "com/sun/jna/", "org/lwjgl/", "it/unimi/", "okhttp3/", "okio/", "org/json/",
            "com/fasterxml/", "javassist/", "net/bytebuddy/", "org/java_websocket/", "org/yaml/", "org/luaj/", "org/mozilla/",
            "org/joml/", "net/fabricmc/", "net/minecraftforge/", "net/neoforged/", "org/quiltmc/", "cpw/mods/", "net/minecraft/",
            "com/mojang/", "org/graalvm/", "com/oracle/truffle/", "org/bouncycastle/", "scala/", "groovy/", "org/reflections/",
            "org/eclipse/", "androidx/", "android/support/", "com/unity3d/", "com/unity/", "com/epicgames/", "org/khronos/", "com/facebook/", "com/oculus/", "org/godotengine/",
            "System/", "Microsoft/", "UnityEngine/", "UnityEditor/", "Unity/", "TMPro/", "Mono/", "Newtonsoft/", "Internal/Cryptography/", "Interop$", "Oculus/", "OVR/", "Meta/", "Photon/", "ExitGames/", "Steamworks/", "DG/Tweening/", "Valve/",
            "io/github/classgraph/", "nonapi/io/github/classgraph/", "org/sqlite/", "com/github/luben/", "org/jsoup/");
    private static final List<String> SHADED = List.of("/shadow/", "/shaded/", "/repackage/", "/relocated/");

    private enum Range { METHOD, CLASS, LINKED }

    /** A top-level class together with its inner classes. */
    private static final class Group {
        final List<ClassInfo> classes = new ArrayList<>();
        final Map<Signal, List<Hit>> hits = new EnumMap<>(Signal.class);
        final Set<Group> links = new LinkedHashSet<>();
        boolean library;

        List<Hit> of(Signal... signals) {
            List<Hit> out = new ArrayList<>();
            for (Signal s : signals) out.addAll(hits.getOrDefault(s, List.of()));
            return out;
        }

        boolean has(Signal s) {
            return hits.containsKey(s);
        }
    }

    private record Near(Range range, List<Hit> hits) {
        boolean direct() {
            return range != Range.LINKED;
        }
    }

    private final Investigation inv;
    private final Cancel cancel;
    private final Map<String, Group> groups = new LinkedHashMap<>();
    private final Map<MethodInfo, String> startup = new IdentityHashMap<>();
    private final List<Finding> out = new ArrayList<>();

    private FindingEngine(Investigation inv, Cancel cancel) {
        this.inv = inv;
        this.cancel = cancel;
    }

    public static List<Finding> evaluate(Investigation inv, Cancel cancel) {
        FindingEngine e = new FindingEngine(inv, cancel);
        e.collect();
        e.traceStartup();
        for (Group g : e.groups.values()) {
            cancel.check();
            if (!g.hits.isEmpty()) e.code(g);
        }
        e.networkOverview();
        e.resources();
        e.archive();
        new SystemRules(e, inv).evaluate();
        e.out.sort(Comparator.comparing(Finding::severity).thenComparing(Finding::confidence)
                .thenComparing(f -> f.className() == null ? "" : f.className()).thenComparing(Finding::rule));
        return List.copyOf(e.out.subList(0, Math.min(MAX_FINDINGS, e.out.size())));
    }

    public static boolean isLibrary(String internalName) {
        for (String p : LIBRARIES) if (internalName.startsWith(p)) return true;
        for (String p : SHADED) if (internalName.contains(p)) return true;
        return false;
    }

    private static String key(ClassInfo c) {
        return c.archive + "!" + c.topLevel();
    }

    /** Whether a text found in a compiled file is worth keeping in any case. */
    public static boolean matters(String s) {
        return SignalScanner.matters(s);
    }

    public static List<Investigation.FileHit> script(String id, int line, String text) {
        return SignalScanner.script(id, line, text);
    }

    /** A text the way it may be shown, without secrets. */
    public static String shown(String s) {
        return SignalScanner.quote(s);
    }

    private void collect() {
        for (ClassInfo c : inv.all()) {
            cancel.check();
            // Machine code and loose texts do not say what belongs together, so they have rules of their own.
            if (c.language.equals("native") || c.language.equals("il2cpp")) continue;
            Group g = groups.computeIfAbsent(key(c), k -> new Group());
            g.classes.add(c);
            g.library = isLibrary(c.name);
            for (Hit h : SignalScanner.scan(c)) g.hits.computeIfAbsent(h.signal(), k -> new ArrayList<>()).add(h);
        }
        for (Group g : groups.values()) {
            for (ClassInfo c : g.classes) {
                for (String r : c.references) {
                    ClassInfo target = inv.find(r, c.archive);
                    Group t = target == null ? null : groups.get(key(target));
                    if (t != null && t != g) g.links.add(t);
                }
            }
        }
    }

    private record Step(ClassInfo owner, MethodInfo method, int depth, String origin) {}

    private static final Set<String> HOOKS = Set.of("<init>", "<clinit>", "onInitialize", "onInitializeClient", "onInitializeServer",
            "onPreLaunch", "main", "Main", "attachBaseContext", "onCreate", "onReceive", "onStartCommand", "onBind", "premain", "agentmain", "onLoad", "injectData", "injectIntoClassLoader");

    /** Marks methods that run during class initialisation or that startup hooks can reach. */
    private void traceStartup() {
        ArrayDeque<Step> queue = new ArrayDeque<>();
        List<MetadataReader.Entrypoint> entries = new ArrayList<>(inv.metadata.entrypoints);
        inv.nestedMetadata.values().forEach(m -> entries.addAll(m.entrypoints));
        for (MetadataReader.Entrypoint e : entries) {
            ClassInfo c = e.classId() == null ? null : inv.classes.get(e.classId());
            if (c == null) continue;
            for (MethodInfo m : c.methods) {
                if (HOOKS.contains(m.name) || m.name.equals(e.member())) {
                    queue.add(new Step(c, m, 0, "Reachable from the " + e.key() + " entrypoint"));
                }
            }
        }
        while (!queue.isEmpty()) {
            Step s = queue.poll();
            if (startup.putIfAbsent(s.method, s.origin) != null || s.depth >= 4) continue;
            for (Call call : s.method.calls) {
                ClassInfo c = inv.find(call.owner(), s.owner.archive);
                if (c == null) continue;
                for (MethodInfo m : c.methods) {
                    if (m.name.equals(call.name()) && m.desc.equals(call.desc())) queue.add(new Step(c, m, s.depth + 1, s.origin));
                }
            }
        }
        for (ClassInfo c : inv.all()) {
            for (MethodInfo m : c.methods) {
                if (m.name.equals("<clinit>")) startup.putIfAbsent(m, "Runs when the class is initialised");
            }
        }
    }

    /** Finds the closest occurrence of any of {@code signals} relative to {@code from}. */
    private static Near near(Group g, List<Hit> from, Signal... signals) {
        List<Hit> own = g.of(signals);
        if (!own.isEmpty()) {
            List<Hit> same = own.stream().filter(h -> from.stream().anyMatch(f -> f.method() == h.method())).toList();
            return same.isEmpty() ? new Near(Range.CLASS, own) : new Near(Range.METHOD, same);
        }
        // Hub classes touch everything, so links through them say little.
        if (g.links.size() > 40) return null;
        List<Hit> linked = new ArrayList<>();
        for (Group l : g.links) if (l.library == g.library) linked.addAll(l.of(signals));
        return linked.isEmpty() ? null : new Near(Range.LINKED, linked);
    }

    private static Confidence confidence(Near n) {
        if (n == null) return Confidence.MEDIUM;
        return switch (n.range) {
            case METHOD -> Confidence.HIGH;
            case CLASS -> Confidence.MEDIUM;
            case LINKED -> Confidence.LOW;
        };
    }

    private void code(Group g) {
        credentials(g);
        network(g);
        loading(g);
        processes(g);
        if (g.has(PERSISTENCE)) {
            List<Hit> h = g.of(PERSISTENCE);
            Near act = near(g, h, PROCESS, REGISTRY, FILE_WRITE);
            boolean active = act != null && act.direct();
            add("PERSIST", active ? Severity.HIGH : Severity.MEDIUM, active ? confidence(act) : Confidence.LOW, h, act);
        }
        if (g.has(DEFENCE_TAMPER)) {
            List<Hit> h = g.of(DEFENCE_TAMPER);
            Near act = near(g, h, PROCESS);
            add("DEFENCE", act != null ? Severity.CRITICAL : Severity.HIGH, confidence(act), h, act);
        }
        if (g.has(ANTI_ANALYSIS)) add("ANTI-ANALYSIS", Severity.MEDIUM, Confidence.LOW, g.of(ANTI_ANALYSIS), null);
        if (g.has(JAR_WRITE) && g.has(JAR_NAME) && (g.has(FILE_WALK) || g.has(SELF_LOCATE))) {
            boolean inject = g.has(SELF_LOCATE) && g.has(FILE_WALK);
            add("FS-JAR", inject ? Severity.HIGH : Severity.MEDIUM, inject ? Confidence.MEDIUM : Confidence.LOW,
                    g.of(JAR_WRITE, JAR_NAME, FILE_WALK, SELF_LOCATE), null);
        }
        if (g.has(CLIPBOARD_READ)) {
            List<Hit> h = g.of(CLIPBOARD_READ);
            Near net = near(g, h, SEND, WEBHOOK, BOT_API);
            if (g.has(CRYPTO_ADDRESS)) {
                add("CLIP-REPLACE", g.has(CLIPBOARD_WRITE) ? Severity.HIGH : Severity.MEDIUM, Confidence.MEDIUM,
                        g.of(CLIPBOARD_READ, CLIPBOARD_WRITE, CRYPTO_ADDRESS), null);
            } else if (net != null && net.direct()) {
                add("CLIP-SEND", Severity.MEDIUM, confidence(net), h, net);
            }
        }
        if (g.has(SCREENSHOT)) {
            Near net = near(g, g.of(SCREENSHOT), SEND, WEBHOOK, BOT_API);
            add("SCREEN", net != null ? Severity.HIGH : Severity.MEDIUM, confidence(net), g.of(SCREENSHOT), net);
        }
        android(g);
        if (g.has(DESTROY)) add("DESTROY", Severity.HIGH, confidence(near(g, g.of(DESTROY), PROCESS)), g.of(DESTROY), near(g, g.of(DESTROY), PROCESS));
        if (g.has(INJECT_WRITE) || g.has(INJECT_RUN)) {
            boolean both = g.has(INJECT_WRITE) && g.has(INJECT_RUN);
            add("INJECT", both ? Severity.HIGH : Severity.MEDIUM, both ? Confidence.HIGH : Confidence.LOW, g.of(INJECT_WRITE, INJECT_RUN), null);
        }
        if (g.has(KEYBOARD)) add("KEYBOARD", Severity.MEDIUM, Confidence.LOW, g.of(KEYBOARD), near(g, g.of(KEYBOARD), SEND, WEBHOOK, BOT_API, FILE_WRITE));
        if (g.has(NATIVE_LOAD)) add("NATIVE", Severity.LOW, Confidence.HIGH, g.of(NATIVE_LOAD), null);
        if (g.has(ENCODED)) add("ENCODED", Severity.MEDIUM, Confidence.MEDIUM, g.of(ENCODED), null);
    }

    /** Things that only phones and headsets offer. */
    private void android(Group g) {
        if (g.has(SMS)) personal(g, "SMS", SMS, Severity.HIGH, Severity.MEDIUM);
        if (g.has(CONTACTS)) personal(g, "CONTACTS", CONTACTS, Severity.HIGH, Severity.LOW);
        if (g.has(MICROPHONE)) personal(g, "MICROPHONE", MICROPHONE, Severity.MEDIUM, Severity.LOW);
        if (g.has(LOCATION)) personal(g, "LOCATION", LOCATION, Severity.MEDIUM, Severity.LOW);
        if (g.has(DEVICE_ID)) personal(g, "DEVICE-ID", DEVICE_ID, Severity.LOW, Severity.INFO);
        if (g.has(INSTALL)) personal(g, "INSTALL", INSTALL, Severity.HIGH, Severity.MEDIUM);
        if (g.has(ACCESSIBILITY)) add("ACCESSIBILITY", Severity.MEDIUM, Confidence.MEDIUM, g.of(ACCESSIBILITY), null);
        if (g.has(DEVICE_ADMIN)) add("DEVICE-ADMIN", Severity.HIGH, Confidence.MEDIUM, g.of(DEVICE_ADMIN), null);
        if (g.has(ROOT)) add("ROOT", Severity.LOW, Confidence.LOW, g.of(ROOT), near(g, g.of(ROOT), PROCESS));
    }

    private void personal(Group g, String rule, Signal signal, Severity sent, Severity otherwise) {
        List<Hit> h = g.of(signal);
        Near exit = near(g, h, SEND, NETWORK, WEBHOOK, BOT_API);
        boolean direct = exit != null && exit.direct();
        add(rule, direct ? sent : otherwise, direct ? confidence(exit) : Confidence.MEDIUM, h, exit);
    }

    private void credentials(Group g) {
        if (g.has(SESSION_TOKEN)) {
            List<Hit> h = g.of(SESSION_TOKEN);
            Near drop = near(g, h, WEBHOOK, BOT_API, PASTE, RAW_IP, BLOCKCHAIN);
            Near net = drop != null ? drop : near(g, h, NETWORK, SEND);
            Severity s = drop != null ? Severity.CRITICAL : net != null && net.direct() ? Severity.HIGH : Severity.MEDIUM;
            add("CRED-SESSION", s, confidence(net), h, net);
        }
        stored(g, "CRED-BROWSER", BROWSER_DATA, Severity.HIGH);
        stored(g, "CRED-DISCORD", DISCORD_DATA, Severity.HIGH);
        stored(g, "CRED-LAUNCHER", LAUNCHER_DATA, Severity.MEDIUM);
        stored(g, "CRED-WALLET", WALLET_DATA, Severity.HIGH);
        stored(g, "CRED-WALLET", MESSENGER_DATA, Severity.HIGH);
        if (g.has(DPAPI)) {
            Near paths = near(g, g.of(DPAPI), BROWSER_DATA, DISCORD_DATA);
            add("CRED-DPAPI", paths != null ? Severity.CRITICAL : Severity.MEDIUM, confidence(paths), g.of(DPAPI), paths);
        }
    }

    private void stored(Group g, String rule, Signal signal, Severity base) {
        if (!g.has(signal)) return;
        List<Hit> h = g.of(signal);
        Near exit = near(g, h, WEBHOOK, BOT_API, PASTE, RAW_IP, BLOCKCHAIN, SEND, NETWORK, DPAPI);
        if (exit != null) {
            add(rule, base == Severity.HIGH ? Severity.CRITICAL : Severity.HIGH, confidence(exit), h, exit);
        } else {
            Near read = near(g, h, FILE_READ, FILE_WALK);
            add(rule, base, read == null ? Confidence.LOW : Confidence.MEDIUM, h, read);
        }
    }

    private void network(Group g) {
        if (g.has(WEBHOOK)) {
            List<Hit> h = g.of(WEBHOOK);
            Near send = near(g, h, NETWORK, SEND);
            boolean fixed = h.stream().anyMatch(x -> x.text().contains("[redacted]"));
            add("NET-WEBHOOK", fixed ? Severity.HIGH : Severity.MEDIUM, confidence(send), h, send);
        }
        if (g.has(BOT_API)) {
            Near send = near(g, g.of(BOT_API), NETWORK, SEND);
            add("NET-BOT", Severity.MEDIUM, confidence(send), g.of(BOT_API), send);
        }
        if (g.has(RAW_IP)) add("NET-RAWIP", Severity.MEDIUM, Confidence.MEDIUM, g.of(RAW_IP), near(g, g.of(RAW_IP), NETWORK, SEND));
        if (g.has(BLOCKCHAIN)) add("NET-CHAIN", Severity.MEDIUM, Confidence.MEDIUM, g.of(BLOCKCHAIN), near(g, g.of(BLOCKCHAIN), NETWORK, SEND));
        if (g.has(IP_LOOKUP)) add("NET-IPLOOKUP", Severity.LOW, Confidence.MEDIUM, g.of(IP_LOOKUP), near(g, g.of(IP_LOOKUP), NETWORK, SEND));
    }

    private void loading(Group g) {
        List<Hit> define = g.of(DEFINE_CLASS, URL_LOADER);
        if (!define.isEmpty()) {
            Near net = near(g, define, NETWORK, WEBHOOK, PASTE, RAW_IP);
            Near crypt = near(g, define, DECRYPT);
            if (net != null && net.direct()) add("LOAD-REMOTE", Severity.HIGH, confidence(net), define, net);
            else if (crypt != null && crypt.direct()) add("LOAD-ENCRYPTED", Severity.HIGH, confidence(crypt), define, crypt);
            else add("LOAD-DYNAMIC", Severity.LOW, Confidence.MEDIUM, define, null);
        }
        if (g.has(SCRIPT_EVAL)) add("LOAD-SCRIPT", Severity.LOW, Confidence.MEDIUM, g.of(SCRIPT_EVAL), null);
        if (g.has(NETWORK) && g.has(FILE_WRITE)) {
            List<Hit> write = g.of(FILE_WRITE);
            Near net = near(g, write, NETWORK);
            if (g.has(PROCESS) && !browserOnly(g)) {
                Near start = near(g, g.of(PROCESS), NETWORK, FILE_WRITE);
                // Programs often update themselves. Mods and games' own code hardly ever do.
                boolean close = start != null && start.range == Range.METHOD || !g.of(PROCESS).getFirst().owner().language.equals("dotnet");
                add("DROP-EXEC", close ? Severity.HIGH : Severity.MEDIUM, confidence(start), g.of(PROCESS, FILE_WRITE), net);
            } else if (net.range == Range.METHOD) {
                add("DROP-FILE", Severity.LOW, Confidence.MEDIUM, write, net);
            }
        }
    }

    private static boolean browserOnly(Group g) {
        return g.has(OPEN_BROWSER) && !g.has(SHELL);
    }

    private void processes(Group g) {
        if (!g.has(PROCESS)) return;
        List<Hit> h = g.of(PROCESS);
        if (g.has(SHELL)) {
            Near shell = near(g, h, SHELL);
            boolean loud = shell.hits.stream().anyMatch(x ->
                    x.text().toLowerCase(Locale.ROOT).matches("(?s).*(powershell|encodedcommand|invoke-|certutil|bitsadmin).*"));
            add("EXEC-SHELL", loud ? Severity.HIGH : Severity.MEDIUM, confidence(shell), h, shell);
        } else {
            boolean browser = browserOnly(g);
            // Android keeps apps apart, and many of them ask the system a question this way.
            boolean android = h.getFirst().owner().language.equals("android");
            add("EXEC-PROCESS", browser ? Severity.INFO : android ? Severity.LOW : Severity.MEDIUM, browser ? Confidence.HIGH : Confidence.MEDIUM, h, near(g, h, OPEN_BROWSER));
        }
    }

    /** One informational entry instead of a finding per networking class. */
    private void networkOverview() {
        List<Hit> first = new ArrayList<>();
        for (Group g : groups.values()) if (!g.library && g.has(NETWORK)) first.add(g.of(NETWORK).get(0));
        if (first.isEmpty()) return;
        List<Evidence> evidence = new ArrayList<>(first.stream().limit(200).map(FindingEngine::evidence).toList());
        emit("NET-USE", Severity.INFO, Confidence.HIGH, null, "", evidence, List.of(first.size() + " classes"), List.of());
    }

    private void resources() {
        List<Evidence> natives = new ArrayList<>();
        // A folder of a Windows game is full of programs. In an app or a mod they are out of place.
        boolean strange = !inv.apps.isEmpty() || inv.all().stream().anyMatch(c -> c.language.equals("java"));
        for (Investigation.Resource r : inv.resources) {
            if (r.archive().isEmpty() && r.id().equals(r.path()) && inv.resources.size() > 0 && r == inv.resources.getFirst() && inv.program()) continue;
            boolean packed = r.path().startsWith("resources/") && inv.programs.stream().anyMatch(p -> p.id.equals(r.archive()));
            if (packed && FileKind.isExecutable(r.kind())) {
                addFile("PROGRAM-INSIDE", Severity.MEDIUM, Confidence.MEDIUM, file(r, (r.kind().equals("pe") ? "Windows program" : "Native program") + " inside another program, " + r.size() + " bytes"));
                continue;
            }
            boolean library = Set.of("dll", "so", "dylib", "jnilib", "pyd", "node", "sys", "ocx", "winmd", "mui", "drv", "cpl", "ax", "bin").contains(r.extension()) || r.path().matches(".*\\.so\\.[\\d.]+$");
            String says = "Content is " + r.kind() + " but the extension is \"" + r.extension() + "\"";
            if (FileKind.isExecutable(r.kind()) && library && !r.mismatch()) {
                natives.add(file(r, "Native library, " + r.size() + " bytes"));
            } else if (r.kind().equals("pe") && Set.of("exe", "scr", "com").contains(r.extension())) {
                if (strange) addFile("RES-EXE", Severity.MEDIUM, Confidence.HIGH, file(r, "Windows program, " + r.size() + " bytes"));
            } else if (r.path().endsWith("DebugProbesKt.bin") && r.size() < 4096 && inv.classes.containsKey(r.id())
                    && inv.classes.get(r.id()).name.equals("kotlin/coroutines/jvm/internal/DebugProbesKt")) {
                // Kotlin ships this one class under another extension on purpose.
                continue;
            } else if (FileKind.isExecutable(r.kind()) || r.kind().equals("class")) {
                addFile("RES-DISGUISED", Severity.HIGH, Confidence.HIGH, file(r, says));
            } else if (r.mismatch()) {
                addFile("RES-DISGUISED", FileKind.isArchive(r.kind()) ? Severity.MEDIUM : Severity.LOW, Confidence.MEDIUM, file(r, says));
            } else if (r.entropy() > 7.95 && r.size() >= 16_384 && !r.path().startsWith("assets/") && !r.extension().equals("pyz") && !packed) {
                addFile("RES-OPAQUE", Severity.LOW, Confidence.LOW, file(r, "Entropy " + r.entropy() + " of 8 bits per byte, " + r.size() + " bytes"));
            }
        }
        if (!natives.isEmpty()) emit("RES-NATIVE", Severity.INFO, Confidence.HIGH, null, "", natives, List.of(), List.of());
        for (Investigation.Nested n : inv.nested) {
            String parentPath = n.id().contains("!/") ? n.id().substring(0, n.id().lastIndexOf("!/")) : "";
            MetadataReader.Metadata parent = parentPath.isEmpty() ? inv.metadata : inv.nestedMetadata.get(parentPath);
            if (n.kind().equals("archive") && !n.declared() && parent != null && !parent.mods.isEmpty() && n.classes() > 0) {
                addFile("RES-UNDECLARED", Severity.LOW, Confidence.MEDIUM, note("resource", n.id() + " holds " + n.classes() + " classes", n.id()));
            }
        }
    }

    private void archive() {
        Map<String, List<ArchiveReader.Anomaly>> kinds = new TreeMap<>();
        for (ArchiveReader.Anomaly a : inv.anomalies) kinds.computeIfAbsent(a.kind(), k -> new ArrayList<>()).add(a);
        kinds.forEach((kind, list) -> {
            Severity s = switch (kind) {
                case "unsafe-name" -> list.stream().anyMatch(a -> a.detail().contains("climbs") || a.detail().contains("absolute")) ? Severity.HIGH : Severity.LOW;
                case "header-mismatch", "disguised-directory", "encrypted", "symlink" -> Severity.MEDIUM;
                case "duplicate" -> list.stream().anyMatch(a -> a.entry().endsWith(".class")) ? Severity.MEDIUM : Severity.LOW;
                default -> Severity.LOW;
            };
            List<Evidence> evidence = new ArrayList<>(list.stream()
                    .map(a -> note("structure", (a.entry() == null ? "" : a.entry() + ": ") + a.detail(), a.entry())).toList());
            emit("ARC-STRUCTURE", s, Confidence.HIGH, null, kind, capped(evidence), List.of("Kind: " + kind.replace('-', ' ')), List.of());
        });

        List<Evidence> unread = new ArrayList<>();
        for (Investigation.Failure f : inv.failures) unread.add(note("coverage", f.id() + ": " + f.reason(), f.id()));
        for (ClassInfo c : inv.all()) {
            if (c.status != ClassInfo.Status.OK) unread.add(note("coverage", c.name.replace('/', '.') + ": " + c.error, c.id));
        }
        if (!unread.isEmpty()) emit("ARC-UNREADABLE", Severity.UNKNOWN, Confidence.HIGH, null, "", capped(unread), List.of(), List.of());

        obfuscation();
        List<Evidence> agents = inv.metadata.entrypoints.stream()
                .filter(e -> e.key().endsWith("Agent-Class") || e.key().equals("Premain-Class"))
                .map(e -> note("metadata", e.key() + ": " + e.className(), e.classId())).toList();
        if (!agents.isEmpty()) emit("AGENT", Severity.MEDIUM, Confidence.HIGH, null, "", agents, List.of(), List.of());
        List<Evidence> missing = inv.cancelled ? List.of() : inv.metadata.entrypoints.stream()
                .filter(e -> e.classId() == null && !e.source().equals("AndroidManifest.xml") && !e.source().startsWith("META-INF/services/") && !isLibrary(e.className().replace('.', '/')))
                .map(e -> note("metadata", e.source() + " declares " + e.key() + " " + e.className(), null)).toList();
        if (!missing.isEmpty()) emit("MISSING-ENTRY", Severity.LOW, Confidence.HIGH, null, "", missing, List.of(), List.of());
    }

    private void obfuscation() {
        Map<String, int[]> counts = new LinkedHashMap<>();
        for (ClassInfo c : inv.all()) {
            boolean own = c.archive.isEmpty() || c.language.equals("android") || c.language.equals("dotnet");
            if (!own || c.language.equals("native") || c.name.contains("$") || isLibrary(c.name)) continue;
            int[] count = counts.computeIfAbsent(c.archive, k -> new int[2]);
            count[0]++;
            String simple = c.name.substring(c.name.lastIndexOf('/') + 1);
            boolean odd = simple.chars().anyMatch(ch -> ch > 0x2FF || !Character.isJavaIdentifierPart(ch)) || simple.matches("[Il1O0]{4,}");
            if (simple.length() <= 2 || odd || simple.contains("\\u")) count[1]++;
        }
        List<Evidence> evidence = new ArrayList<>();
        counts.forEach((archive, n) -> {
            if (n[0] >= 10 && n[1] * 100 / n[0] >= 50) {
                evidence.add(note("metric", (archive.isEmpty() ? "" : archive + ": ") + n[1] + " of " + n[0] + " top-level classes have meaningless names", null));
            }
        });
        if (!evidence.isEmpty()) emit("OBFUSCATION", Severity.INFO, Confidence.HIGH, null, "", capped(evidence), List.of(), List.of());
    }

    private void add(String rule, Severity severity, Confidence confidence, List<Hit> hits, Near support) {
        Hit main = hits.get(0);
        // Lead with evidence that sits next to the supporting signal, then with code that runs at startup.
        for (Hit h : hits) {
            if (support != null && support.hits.stream().anyMatch(x -> x.method() == h.method())) {
                main = h;
                break;
            }
            if (startup.containsKey(h.method()) && !startup.containsKey(main.method())) main = h;
        }
        Set<Hit> ordered = new LinkedHashSet<>(List.of(main));
        ordered.addAll(hits.subList(0, Math.min(40, hits.size())));
        if (support != null) ordered.addAll(support.hits.subList(0, Math.min(8, support.hits.size())));
        List<Evidence> evidence = new ArrayList<>();
        Set<String> related = new LinkedHashSet<>();
        Set<String> context = new LinkedHashSet<>();
        for (Hit h : ordered) {
            evidence.add(evidence(h));
            if (h.owner() != main.owner()) related.add(h.owner().id);
            String s = startup.get(h.method());
            if (s != null) context.add(s);
        }
        if (support != null) {
            context.add(switch (support.range) {
                case METHOD -> "Behaviours occur in the same method";
                case CLASS -> "Behaviours occur in the same class";
                case LINKED -> "Behaviours occur in directly linked classes";
            });
        }
        if (isLibrary(main.owner().name)) {
            context.add("Package name matches a common library; names can be forged");
            confidence = Confidence.LOW;
            boolean theft = rule.startsWith("CRED-") && !rule.equals("CRED-SESSION") || rule.equals("DEFENCE");
            if (!theft) severity = Severity.INFO;
        }
        if (main.owner().status != ClassInfo.Status.OK) confidence = Confidence.LOW;
        emit(rule, severity, confidence, main, "", evidence, List.copyOf(context), List.copyOf(related));
    }

    static Evidence evidence(Hit h) {
        return new Evidence(h.kind(), h.text(), h.owner().id, h.owner().name, h.method().name, h.method().desc,
                h.offset() < 0 ? null : h.offset(), h.line() < 0 ? null : h.line());
    }

    static Evidence note(String kind, String text, String target) {
        return new Evidence(kind, text, target, null, null, null, null, null);
    }

    static List<Evidence> capped(List<Evidence> list) {
        if (list.size() <= 50) return list;
        List<Evidence> cut = new ArrayList<>(list.subList(0, 50));
        cut.add(note("note", (list.size() - 50) + " more items of the same kind", null));
        return cut;
    }

    void addFile(String rule, Severity s, Confidence c, Evidence e) {
        emit(rule, s, c, null, e.targetId(), List.of(e), List.of(), List.of());
    }

    private static Evidence file(Investigation.Resource r, String text) {
        return note("resource", r.id() + ": " + text, r.id());
    }

    void emit(String ruleId, Severity severity, Confidence confidence, Hit main, String discriminator,
                      List<Evidence> evidence, List<String> context, List<String> related) {
        Rules.Rule r = Rules.get(ruleId);
        ClassInfo c = main == null ? null : main.owner();
        String method = main == null ? null : main.method().name;
        String key = ruleId + "|" + (c == null ? "" : c.id) + "|" + method + "|" + discriminator + "|" + (main == null ? "" : main.signal());
        out.add(new Finding(ruleId + "-" + shortHash(key), ruleId, r.title(), r.category(), severity, confidence,
                c == null ? null : c.id, c == null ? null : c.name, method, main == null ? null : main.method().desc,
                main != null && main.line() >= 0 ? main.line() : null, List.copyOf(evidence),
                r.explanation(), r.legitimate(), r.action(), context, related));
    }

    private static String shortHash(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d, 0, 4);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Suggested order of attention. It is not a verdict and never states that a file is safe. */
    public static String priority(Collection<Finding> findings) {
        int rank = 0;
        for (Finding f : findings) {
            int r = switch (f.severity()) {
                case CRITICAL -> 3;
                case HIGH -> 2;
                case MEDIUM -> 1;
                default -> 0;
            };
            // Weakly supported findings count one step lower.
            rank = Math.max(rank, f.confidence() == Confidence.LOW && r > 0 ? r - 1 : r);
        }
        return List.of("low", "moderate", "high", "urgent").get(rank);
    }
}
