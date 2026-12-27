package dev.unrat.engine.findings;

import static dev.unrat.engine.findings.Signal.*;

import dev.unrat.engine.android.AndroidApp;
import dev.unrat.engine.binary.Program;
import dev.unrat.engine.findings.Finding.Confidence;
import dev.unrat.engine.findings.Finding.Evidence;
import dev.unrat.engine.findings.Finding.Severity;
import dev.unrat.engine.findings.SignalScanner.Hit;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.session.Investigation;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Rules for Android apps, programs, scripts and games. What a program could do is known here, but often not which
 * part does it, so ratings stay lower than for code that can be followed from call to call.
 */
final class SystemRules {
    private final FindingEngine engine;
    private final Investigation inv;

    SystemRules(FindingEngine engine, Investigation inv) {
        this.engine = engine;
        this.inv = inv;
    }

    void evaluate() {
        for (AndroidApp a : inv.apps) app(a);
        Map<String, List<ClassInfo>> loose = new LinkedHashMap<>();
        for (ClassInfo c : inv.all()) if (c.language.equals("native") || c.language.equals("il2cpp")) loose.computeIfAbsent(c.archive, k -> new ArrayList<>()).add(c);
        for (Program p : inv.programs) program(p, loose.getOrDefault(p.id, List.of()));
        for (var e : loose.entrySet()) {
            if (e.getValue().getFirst().language.equals("il2cpp") || inv.programs.stream().noneMatch(p -> p.id.equals(e.getKey()))) texts(e.getValue(), null);
        }
        scripts();
        game();
    }

    private static Evidence said(AndroidApp a, String text) {
        return FindingEngine.note("metadata", text, (a.archive.isEmpty() ? "" : a.archive + "!/") + "AndroidManifest.xml");
    }

    private void app(AndroidApp a, String rule, Severity s, Confidence c, List<Evidence> evidence) {
        if (!evidence.isEmpty()) engine.emit(rule, s, c, null, a.archive, FindingEngine.capped(evidence), List.of(), List.of());
    }

    private List<Evidence> asks(AndroidApp a, String... names) {
        List<Evidence> out = new ArrayList<>();
        for (AndroidApp.Permission p : a.permissions) {
            String name = p.name().substring(p.name().lastIndexOf('.') + 1);
            if (Set.of(names).contains(name)) out.add(said(a, p.title() + " (" + p.name() + ")"));
        }
        return out;
    }

    private List<Evidence> parts(AndroidApp a, java.util.function.Predicate<AndroidApp.Component> wanted) {
        return a.components.stream().filter(wanted).map(c -> said(a, "The " + c.type() + " " + c.name() + (c.starts() == null ? "" : " runs when: " + c.starts().toLowerCase(java.util.Locale.ROOT)))).toList();
    }

    private void app(AndroidApp a) {
        boolean game = inv.game != null;
        app(a, "ASKS-SMS", game ? Severity.HIGH : Severity.MEDIUM, Confidence.HIGH, asks(a, "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS"));
        app(a, "ASKS-INSTALL", Severity.MEDIUM, Confidence.MEDIUM, asks(a, "REQUEST_INSTALL_PACKAGES", "INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES", "DELETE_PACKAGES"));
        List<Evidence> control = new ArrayList<>(parts(a, c -> "android.permission.BIND_ACCESSIBILITY_SERVICE".equals(c.permission()) || c.actions().contains("android.accessibilityservice.AccessibilityService")));
        app(a, "ASKS-ACCESSIBILITY", Severity.HIGH, Confidence.MEDIUM, control);
        app(a, "ASKS-ADMIN", Severity.HIGH, Confidence.MEDIUM, parts(a, c -> "android.permission.BIND_DEVICE_ADMIN".equals(c.permission()) || c.actions().contains("android.app.action.DEVICE_ADMIN_ENABLED")));
        app(a, "ASKS-NOTIFICATIONS", Severity.MEDIUM, Confidence.HIGH, parts(a, c -> "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE".equals(c.permission())));
        // Headsets and older phones need the location to find controllers and other players nearby.
        List<Evidence> personal = asks(a, "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS", "CALL_PHONE",
                "ANSWER_PHONE_CALLS", "READ_PHONE_NUMBERS", "READ_CALENDAR", "WRITE_CALENDAR", "ACCESS_BACKGROUND_LOCATION", "GET_ACCOUNTS", "AUTHENTICATE_ACCOUNTS", "USE_CREDENTIALS");
        app(a, "ASKS-PERSONAL", game ? Severity.MEDIUM : Severity.LOW, Confidence.HIGH, personal);
        if (personal.isEmpty()) app(a, "ASKS-PERSONAL", Severity.LOW, Confidence.HIGH, asks(a, "ACCESS_FINE_LOCATION"));
        app(a, "ASKS-CONTROL", Severity.LOW, Confidence.HIGH, asks(a, "SYSTEM_ALERT_WINDOW", "MANAGE_EXTERNAL_STORAGE", "WRITE_SETTINGS", "WRITE_SECURE_SETTINGS", "PACKAGE_USAGE_STATS", "READ_LOGS", "DISABLE_KEYGUARD", "CAPTURE_AUDIO_OUTPUT"));
        app(a, "STARTS-ITSELF", game ? Severity.MEDIUM : Severity.LOW, Confidence.HIGH, parts(a, c -> c.enabled() && "The device starts".equals(c.starts())));
        List<Evidence> weak = new ArrayList<>();
        if (a.debuggable) weak.add(said(a, "The app allows other programs to look into it while it runs (debuggable)"));
        app(a, "APP-DEBUGGABLE", Severity.LOW, Confidence.HIGH, weak);
        if (a.signature != null) {
            Evidence e = said(a, a.signature.detail());
            if (a.signature.state().equals("broken")) app(a, "SIGNATURE-BROKEN", Severity.HIGH, Confidence.HIGH, List.of(e));
            else if (a.signature.state().equals("missing")) app(a, "APP-UNSIGNED", Severity.MEDIUM, Confidence.HIGH, List.of(e));
            else if (a.signature.debug()) app(a, "APP-TEST-SIGNED", Severity.MEDIUM, Confidence.HIGH, List.of(said(a, "Signed by: " + a.signature.signer())));
        }
        if (inv.cancelled || a.split != null) return;
        // Android cannot start a class that is missing, so it has to appear while the app runs.
        MetadataReader.Metadata m = a.archive.isEmpty() ? inv.metadata : inv.nestedMetadata.get(a.archive);
        List<Evidence> missing = m == null ? List.of() : m.entrypoints.stream()
                .filter(e -> e.source().equals("AndroidManifest.xml") && e.classId() == null && (e.key().startsWith("Application") || e.key().equals("main screen")))
                .map(e -> said(a, "The " + e.key().toLowerCase(java.util.Locale.ROOT).replace(" (runs first)", " class") + " " + e.className() + " is not in the file")).toList();
        app(a, "APP-HIDDEN", Severity.HIGH, Confidence.MEDIUM, missing);
        List<Evidence> extra = inv.nested.stream().filter(n -> n.kind().equals("dex")).map(n -> FindingEngine.note("resource", n.id() + " holds " + n.classes() + " classes", n.id())).toList();
        if (a == inv.apps.getFirst()) app(a, "APP-EXTRA-CODE", Severity.MEDIUM, Confidence.MEDIUM, extra);
    }

    private static Evidence fact(Program p, String text) {
        return FindingEngine.note("resource", p.id + ": " + text, p.id);
    }

    private void program(Program p, String rule, Severity s, Confidence c, List<Evidence> evidence) {
        engine.emit(rule, s, c, null, p.id, FindingEngine.capped(evidence), p.component == null ? List.of() : List.of("The name is that of a known component (" + p.component + "); names can be forged"), List.of());
    }

    private void program(Program p, List<ClassInfo> classes) {
        boolean main = inv.program() && inv.resources.getFirst().id().equals(p.id);
        if (p.signature != null && p.signature.state().equals("broken")) program(p, "SIGNATURE-BROKEN", Severity.HIGH, Confidence.HIGH, List.of(fact(p, p.signature.detail())));
        if (p.packed != null) program(p, "PACKED", Severity.MEDIUM, Confidence.HIGH, List.of(fact(p, "Packed with " + p.packed)));
        if (main && p.administrator) program(p, "ADMINISTRATOR", Severity.LOW, Confidence.HIGH, List.of(fact(p, "Asks Windows for administrator rights when it starts")));
        if (main && p.built.stream().anyMatch(b -> b.contains("installer") || b.contains("self-extracting"))) {
            program(p, "INSTALLER", Severity.UNKNOWN, Confidence.HIGH, List.of(fact(p, "Made with: " + String.join(", ", p.built))));
        }
        texts(classes, p);
    }

    /** Rules over the functions and texts of one compiled file. */
    private void texts(List<ClassInfo> classes, Program p) {
        Map<Signal, List<Hit>> hits = new EnumMap<>(Signal.class);
        for (ClassInfo c : classes) for (Hit h : SignalScanner.scan(c)) {
            // On its own this is far too common a word.
            if (h.signal() == SHELL && h.text().equals("\"cmd\"")) continue;
            hits.computeIfAbsent(h.signal(), k -> new ArrayList<>()).add(h);
        }
        if (hits.isEmpty()) return;
        boolean known = p != null && p.component != null;
        boolean net = hits.containsKey(NETWORK) || hits.containsKey(SEND) || p == null || p.calls.stream().anyMatch(c -> c.startsWith("curl_") || c.startsWith("winhttp") || c.startsWith("internet"));
        String same = p == null ? null : net ? "The same file can use the network" : null;
        theft(hits, "CRED-BROWSER", BROWSER_DATA, net, known, same);
        theft(hits, "CRED-DISCORD", DISCORD_DATA, net, known, same);
        theft(hits, "CRED-LAUNCHER", LAUNCHER_DATA, false, known, same);
        theft(hits, "CRED-WALLET", WALLET_DATA, net, known, same);
        theft(hits, "CRED-WALLET", MESSENGER_DATA, false, known, same);
        one(hits, "NET-WEBHOOK", WEBHOOK, hits.getOrDefault(WEBHOOK, List.of()).stream().anyMatch(h -> h.text().contains("[redacted]")) ? Severity.HIGH : Severity.MEDIUM, Confidence.MEDIUM, known, same);
        one(hits, "NET-BOT", BOT_API, Severity.MEDIUM, Confidence.MEDIUM, known, same);
        one(hits, "NET-PASTE", PASTE, Severity.MEDIUM, Confidence.LOW, known, same);
        one(hits, "NET-RAWIP", RAW_IP, Severity.MEDIUM, Confidence.MEDIUM, known, same);
        one(hits, "NET-CHAIN", BLOCKCHAIN, Severity.LOW, Confidence.LOW, known, same);
        one(hits, "NET-IPLOOKUP", IP_LOOKUP, Severity.LOW, Confidence.MEDIUM, known, same);
        one(hits, "DEFENCE", DEFENCE_TAMPER, Severity.HIGH, Confidence.MEDIUM, false, same);
        one(hits, "DESTROY", DESTROY, Severity.HIGH, Confidence.MEDIUM, false, same);
        one(hits, "PERSIST", PERSISTENCE, Severity.MEDIUM, hits.containsKey(REGISTRY) ? Confidence.MEDIUM : Confidence.LOW, known, null);
        if (hits.containsKey(PROCESS) || p == null) one(hits, "EXEC-SHELL", SHELL, p != null && p.format.equals("windows") ? Severity.MEDIUM : Severity.LOW, Confidence.LOW, known, null);
        one(hits, "ANTI-ANALYSIS", ANTI_ANALYSIS, Severity.MEDIUM, Confidence.LOW, known, null);
        one(hits, "ENCODED", ENCODED, Severity.LOW, Confidence.LOW, known, null);
        if (p == null || !p.format.equals("windows")) return;
        if (hits.containsKey(INJECT_WRITE) && hits.containsKey(INJECT_RUN)) {
            List<Hit> both = new ArrayList<>(hits.get(INJECT_WRITE));
            both.addAll(hits.get(INJECT_RUN));
            boolean together = both.stream().filter(h -> h.offset() >= 0 && h.signal() == INJECT_RUN).anyMatch(h -> hits.get(INJECT_WRITE).stream().anyMatch(w -> w.method() == h.method()));
            emit("INJECT", together ? Severity.HIGH : Severity.MEDIUM, together ? Confidence.MEDIUM : Confidence.LOW, both, known, null);
        }
        if (hits.containsKey(KEYBOARD) && (p.calls.contains("tounicode") || p.calls.contains("tounicodeex") || p.calls.contains("getkeynametext"))) one(hits, "KEYBOARD", KEYBOARD, Severity.MEDIUM, Confidence.LOW, known, same);
        one(hits, "CRED-DPAPI", DPAPI, hits.containsKey(BROWSER_DATA) || hits.containsKey(DISCORD_DATA) ? Severity.CRITICAL : Severity.LOW, Confidence.MEDIUM, known, same);
        if (p.calls.contains("urldownloadtofile")) {
            List<Hit> load = hits.get(NETWORK).stream().filter(h -> Program.plain(h.text().replaceAll(".*\\.|\\(\\)$", "")).equals("urldownloadtofile")).toList();
            if (!load.isEmpty()) emit(hits.containsKey(PROCESS) ? "DROP-EXEC" : "DROP-FILE", hits.containsKey(PROCESS) ? Severity.MEDIUM : Severity.LOW, Confidence.LOW, load, known, null);
        }
    }

    private void theft(Map<Signal, List<Hit>> hits, String rule, Signal signal, boolean net, boolean known, String context) {
        one(hits, rule, signal, net ? Severity.HIGH : Severity.MEDIUM, Confidence.MEDIUM, known, context);
    }

    private void one(Map<Signal, List<Hit>> hits, String rule, Signal signal, Severity s, Confidence c, boolean known, String context) {
        List<Hit> h = hits.get(signal);
        if (h != null) emit(rule, s, c, h, known, context);
    }

    private void emit(String rule, Severity s, Confidence c, List<Hit> hits, boolean known, String context) {
        List<String> notes = new ArrayList<>();
        if (context != null) notes.add(context);
        if (known) {
            notes.add("The file has the name of a known component; names can be forged");
            c = Confidence.LOW;
            if (!rule.startsWith("CRED-")) s = s.compareTo(Severity.LOW) < 0 ? Severity.LOW : s;
        }
        Hit main = hits.stream().filter(h -> h.offset() >= 0 && !h.method().synthesized).findFirst().orElse(hits.getFirst());
        List<Hit> ordered = new ArrayList<>(List.of(main));
        hits.stream().filter(h -> h != main).limit(40).forEach(ordered::add);
        engine.emit(rule, s, c, main, "", ordered.stream().map(FindingEngine::evidence).toList(), notes, List.of());
    }

    /** Readable scripts, such as the JavaScript of Electron programs. */
    private void scripts() {
        Map<String, Map<Signal, List<Investigation.FileHit>>> files = new LinkedHashMap<>();
        for (Investigation.FileHit h : inv.fileHits) files.computeIfAbsent(h.resourceId(), k -> new EnumMap<>(Signal.class)).computeIfAbsent(h.signal(), k -> new ArrayList<>()).add(h);
        Map<Signal, String> rules = Map.ofEntries(Map.entry(WEBHOOK, "NET-WEBHOOK"), Map.entry(BOT_API, "NET-BOT"), Map.entry(PASTE, "NET-PASTE"), Map.entry(RAW_IP, "NET-RAWIP"), Map.entry(IP_LOOKUP, "NET-IPLOOKUP"),
                Map.entry(BROWSER_DATA, "CRED-BROWSER"), Map.entry(DISCORD_DATA, "CRED-DISCORD"), Map.entry(LAUNCHER_DATA, "CRED-LAUNCHER"), Map.entry(WALLET_DATA, "CRED-WALLET"),
                Map.entry(MESSENGER_DATA, "CRED-WALLET"), Map.entry(PERSISTENCE, "PERSIST"), Map.entry(DEFENCE_TAMPER, "DEFENCE"), Map.entry(DESTROY, "DESTROY"), Map.entry(SHELL, "EXEC-SHELL"));
        files.forEach((id, signals) -> signals.forEach((signal, all) -> {
            List<Investigation.FileHit> hits = all;
            String rule = rules.get(signal);
            // Editors and help texts name shells without starting them.
            if (signal == SHELL) hits = hits.stream().filter(h -> h.text().contains("exec") || h.text().contains("spawn")).toList();
            if (rule == null || hits.isEmpty()) return;
            boolean exit = signals.containsKey(WEBHOOK) || signals.containsKey(BOT_API) || signals.containsKey(PASTE);
            Severity s = rule.startsWith("CRED-") ? exit ? Severity.CRITICAL : Severity.HIGH : signal == DEFENCE_TAMPER || signal == DESTROY || signal == WEBHOOK ? Severity.HIGH
                    : signal == IP_LOOKUP || signal == SHELL ? Severity.LOW : Severity.MEDIUM;
            List<Evidence> evidence = new ArrayList<>();
            for (Investigation.FileHit h : hits.subList(0, Math.min(40, hits.size()))) evidence.add(new Evidence("resource", id + " line " + h.line() + ": " + h.text(), id, null, null, null, null, h.line()));
            engine.emit(rule, s, exit && rule.startsWith("CRED-") ? Confidence.HIGH : Confidence.MEDIUM, null, id + signal, evidence, exit && rule.startsWith("CRED-") ? List.of("The same script names a place to send data to") : List.of(), List.of());
        }));
    }

    private void game() {
        if (inv.game == null) return;
        if (!inv.game.loaders.isEmpty()) {
            engine.emit("MOD-LOADER", Severity.MEDIUM, Confidence.MEDIUM, null, "", inv.game.loaders.stream().sorted().map(l -> FindingEngine.note("metadata", "Files of " + l + " are in this package", null)).toList(), List.of(), List.of());
        }
        for (String s : inv.game.notes) {
            if (s.contains("is encrypted")) engine.emit("GAME-ENCRYPTED", Severity.MEDIUM, Confidence.MEDIUM, null, "", List.of(FindingEngine.note("coverage", s, null)), List.of(), List.of());
        }
        if (!inv.game.kept.isEmpty()) {
            engine.emit("GAME-PROCESS", Severity.LOW, Confidence.LOW, null, "", inv.game.kept.stream().sorted().map(k -> FindingEngine.note("metadata", "The game was built with " + k, null)).toList(), List.of(), List.of());
        }
    }
}
