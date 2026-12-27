package dev.unrat.engine.session;

import dev.unrat.engine.android.AndroidApp;
import dev.unrat.engine.android.ApkSignature;
import dev.unrat.engine.android.BinaryXml;
import dev.unrat.engine.android.DexCode;
import dev.unrat.engine.android.DexDigest;
import dev.unrat.engine.android.ResourceTable;
import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.FileKind;
import dev.unrat.engine.binary.Bundles;
import dev.unrat.engine.binary.ElfFile;
import dev.unrat.engine.binary.NativeCode;
import dev.unrat.engine.binary.PeFile;
import dev.unrat.engine.binary.Program;
import dev.unrat.engine.binary.Texts;
import dev.unrat.engine.bytecode.BytecodePrinter;
import dev.unrat.engine.bytecode.ClassScanner;
import dev.unrat.engine.bytecode.CodeText;
import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.dotnet.ClrModule;
import dev.unrat.engine.findings.FindingEngine;
import dev.unrat.engine.game.Game;
import dev.unrat.engine.game.Il2Cpp;
import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.metadata.MetadataReader.Metadata;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Text;
import dev.unrat.engine.session.Investigation.Failure;
import dev.unrat.engine.session.Investigation.Location;
import dev.unrat.engine.session.Investigation.Nested;
import dev.unrat.engine.session.Investigation.Resource;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Reads code that does not come as Java class files: Android code, Windows programs, native libraries and games. */
final class Modules {
    private record Module(String id, String kind, int depth) {}

    private static final Set<String> KINDS = Set.of("dex", "pe", "elf", "il2cpp", "asar");
    private static final Set<String> SCRIPTS = Set.of("js", "mjs", "cjs", "py", "pyw", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "wsf", "hta", "lua", "sh", "au3", "ahk");
    private static final int MOST_CLASSES = 250_000;
    private static final int PAGE = 250;

    private final Analyzer analyzer;
    private final Investigation inv;
    private final Cancel cancel;
    private final Progress progress;
    private final ArrayDeque<Module> waiting = new ArrayDeque<>();
    private final Map<String, Set<String>> androidNames = new HashMap<>();
    private final List<Il2Cpp> games = new ArrayList<>();
    private int done;
    private int parts;

    Modules(Analyzer analyzer, Investigation inv, Cancel cancel, Progress progress) {
        this.analyzer = analyzer;
        this.inv = inv;
        this.cancel = cancel;
        this.progress = progress;
    }

    static boolean reads(String kind) {
        return KINDS.contains(kind);
    }

    static boolean script(String extension) {
        return SCRIPTS.contains(extension);
    }

    void add(String id, String kind, int depth) {
        waiting.add(new Module(id, kind, depth));
    }

    // Android packages

    /** Reads the manifest, the names in it and the signature, when an archive is an Android package. */
    void app(ArchiveReader reader, String prefix, Metadata metadata) {
        ArchiveReader.Entry manifest = null;
        ArchiveReader.Entry table = null;
        ArchiveReader.Entry old = null;
        for (ArchiveReader.Entry e : reader.entries()) {
            if (e.path().equals("AndroidManifest.xml") && manifest == null) manifest = e;
            if (e.path().equals("resources.arsc") && table == null) table = e;
            if (e.path().matches("META-INF/[^/]+\\.(RSA|DSA|EC)") && old == null) old = e;
        }
        if (manifest == null) return;
        String archive = prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 2);
        ResourceTable names = null;
        try {
            byte[] xml = reader.read(manifest, 32 << 20);
            // Libraries for developers hold a manifest as plain text and are not apps.
            if (!BinaryXml.looksLike(xml)) return;
            try {
                if (table != null) inv.tables.put(archive, names = new ResourceTable(reader.read(table, 256 << 20)));
            } catch (IOException | RuntimeException ex) {
                metadata.warnings.add("resources.arsc could not be read, so some texts are missing");
            }
            AndroidApp app = AndroidApp.read(archive, BinaryXml.parse(xml), names);
            app.describe(metadata);
            app.signature = ApkSignature.check(reader.source(), old == null ? null : reader.read(old, 4 << 20));
            if (app.split == null) inv.apps.addFirst(app);
            else inv.apps.add(app);
            // For a bundle of several packages, the main one describes the whole file.
            if (!archive.isEmpty() && app.split == null && inv.metadata.mods.isEmpty()) {
                inv.metadata.loaders.addAll(metadata.loaders);
                inv.metadata.mods.addAll(metadata.mods);
            }
        } catch (IOException | RuntimeException ex) {
            inv.failures.add(new Failure(prefix + "AndroidManifest.xml", "read", "The app's manifest is damaged or made unreadable on purpose", false));
        }
    }

    // Everything else, after the archive is known

    void run() throws IOException {
        int workers = Math.max(1, Math.min(6, Runtime.getRuntime().availableProcessors() - 1));
        ExecutorService pool = Executors.newFixedThreadPool(workers, r -> new Thread(null, r, "modules", 16L << 20));
        try {
            while (!waiting.isEmpty()) {
                // Small files are read side by side. What they add is put in place in order.
                Map<Module, Future<Runnable>> running = new java.util.LinkedHashMap<>();
                long together = 0;
                while (!waiting.isEmpty() && together < (128L << 20) && running.size() < 64) {
                    Module m = waiting.poll();
                    long size = inv.locations.get(m.id).open(0x7FFFFFF0L).size();
                    if (!analyzer.account(m.id, size)) continue;
                    if (m.kind.equals("dex")) {
                        finish(running);
                        dex(m, pool);
                        step();
                        continue;
                    }
                    together += size;
                    running.put(m, pool.submit(() -> read(m)));
                }
                finish(running);
                analyzer.parse();
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new CancellationException("Interrupted");
        } finally {
            pool.shutdownNow();
        }
        inv.game = Game.detect(inv);
        for (Il2Cpp g : games) {
            if (inv.game == null) inv.game = new Game();
            inv.game.learn(g);
        }
        for (Resource r : inv.resources) {
            if (r.path().endsWith("global-metadata.dat") && !r.kind().equals("il2cpp") && inv.game != null) {
                inv.failures.add(new Failure(r.id(), "game code", "The list of the game's classes is encrypted, so names and texts of the game code could not be read", false));
                inv.game.notes.add("The list of the game's classes and texts is encrypted. Some games do this against cheating, but it also hides what the code is about");
                inv.game.backend = "IL2CPP";
            }
        }
    }

    private void step() {
        progress.update("code", ++done, done + waiting.size());
    }

    private void finish(Map<Module, Future<Runnable>> running) throws InterruptedException {
        for (var e : running.entrySet()) {
            cancel.check();
            try {
                e.getValue().get().run();
            } catch (ExecutionException ex) {
                if (ex.getCause() instanceof OutOfMemoryError error) throw error;
                if (ex.getCause() instanceof CancellationException stop) throw stop;
                inv.failures.add(ex.getCause() instanceof IOException io ? Analyzer.failure(e.getKey().id, "code", io)
                        : new Failure(e.getKey().id, "code", "The file could not be read (" + ex.getCause().getClass().getSimpleName() + ")", false));
            }
            step();
        }
        running.clear();
    }

    /** Runs beside other files, so it only collects. The result adds what was found. */
    private Runnable read(Module m) throws IOException {
        cancel.check();
        ByteSource source = inv.locations.get(m.id).open(inv.limits.maxEntrySize());
        return switch (m.kind) {
            case "pe" -> windows(m, source);
            case "elf" -> elf(m, source);
            case "il2cpp" -> game(m, source);
            default -> {
                List<Bundles.Part> list = Bundles.asar(source);
                yield () -> {
                    int before = parts;
                    unpack(m, list);
                    nested(m, source, 0, "archive");
                    if (parts - before < list.size()) inv.failures.add(new Failure(m.id, "read", "Not all of its " + list.size() + " files were read", true));
                };
            }
        };
    }

    private void nested(Module m, ByteSource source, int classes, String kind) {
        String sha = null;
        try {
            sha = Analyzer.digest(source);
        } catch (IOException ex) {
            inv.failures.add(Analyzer.failure(m.id, "read", ex));
        }
        inv.nested.add(new Nested(m.id, m.depth, inv.resources.stream().filter(r -> r.id().equals(m.id)).mapToLong(Resource::size).findFirst().orElse(0), sha, true, classes, null, kind));
    }

    private void keep(Collection<ClassInfo> classes) {
        inv.enumeratedClasses += classes.size();
        for (ClassInfo c : classes) {
            if (!c.language.equals("native")) continue;
            // Lets two versions of a file be compared by what their functions use.
            StringBuilder all = new StringBuilder();
            for (MethodInfo m : c.methods) {
                all.append(m.name).append('\n');
                m.calls.forEach(x -> all.append(x.owner()).append('.').append(x.name()).append('\n'));
                m.strings.forEach(x -> all.append(x.value()).append('\n'));
            }
            c.sha256 = c.structure = DexDigest.sha(all.toString());
        }
        for (ClassInfo c : classes) {
            if (inv.classes.size() >= MOST_CLASSES) {
                inv.failures.add(new Failure(c.archive, "code", "The limit of " + MOST_CLASSES + " classes was reached", true));
                return;
            }
            inv.classes.put(c.id, c);
        }
    }

    // Android code

    private void dex(Module m, ExecutorService pool) throws InterruptedException {
        int cut = m.id.lastIndexOf("!/");
        String path = cut < 0 ? m.id : m.id.substring(cut + 2);
        // Android runs these on its own. Code anywhere else has to be loaded by the app.
        boolean main = path.matches("classes\\d*\\.dex") || cut < 0 && m.depth == 0;
        String archive = !main ? m.id : cut < 0 ? "" : m.id.substring(0, cut);
        String prefix = archive.isEmpty() ? "" : archive + "!/";
        List<ClassInfo> found = new ArrayList<>();
        ByteSource source;
        try {
            source = inv.locations.get(m.id).open(inv.limits.maxEntrySize());
            DexCode code = new DexCode(source.read(0, (int) source.size()));
            Set<String> used = androidNames.computeIfAbsent(archive, k -> new HashSet<>());
            List<Future<Object[]>> futures = new ArrayList<>();
            for (var c : code.classes()) {
                String name = DexCode.name(c);
                // Android uses the first class of a name. A second one is unusual, so it is kept in sight.
                String unique = name;
                for (int n = 2; !used.add(unique); n++) unique = name + "#" + n;
                String id = prefix + unique + ".class";
                futures.add(pool.submit(() -> {
                    if (cancel.requested()) return null;
                    String digest;
                    try {
                        digest = DexCode.digest(c);
                    } catch (RuntimeException ex) {
                        // Only makes comparisons less exact.
                        digest = null;
                    }
                    DexCode.Converted made = code.convert(c);
                    if (made.bytes() == null) return new Object[] {new Failure(id, "code", made.problem(), false)};
                    ClassInfo info = ClassScanner.scan(id, archive, made.bytes());
                    info.language = "android";
                    if (digest != null) info.sha256 = info.structure = digest;
                    if (made.problem() != null) {
                        return new Object[] {info, Location.packed(made.bytes()), new Failure(id, "code", made.problem(), false)};
                    }
                    return new Object[] {info, Location.packed(made.bytes())};
                }));
            }
            for (Future<Object[]> f : futures) {
                cancel.check();
                Object[] r = f.get();
                if (r == null) continue;
                if (r[0] instanceof ClassInfo c) {
                    inv.locations.put(c.id, (Location) r[1]);
                    found.add(c);
                } else {
                    inv.enumeratedClasses++;
                }
                if (r[r.length - 1] instanceof Failure x) inv.failures.add(x);
            }
        } catch (IOException ex) {
            inv.failures.add(Analyzer.failure(m.id, "code", ex));
            return;
        } catch (ExecutionException ex) {
            if (ex.getCause() instanceof OutOfMemoryError error) throw error;
            inv.failures.add(new Failure(m.id, "code", "The Android code could not be read (" + ex.getCause().getClass().getSimpleName() + ")", false));
            return;
        }
        keep(found);
        if (!main) nested(m, source, found.size(), "dex");
    }

    // Windows programs and native libraries

    private Runnable windows(Module m, ByteSource source) throws IOException {
        PeFile pe = new PeFile(source);
        Program p = Program.of(m.id, pe);
        String file = m.id.substring(m.id.lastIndexOf('/') + 1);
        List<ClassInfo> classes = new ArrayList<>();
        Map<String, CodeText> code = new HashMap<>();
        List<Bundles.Part> inside = new ArrayList<>();
        ByteSource[] archive = {null};
        long end = pe.overlay == null ? pe.size : pe.overlay.offset();
        Texts texts = Texts.find(source, 0, end, true, FindingEngine::matters);
        p.learn(texts.kept);
        attached(pe, p, inside, archive);
        if (pe.overlay != null) p.learn(Texts.find(source, end, end + Math.min(pe.overlay.size(), 1 << 16), true, FindingEngine::matters).kept);
        for (PeFile.Embedded r : pe.resources) {
            byte[] head = source.read(r.offset(), (int) Math.min(64 + 16, r.size()));
            String kind = FileKind.detect(head.length < 16 ? java.util.Arrays.copyOf(head, 16) : head);
            boolean own = !Set.of("icon", "cursor", "bitmap", "menu", "dialog", "strings", "version", "manifest").contains(r.type()) && !r.type().startsWith("type ");
            if (own && r.size() >= 512 || reads(kind) || kind.equals("zip")) {
                inside.add(new Bundles.Part("resources/" + r.type() + "/" + r.name(), ByteSource.slice(source, r.offset(), r.size()), null, r.size(), r.size()));
            }
        }
        if (pe.clr != null) {
            try {
                ClrModule net = new ClrModule(pe, m.id);
                p.runtime = net.runtime();
                p.assembly = net.assembly();
                p.references.addAll(net.references());
                classes.addAll(net.classes());
                for (ClassInfo c : classes) code.put(c.id, net.text(c.id));
                for (ClrModule.Embedded e : net.resources()) inside.add(new Bundles.Part("resources/" + e.name(), e.data(), null, e.data().size(), e.data().size()));
                if (net.unread > 0) p.notes.add(net.unread + " functions could not be read. They may be encrypted until the program runs");
            } catch (ArchiveException ex) {
                p.notes.add(ex.getMessage());
            }
        } else {
            machine(m.id, file, pe, texts, p, classes, code);
        }
        return () -> {
            inv.programs.add(p);
            keep(classes);
            inv.code.putAll(code);
            nested(m, source, classes.size(), pe.clr != null ? "dotnet" : "native");
            if (texts.skipped > 0) p.notes.add(texts.skipped + " unremarkable texts were left out");
            unpack(m, inside);
            if (archive[0] != null) {
                try {
                    analyzer.inside(m.id + "!/attached.zip", archive[0], m.depth + 1);
                    p.notes.add("An archive is attached to the program. Its content is listed below it");
                } catch (IOException ex) {
                    inv.failures.add(Analyzer.failure(m.id + "!/attached.zip", "nested archive", ex));
                }
            }
        };
    }

    /** Looks at what a program carries behind its own content. */
    private void attached(PeFile pe, Program p, List<Bundles.Part> inside, ByteSource[] archive) throws IOException {
        try {
            List<Bundles.Part> net = p.built.contains(".NET") || pe.overlay != null && pe.overlay.size() > (1 << 20) ? Bundles.dotnet(pe) : null;
            if (net != null) {
                p.built.add(".NET single file");
                inside.addAll(net);
                return;
            }
        } catch (IOException | IndexOutOfBoundsException ex) {
            p.notes.add("The files packed into this .NET program could not be listed");
        }
        if (pe.overlay == null) return;
        ByteSource rest = ByteSource.slice(pe.source, pe.overlay.offset(), pe.overlay.size());
        List<Bundles.Part> python = null;
        try {
            python = Bundles.python(rest);
        } catch (IOException | IndexOutOfBoundsException ex) {
            p.notes.add("The files packed into this Python program could not be listed");
        }
        if (python != null) {
            p.built.add("PyInstaller (Python)");
            inside.addAll(python);
            p.notes.add("The program is written in Python. Texts of its main scripts were read. Modules inside .pyz files were not");
            return;
        }
        byte[] head = rest.read(0, (int) Math.min(4096, rest.size()));
        String kind = head.length < 16 ? "" : FileKind.detect(head);
        if (kind.equals("zip")) {
            archive[0] = pe.source;
            return;
        }
        String text = new String(head, java.nio.charset.StandardCharsets.ISO_8859_1);
        boolean installer = text.contains("NullsoftInst") || p.built.contains("Inno Setup installer") || kind.equals("7z") || kind.equals("rar") || text.contains(";!@Install@!UTF-8!");
        if (text.contains("NullsoftInst")) p.built.add("NSIS installer");
        if (kind.equals("7z") || text.contains(";!@Install@!UTF-8!")) p.built.add("7-Zip self-extracting archive");
        if (kind.equals("rar")) p.built.add("WinRAR self-extracting archive");
        if (installer) {
            p.notes.add("This is an installer or self-extracting archive. The files it installs were not inspected. Unpack it with 7-Zip without running it, put the files into a ZIP file and open that");
        }
        inside.add(new Bundles.Part("attached data", rest, null, rest.size(), rest.size()));
    }

    private void machine(String id, String file, PeFile pe, Texts texts, Program p, List<ClassInfo> classes, Map<String, CodeText> code) throws IOException {
        Set<String> located = new HashSet<>();
        Set<String> used = new HashSet<>();
        if (NativeCode.supports(pe)) {
            NativeCode reader = new NativeCode(pe, texts.kept);
            List<MethodInfo> methods = reader.scan();
            if (reader.partial) p.notes.add("The program is very large, so only part of its machine code was read");
            for (int i = 0; i < methods.size(); i += PAGE) {
                ClassInfo c = module(id, file + " functions" + (methods.size() > PAGE ? " " + (i / PAGE + 1) : ""));
                c.methods.addAll(methods.subList(i, Math.min(methods.size(), i + PAGE)));
                for (MethodInfo x : c.methods) {
                    for (Call call : x.calls) {
                        located.add(call.owner() + "!" + call.name());
                        c.references.add(call.owner());
                    }
                    x.strings.forEach(t -> used.add(t.value()));
                }
                classes.add(c);
                code.put(c.id, machineText(id, c));
            }
        } else {
            p.notes.add("Code for " + pe.architecture() + " processors is not shown. Its texts and the functions it uses were read");
        }
        List<Call> rest = new ArrayList<>();
        for (PeFile.Import i : pe.imports) if (!located.contains(i.library() + "!" + i.name())) rest.add(new Call(i.library(), i.name(), "", -1, -1, false));
        loose(id, file, rest, texts.kept.stream().filter(t -> !used.contains(t.value())).toList(), classes, code);
    }

    private static ClassInfo module(String id, String name) {
        ClassInfo c = new ClassInfo(id + "!/" + name + ".class", id);
        c.name = name;
        c.language = "native";
        return c;
    }

    /** Functions and texts whose place in the code is not known. */
    private static void loose(String id, String file, List<Call> calls, List<Text> texts, List<ClassInfo> classes, Map<String, CodeText> code) {
        if (!calls.isEmpty()) {
            ClassInfo c = module(id, file + " imports");
            MethodInfo m = new MethodInfo("(used functions)", "", 0);
            m.synthesized = true;
            m.calls.addAll(calls);
            calls.forEach(x -> c.references.add(x.owner()));
            c.methods.add(m);
            classes.add(c);
            code.put(c.id, list("// Functions this file uses from other libraries. Where in the code is not known.\n", calls.stream().map(x -> x.owner() + "  " + x.name()).toList(), m));
        }
        texts(id, file + " texts", texts, "// Texts in this file that no function shown here refers to. The number is the place in the file.\n", classes, code);
    }

    private static void texts(String id, String name, List<Text> texts, String title, List<ClassInfo> classes, Map<String, CodeText> code) {
        int page = 4000;
        for (int i = 0; i < texts.size(); i += page) {
            ClassInfo c = module(id, name + (texts.size() > page ? " " + (i / page + 1) : ""));
            MethodInfo m = new MethodInfo("(texts)", "", 0);
            m.synthesized = true;
            m.strings.addAll(texts.subList(i, Math.min(texts.size(), i + page)));
            c.methods.add(m);
            classes.add(c);
            code.put(c.id, list(title, null, m));
        }
    }

    private static final SourceDecompiler.Source NO_SOURCE = new SourceDecompiler.Source(null, null, List.of(), null,
            "Machine code cannot be turned back into the source it was written in. The instruction view shows what it does.");

    private static CodeText list(String title, List<String> lines, MethodInfo m) {
        return new CodeText() {
            @Override
            public SourceDecompiler.Source source() {
                return NO_SOURCE;
            }

            @Override
            public BytecodePrinter.Listing listing() {
                StringBuilder out = new StringBuilder(title).append('\n');
                List<BytecodePrinter.Anchor> anchors = new ArrayList<>(List.of(new BytecodePrinter.Anchor(m.name, m.desc, -1, 1)));
                int line = 3;
                if (lines != null) for (String s : lines) out.append(s).append('\n');
                else for (Text t : m.strings) {
                    anchors.add(new BytecodePrinter.Anchor(m.name, m.desc, t.offset(), line++));
                    out.append(String.format("%08x  %s%n", t.offset(), FindingEngine.shown(t.value())).replace("\r", ""));
                }
                return new BytecodePrinter.Listing(out.toString(), anchors);
            }
        };
    }

    private String openId;
    private NativeCode openCode;

    /** Reading a program again takes a moment, so the last one stays at hand. */
    private synchronized NativeCode machine(String id) throws IOException {
        if (!id.equals(openId)) {
            PeFile pe = new PeFile(inv.locations.get(id).open(inv.limits.maxEntrySize()));
            NativeCode code = new NativeCode(pe, Texts.find(pe.source, 0, pe.overlay == null ? pe.size : pe.overlay.offset(), true, FindingEngine::matters).kept);
            code.scan();
            openCode = code;
            openId = id;
        }
        return openCode;
    }

    private CodeText machineText(String id, ClassInfo c) {
        return new CodeText() {
            @Override
            public SourceDecompiler.Source source() {
                return NO_SOURCE;
            }

            @Override
            public BytecodePrinter.Listing listing() throws IOException {
                NativeCode code = machine(id);
                StringBuilder out = new StringBuilder("// Machine code of functions that use Windows or a text. Functions that do neither are not listed.\n"
                        + "// The number on the left is the address of each instruction while the program runs.\n");
                List<BytecodePrinter.Anchor> anchors = new ArrayList<>();
                int[] line = {3};
                for (MethodInfo m : c.methods) {
                    out.append('\n').append(m.name).append(":\n");
                    line[0]++;
                    anchors.add(new BytecodePrinter.Anchor(m.name, m.desc, -1, line[0]++));
                    code.print(m, 600, (place, text) -> {
                        anchors.add(new BytecodePrinter.Anchor(m.name, m.desc, place, line[0]++));
                        out.append(text).append('\n');
                    });
                }
                return new BytecodePrinter.Listing(out.toString(), anchors);
            }
        };
    }

    private Runnable elf(Module m, ByteSource source) throws IOException {
        ElfFile elf = new ElfFile(source);
        Program p = Program.of(m.id, elf);
        String file = m.id.substring(m.id.lastIndexOf('/') + 1);
        List<ClassInfo> classes = new ArrayList<>();
        Map<String, CodeText> code = new HashMap<>();
        Texts texts = Texts.find(source, 0, elf.size, false, FindingEngine::matters);
        p.learn(texts.kept);
        Set<String> symbols = new HashSet<>(elf.imports);
        symbols.addAll(elf.exports);
        loose(m.id, file, elf.imports.stream().map(i -> new Call("native", i, "", -1, -1, false)).toList(),
                texts.kept.stream().filter(t -> !symbols.contains(t.value())).toList(), classes, code);
        return () -> {
            inv.programs.add(p);
            keep(classes);
            inv.code.putAll(code);
            nested(m, source, classes.size(), "native");
            if (texts.skipped > 0) p.notes.add(texts.skipped + " unremarkable texts were left out");
        };
    }

    // Games

    private Runnable game(Module m, ByteSource source) throws IOException {
        Il2Cpp game = new Il2Cpp(source.read(0, (int) source.size()), m.id);
        List<ClassInfo> classes = new ArrayList<>(game.classes);
        Map<String, CodeText> code = new HashMap<>();
        Map<String, List<ClassInfo>> byTop = new HashMap<>();
        for (ClassInfo c : classes) byTop.computeIfAbsent(c.topLevel(), k -> new ArrayList<>()).add(c);
        for (ClassInfo c : classes) {
            List<ClassInfo> group = byTop.get(c.topLevel());
            ClassInfo top = group.stream().filter(x -> x.name.equals(c.topLevel())).findFirst().orElse(c);
            code.put(c.id, Il2Cpp.outline(top, group));
        }
        List<Text> loose = game.structured ? game.texts : Texts.find(source, 0, source.size(), false, FindingEngine::matters).kept;
        texts(m.id, "Game texts", loose, "// Texts that the game's code uses. Which function uses which text is not stored in a readable way.\n", classes, code);
        return () -> {
            games.add(game);
            keep(classes);
            inv.code.putAll(code);
            nested(m, source, classes.size(), "il2cpp");
        };
    }

    // Files inside of other files

    private void unpack(Module m, List<Bundles.Part> list) {
        Set<String> used = new HashSet<>();
        for (Bundles.Part part : list) {
            if (cancel.requested()) return;
            if (++parts > inv.limits.maxEntries()) {
                inv.failures.add(new Failure(m.id, "read", "Entry limit reached", true));
                return;
            }
            String path = ArchiveReader.printable(part.path());
            String id = m.id + "!/" + path;
            for (int n = 2; !used.add(id); n++) id = m.id + "!/" + path + "#" + n;
            inv.locations.put(id, Location.of(part));
            try {
                byte[] head = part.head(4096);
                String kind = FileKind.detect(head.length < 16 ? java.util.Arrays.copyOf(head, 16) : head);
                String ext = FileKind.extension(path);
                double entropy = 0;
                if (kind.equals("binary") && part.size() >= 4096) entropy = Math.round(FileKind.entropy(part.head(1 << 20)) * 100) / 100.0;
                boolean named = !path.startsWith("resources/") && FileKind.mismatch(ext, kind);
                inv.resources.add(new Resource(id, m.id, path, part.size(), part.packed(), kind, ext, named, entropy));
                boolean script = script(ext);
                boolean python = path.startsWith("scripts/") && path.endsWith(".pyc");
                if (m.depth + 1 > inv.limits.maxNesting()) {
                    if (reads(kind) || kind.equals("zip")) inv.failures.add(new Failure(id, "read", "Nesting depth limit reached", true));
                } else if (reads(kind)) {
                    add(id, kind, m.depth + 1);
                } else if (kind.equals("zip")) {
                    ByteSource data = part.compression() == null ? part.stored() : ByteSource.of(part.read(inv.limits.maxEntrySize()));
                    analyzer.inside(id, data, m.depth + 1);
                } else if (kind.equals("text") && part.size() < (16 << 20) && !path.contains("node_modules/") && analyzer.account(id, part.size())) {
                    analyzer.text(new String(part.read(16 << 20), java.nio.charset.StandardCharsets.UTF_8), id, script);
                } else if (python && analyzer.account(id, part.size())) {
                    StringBuilder all = new StringBuilder();
                    for (Text t : Texts.find(ByteSource.of(part.read(16 << 20)), 0, part.size(), false, FindingEngine::matters).kept) all.append(t.value()).append('\n');
                    analyzer.text(all.toString(), id, true);
                }
            } catch (IOException ex) {
                inv.failures.add(Analyzer.failure(id, "read", ex));
            }
        }
    }

    static MetadataReader.Mod describe(Program p) {
        MetadataReader.Mod mod = new MetadataReader.Mod();
        mod.loader = "windows";
        mod.file = p.id;
        mod.id = p.version.getOrDefault("InternalName", p.id);
        mod.name = p.version.getOrDefault("ProductName", p.version.getOrDefault("FileDescription", p.id));
        mod.version = p.version.getOrDefault("FileVersion", p.version.get("ProductVersion"));
        mod.description = p.version.get("FileDescription");
        if (p.version.get("CompanyName") != null) mod.authors.add(p.version.get("CompanyName"));
        return mod;
    }
}
