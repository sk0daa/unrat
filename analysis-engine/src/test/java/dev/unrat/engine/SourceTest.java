package dev.unrat.engine;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.comparison.Comparer;
import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.graph.GraphBuilder;
import dev.unrat.engine.models.Json;
import dev.unrat.engine.session.Analyzer;
import dev.unrat.engine.session.Cancel;
import dev.unrat.engine.session.Investigation;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SourceTest {
    @TempDir Path dir;

    @Test
    void decompilesWithSymbolPositions() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.cleanMod("1.0.0"));
        var s = SourceDecompiler.decompile(inv, "example/fixture/FixtureMod.class");
        assertNull(s.error());
        assertTrue(s.text().contains("class FixtureMod"));
        var call = s.tokens().stream().filter(t -> t.type().equals("m") && t.name().equals("load")).findFirst().orElseThrow();
        assertEquals("load", s.text().substring(call.start(), call.start() + call.length()));
        assertEquals("example/fixture/Config", call.owner());
        assertTrue(s.tokens().stream().anyMatch(t -> t.declaration() && "onInitializeClient".equals(t.name())));
    }

    @Test
    void failedDecompilationKeepsBytecode() throws Exception {
        Investigation inv = Support.analyze(dir, Map.of("Bad.class", new byte[] {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 65, 0, 9}));
        var s = SourceDecompiler.decompile(inv, "Bad.class");
        assertNull(s.text());
        assertNotNull(s.error());
        assertNotNull(Views.bytecode(inv, "Bad.class").get("text"));
    }

    @Test
    void bytecodeAnchorsMatchEvidenceOffsets() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.suspiciousMod());
        var e = Support.finding(inv, "CRED-SESSION").evidence().get(0);
        Map<String, Object> view = Views.bytecode(inv, e.targetId());
        String[] lines = view.get("text").toString().split("\n");
        List<?> anchor = ((List<?>) view.get("anchors")).stream().map(a -> (List<?>) a)
                .filter(a -> a.get(0).equals(e.method()) && a.get(2).equals(e.offset())).findFirst().orElseThrow();
        assertTrue(lines[(Integer) anchor.get(3) - 1].contains("method_1674"));
    }

    @Test
    void extractsRelationships() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.suspiciousMod());
        assertTrue(inv.incoming("example/fixture/Telemetry").contains("example/fixture/FixtureMod"));
        var g = new GraphBuilder(inv, 100).build("classes", null, 1);
        assertTrue(g.edges().stream().anyMatch(e -> e.source().endsWith("FixtureMod.class") && e.target().endsWith("Telemetry.class") && e.kind().equals("call")));
        assertEquals("CRITICAL", g.nodes().stream().filter(n -> n.label().equals("Telemetry")).findFirst().orElseThrow().severity());
        for (String mode : List.of("packages", "entrypoints", "findings")) assertFalse(new GraphBuilder(inv, 100).build(mode, null, 1).nodes().isEmpty(), mode);
        for (String mode : List.of("methods", "neighbourhood")) assertTrue(new GraphBuilder(inv, 100).build(mode, "example/fixture/FixtureMod.class", 1).nodes().size() > 1, mode);
        var small = new GraphBuilder(inv, 10).build("classes", null, 1);
        assertTrue(small.nodes().size() <= 10);
        assertEquals(1, ((List<?>) Views.references(inv, "example/fixture/Config", "load", "()V", 10).get("items")).size());
    }

    @Test
    void comparesArchives() throws Exception {
        Investigation bad = Support.analyze(dir, Fixtures.suspiciousMod());
        Investigation good = Support.analyze(dir, Fixtures.cleanMod("1.1.0"));
        var r = Comparer.compare(bad, good);
        assertFalse(r.identicalFiles());
        assertEquals(2, r.classCounts().get("added"));
        assertEquals(1, r.classCounts().get("modified"));
        assertEquals(1, r.classCounts().get("identical"));
        assertEquals(1, r.resourceCounts().get("added"));
        assertTrue(r.metadata().stream().anyMatch(c -> c.field().equals("Mod fixture: version") && c.reference().equals("1.1.0")));
        assertTrue(r.newFindings().stream().anyMatch(f -> f.rule().equals("CRED-SESSION")));
        assertTrue(Comparer.compare(good, good).identicalFiles());
    }

    @Test
    void recognisesRebuiltClasses() throws Exception {
        Map<String, String[]> body = Map.of("a", new String[] {"same", Fixtures.EXEC});
        Investigation a = Support.analyze(dir, Map.of("T.class", Fixtures.type("T", true, body)));
        Investigation b = Support.analyze(dir, Map.of("T.class", Fixtures.type("T", false, body)));
        assertEquals(1, Comparer.compare(a, b).classCounts().get("rebuilt"));
    }

    @Test
    void cancellationKeepsPartialResults() throws Exception {
        Map<String, byte[]> m = new LinkedHashMap<>();
        for (int i = 0; i < 3000; i++) m.put("p/C" + i + ".class", Fixtures.type("p/C" + i, false, Map.of("a", new String[] {"s" + i})));
        Path f = Files.write(dir.resolve("big.jar"), Fixtures.zip(m));
        Cancel cancel = new Cancel();
        Investigation inv = Analyzer.run("c", f, "big.jar", Limits.DEFAULT, cancel, (stage, done, total) -> { if (stage.equals("parsing")) cancel.request(); });
        assertTrue(inv.cancelled);
        assertFalse(inv.complete());
        assertTrue(inv.classes.size() < 3000);
        Cancel early = new Cancel();
        early.request();
        assertThrows(CancellationException.class, () -> Analyzer.run("c", f, "big.jar", Limits.DEFAULT, early, (s, d, t) -> {}));
    }

    /** Jumps between everything and everything make the decompiler copy code until time or memory runs out. */
    private static byte[] tangle(int size) {
        org.objectweb.asm.ClassWriter w = new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_MAXS);
        w.visit(50, 1, "t/Tangle", null, "java/lang/Object", null);
        var ok = w.visitMethod(9, "fine", "()I", null, null);
        ok.visitCode();
        ok.visitIntInsn(17, 4321);
        ok.visitInsn(172);
        ok.visitMaxs(0, 0);
        ok.visitEnd();
        var m = w.visitMethod(9, "tangled", "(I)I", null, null);
        m.visitCode();
        java.util.Random random = new java.util.Random(7);
        org.objectweb.asm.Label[] at = new org.objectweb.asm.Label[size];
        for (int i = 0; i < size; i++) at[i] = new org.objectweb.asm.Label();
        for (int i = 0; i < size; i++) {
            m.visitLabel(at[i]);
            m.visitIincInsn(0, i % 100 + 1);
            m.visitVarInsn(21, 0);
            m.visitJumpInsn(154, at[random.nextInt(size)]);
            m.visitVarInsn(21, 0);
            m.visitJumpInsn(155, at[random.nextInt(size)]);
        }
        m.visitVarInsn(21, 0);
        m.visitInsn(172);
        m.visitMaxs(0, 0);
        m.visitEnd();
        w.visitEnd();
        return w.toByteArray();
    }

    private static long working() {
        return Thread.getAllStackTraces().keySet().stream().filter(t -> t.getThreadGroup() != null && t.getThreadGroup().getClass().getSimpleName().equals("Halt")).count();
    }

    @Test
    void givesUpOnTangledMethodsAndKeepsTheRest() throws Exception {
        Limits d = Limits.DEFAULT;
        Limits short_ = new Limits(d.maxArchiveSize(), d.maxEntries(), d.maxEntrySize(), d.maxExpandedSize(), d.maxClassSize(), d.maxNesting(), d.maxRatio(), 12);
        Investigation inv = Support.analyze(dir, Fixtures.zip(Map.of("t/Tangle.class", tangle(700))), short_);
        SourceDecompiler.Source s = SourceDecompiler.decompile(inv, "t/Tangle.class");
        assertNotNull(s.text(), s.error());
        assertTrue(s.text().contains("4321") && s.text().contains("Couldn't be decompiled"), s.text().substring(0, Math.min(2000, s.text().length())));
        // The abandoned method no longer uses the processor or memory.
        for (int i = 0; i < 40 && working() > 0; i++) Thread.sleep(50);
        assertEquals(0, working());
    }

    @Test
    void separatesLibrariesButKeepsAnythingNoted() throws Exception {
        Map<String, byte[]> files = new java.util.LinkedHashMap<>(Fixtures.cleanMod("1.0.0"));
        files.put("com/google/gson/Gson.class", named("com/google/gson/Gson", false));
        files.put("okhttp3/Hidden.class", named("okhttp3/Hidden", true));
        files.put("META-INF/jars/undeclared.jar", Fixtures.zip(Map.of("un/declared/Thing.class", named("un/declared/Thing", false))));
        files.put("fabric.mod.json", new String(files.get("fabric.mod.json"), java.nio.charset.StandardCharsets.UTF_8)
                .replaceFirst("\\{", "{\"jars\": [{\"file\": \"META-INF/jars/other.jar\"}],").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        files.put("META-INF/jars/other.jar", Fixtures.zip(Map.of("some/other/Thing.class", named("some/other/Thing", false))));
        Investigation inv = Support.analyze(dir, files);
        var split = dev.unrat.engine.decompiler.Libraries.split(inv, SourceDecompiler.units(inv));
        assertEquals(Map.of("Gson", 1, "META-INF/jars/other.jar", 1), split.left(), () -> inv.findings.toString());
        assertTrue(split.own().stream().anyMatch(c -> c.name.equals("okhttp3/Hidden")), "a library name hides nothing");
        assertTrue(split.own().stream().anyMatch(c -> c.name.equals("un/declared/Thing")), "a noted archive stays");
        Investigation library = Support.analyze(dir, Map.of("com/google/gson/Gson.class", named("com/google/gson/Gson", false)));
        assertEquals(1, dev.unrat.engine.decompiler.Libraries.split(library, SourceDecompiler.units(library)).own().size());
    }

    private static byte[] named(String name, boolean starts) {
        org.objectweb.asm.ClassWriter w = new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_MAXS);
        w.visit(61, 1, name, null, "java/lang/Object", null);
        var m = w.visitMethod(9, "go", "(Ljava/lang/String;)V", null, null);
        m.visitCode();
        if (starts) {
            m.visitMethodInsn(184, "java/lang/Runtime", "getRuntime", "()Ljava/lang/Runtime;", false);
            m.visitVarInsn(25, 0);
            m.visitMethodInsn(182, "java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;", false);
            m.visitInsn(87);
        }
        m.visitInsn(177);
        m.visitMaxs(0, 0);
        m.visitEnd();
        w.visitEnd();
        return w.toByteArray();
    }

    @Test
    void sourceTextIsNotReportedAsChecked() throws Exception {
        assertEquals("unchecked", Views.brief(Support.analyze(dir, Map.of("cleaned/A.java", "class A {}".getBytes()))).get("priority"));
        assertEquals("low", Views.brief(Support.analyze(dir, Fixtures.cleanMod("1.0.0"))).get("priority"));
    }

    @Test
    void opensSingleClassFile() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.type("solo/One", true, Map.of()), Limits.DEFAULT);
        assertEquals(1, inv.classes.size());
        assertNotNull(SourceDecompiler.decompile(inv, inv.classes.keySet().iterator().next()).text());
    }

    @Test
    void serverAnswersEveryRequest() throws Exception {
        Path f = Files.write(dir.resolve("m.jar"), Fixtures.zip(Fixtures.suspiciousMod()));
        String requests = "{\"id\":1,\"method\":\"nope\"}\n{\"id\":2,\"method\":\"class\",\"params\":{\"session\":\"x\"}}\n"
                + "{\"id\":3,\"method\":\"inspect\",\"params\":{\"path\":" + Json.MAPPER.writeValueAsString(f.toString()) + ",\"name\":\"m.jar\"}}\n";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        var in = new java.io.SequenceInputStream(new ByteArrayInputStream(requests.getBytes()), new java.io.InputStream() {
            @Override
            public int read() {
                // Hold the pipe open until all replies are out, as the desktop host does.
                for (int i = 0; i < 200 && !out.toString().contains("\"id\":3"); i++) {
                    try { Thread.sleep(20); } catch (InterruptedException e) { return -1; }
                }
                return -1;
            }
        });
        new Server(in, out).run();
        Map<Long, JsonNode> replies = new LinkedHashMap<>();
        for (String line : out.toString().split("\n")) {
            JsonNode n = Json.MAPPER.readTree(line);
            if (n.has("id")) replies.put(n.get("id").asLong(), n);
        }
        assertEquals("request", replies.get(1L).path("error").path("code").asText());
        assertTrue(replies.get(2L).has("error"));
        assertEquals("urgent", replies.get(3L).path("result").path("priority").asText());
    }
}
