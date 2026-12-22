package dev.unrat.engine;

import static org.junit.jupiter.api.Assertions.*;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.session.Investigation;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ArchiveTest {
    @TempDir Path dir;

    private static byte[] rename(byte[] zip, String from, String to, boolean centralOnly) {
        assertEquals(from.length(), to.length());
        byte[] out = zip.clone();
        byte[] f = from.getBytes(StandardCharsets.UTF_8);
        int central = -1;
        for (int i = 0; i + 4 < out.length; i++) if (out[i] == 'P' && out[i + 1] == 'K' && out[i + 2] == 1 && out[i + 3] == 2) { central = i; break; }
        for (int i = centralOnly ? central : 0; i + f.length <= out.length; i++) {
            if (java.util.Arrays.equals(out, i, i + f.length, f, 0, f.length)) System.arraycopy(to.getBytes(StandardCharsets.UTF_8), 0, out, i, f.length);
        }
        return out;
    }

    private static boolean anomaly(Investigation inv, String kind) {
        return inv.anomalies.stream().anyMatch(a -> a.kind().equals(kind));
    }

    @Test
    void readsOrdinaryArchiveAndHashesIt() throws Exception {
        byte[] data = Fixtures.zip(Fixtures.cleanMod("1.0.0"));
        Investigation inv = Support.analyze(dir, data, Limits.DEFAULT);
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data)), inv.sha256);
        assertEquals(2, inv.classes.size());
        assertEquals(3, inv.resources.size());
        assertTrue(inv.complete());
        assertTrue(inv.anomalies.isEmpty());
    }

    @Test
    void reportsDuplicatesAndKeepsBoth() throws Exception {
        Map<String, byte[]> m = new LinkedHashMap<>();
        m.put("a/One.class", Fixtures.type("a/One", false, Map.of()));
        m.put("a/Two.class", Fixtures.type("a/Two", false, Map.of()));
        Investigation inv = Support.analyze(dir, rename(Fixtures.zip(m), "a/Two.class", "a/One.class", false), Limits.DEFAULT);
        assertTrue(anomaly(inv, "duplicate"));
        assertEquals(2, inv.classes.size());
        assertNotNull(inv.classes.get("a/One.class#2"));
    }

    @Test
    void reportsHeaderDisagreement() throws Exception {
        Investigation inv = Support.analyze(dir, rename(Fixtures.zip(Map.of("shown.txt", Fixtures.utf("x"), "A.class", Fixtures.type("A", false, Map.of()))), "A.class", "B.class", true), Limits.DEFAULT);
        assertTrue(anomaly(inv, "header-mismatch"));
    }

    @Test
    void flagsTraversalAndNeverWritesIt() throws Exception {
        Path box = Files.createDirectories(dir.resolve("box"));
        Investigation inv = Support.analyze(box, Map.of("../../escape.txt", Fixtures.utf("x"), "C:/evil.txt", Fixtures.utf("x")));
        assertEquals(2, inv.anomalies.stream().filter(a -> a.kind().equals("unsafe-name")).count());
        assertEquals(Finding(inv, "ARC-STRUCTURE"), "HIGH");
        try (Stream<Path> files = Files.walk(dir)) {
            assertTrue(files.noneMatch(p -> p.getFileName().toString().contains("escape") || p.getFileName().toString().contains("evil")));
        }
    }

    private static String Finding(Investigation inv, String rule) {
        return Support.finding(inv, rule).severity().name();
    }

    @Test
    void treatsClassNamedLikeDirectoryAsClass() throws Exception {
        byte[] zip = rename(Fixtures.zip(Map.of("pkg/Hide.classX", Fixtures.type("pkg/Hide", false, Map.of()))), "pkg/Hide.classX", "pkg/Hide.class/", false);
        Investigation inv = Support.analyze(dir, zip, Limits.DEFAULT);
        assertTrue(anomaly(inv, "disguised-directory"));
        assertEquals("pkg/Hide", inv.classes.get("pkg/Hide.class").name);
    }

    @Test
    void refusesOversizedEntriesButKeepsTheRest() throws Exception {
        Limits small = new Limits(1 << 20, 100, 4096, 1 << 20, 4096, 2, 100, 10);
        Investigation inv = Support.analyze(dir, Fixtures.zip(Map.of("Big.class", new byte[8192], "Ok.class", Fixtures.type("Ok", false, Map.of()))), small);
        assertEquals(1, inv.classes.size());
        assertTrue(inv.failures.get(0).limit());
        assertFalse(inv.complete());
        assertEquals("UNKNOWN", Finding(inv, "ARC-UNREADABLE"));
    }

    @Test
    void stopsExtremeCompressionRatios() throws Exception {
        Limits l = new Limits(1 << 20, 100, 64 << 20, 128 << 20, 8 << 20, 2, 100, 10);
        ArchiveReader r = new ArchiveReader(ByteSource.of(Fixtures.zip(Map.of("bomb.bin", new byte[32 << 20]))), l);
        ArchiveException ex = assertThrows(ArchiveException.class, () -> r.read(r.entries().get(0), Long.MAX_VALUE));
        assertTrue(ex.limit);
    }

    @Test
    void enforcesTotalExpansionLimit() throws Exception {
        Limits l = new Limits(1 << 20, 100, 1 << 20, 40_000, 1 << 20, 2, 5000, 10);
        Map<String, byte[]> m = new LinkedHashMap<>();
        for (int i = 0; i < 5; i++) m.put(i + ".txt", new byte[20_000]);
        for (var e : m.entrySet()) java.util.Arrays.fill(e.getValue(), (byte) 'a');
        Investigation inv = Support.analyze(dir, Fixtures.zip(m), l);
        assertTrue(inv.failures.stream().anyMatch(f -> f.reason().contains("Expanded size")));
    }

    @Test
    void limitsNesting() throws Exception {
        byte[] inner = Fixtures.zip(Map.of("Deep.class", Fixtures.type("Deep", false, Map.of())));
        for (int i = 0; i < 6; i++) inner = Fixtures.zip(Map.of("n" + i + ".jar", inner));
        Investigation inv = Support.analyze(dir, inner, Limits.DEFAULT);
        assertTrue(inv.failures.stream().anyMatch(f -> f.reason().contains("Nesting")));
        assertTrue(inv.classes.isEmpty());
    }

    @Test
    void analysesNestedLibraries() throws Exception {
        byte[] lib = Fixtures.zip(Map.of("lib/Tool.class", Fixtures.type("lib/Tool", false, Map.of())));
        Map<String, byte[]> m = Fixtures.cleanMod("1.0.0");
        m.put("META-INF/jars/tool.jar", lib);
        Investigation inv = Support.analyze(dir, m);
        assertNotNull(inv.classes.get("META-INF/jars/tool.jar!/lib/Tool.class"));
        assertEquals(1, inv.nested.get(0).classes());
        assertNotNull(Support.finding(inv, "RES-UNDECLARED"));
    }

    @Test
    void rejectsMalformedArchives() {
        assertThrows(ArchiveException.class, () -> Support.analyze(dir, new byte[100], Limits.DEFAULT));
        assertThrows(IOException.class, () -> {
            byte[] z = Fixtures.zip(Fixtures.cleanMod("1"));
            Support.analyze(dir, java.util.Arrays.copyOf(z, z.length - 30), Limits.DEFAULT);
        });
        assertThrows(ArchiveException.class, () -> Support.analyze(dir, new byte[2 << 20], new Limits(1 << 20, 1, 1, 1, 1, 1, 1, 1)));
    }

    /** Random damage must end in a result or an IOException, never in another exception. */
    @Test
    void survivesRandomCorruption() throws Exception {
        byte[] z = Fixtures.zip(Fixtures.suspiciousMod());
        java.util.Random random = new java.util.Random(42);
        for (int i = 0; i < 400; i++) {
            byte[] c = z.clone();
            for (int k = 0; k < 1 + i % 12; k++) c[random.nextInt(c.length)] = (byte) random.nextInt(256);
            try {
                Support.analyze(dir, c, Limits.DEFAULT).close();
            } catch (IOException expected) {
                assertNotNull(expected);
            }
        }
    }
}
