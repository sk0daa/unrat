package dev.unrat.engine;

import static org.junit.jupiter.api.Assertions.*;

import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.findings.Finding;
import dev.unrat.engine.findings.FindingEngine;
import dev.unrat.engine.findings.Redactor;
import dev.unrat.engine.findings.StringClassifier;
import dev.unrat.engine.models.Json;
import dev.unrat.engine.session.Investigation;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FindingTest {
    @TempDir Path dir;

    private Investigation one(Map<String, String[]> methods) throws Exception {
        return Support.analyze(dir, Map.of("x/T.class", Fixtures.type("x/T", true, methods)));
    }

    @Test
    void cleanModHasNoElevatedFindings() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.cleanMod("1.0.0"));
        assertTrue(inv.findings.isEmpty(), inv.findings.toString());
        assertEquals("low", FindingEngine.priority(inv.findings));
    }

    @Test
    void commonApisAloneAreNotElevated() throws Exception {
        Investigation net = one(Map.of("get", new String[] {"https://example.com/version.json", Fixtures.CONNECT}));
        assertEquals("low", FindingEngine.priority(net.findings));
        assertEquals("INFO", Support.finding(net, "NET-USE").severity().name());
        Investigation file = one(Map.of("save", new String[] {"@java/nio/file/Files!.write(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;"}));
        assertTrue(file.findings.isEmpty());
        Investigation browser = one(Map.of("open", new String[] {"rundll32 url.dll,FileProtocolHandler", Fixtures.EXEC}));
        assertEquals("INFO", Support.finding(browser, "EXEC-PROCESS").severity().name());
    }

    @Test
    void combinedEvidenceIsCriticalAndLocated() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.suspiciousMod());
        Finding f = Support.finding(inv, "CRED-SESSION");
        assertEquals(Finding.Severity.CRITICAL, f.severity());
        assertEquals(Finding.Confidence.HIGH, f.confidence());
        assertEquals("report", f.method());
        assertTrue(f.line() >= 10);
        assertTrue(f.evidence().get(0).offset() >= 0);
        assertTrue(f.context().stream().anyMatch(c -> c.contains("client entrypoint")));
        assertFalse(f.explanation().isBlank() || f.legitimate().isBlank() || f.action().isBlank());
        assertEquals("urgent", FindingEngine.priority(inv.findings));
        assertEquals(Finding.Severity.HIGH, Support.finding(inv, "EXEC-SHELL").severity());
        assertTrue(Support.finding(inv, "EXEC-SHELL").context().contains("Runs when the class is initialised"));
        assertEquals(Finding.Severity.HIGH, Support.finding(inv, "RES-DISGUISED").severity());
        assertNotNull(Support.finding(inv, "CRED-BROWSER"));
    }

    @Test
    void linesAreOmittedWithoutDebugData() throws Exception {
        Investigation inv = Support.analyze(dir, Map.of("x/T.class", Fixtures.type("x/T", false, Map.of("a", new String[] {Fixtures.TOKEN}))));
        assertNull(Support.finding(inv, "CRED-SESSION").line());
        assertEquals(Finding.Severity.MEDIUM, Support.finding(inv, "CRED-SESSION").severity());
    }

    @Test
    void joinsSplitAndDecodesEncodedConstants() throws Exception {
        assertNotNull(Support.finding(one(Map.of("a", new String[] {"https://disc", "ord.com/api/web", "hooks/"})), "NET-WEBHOOK"));
        String encoded = Base64.getEncoder().encodeToString("https://example.com/path/file".getBytes());
        Finding f = Support.finding(one(Map.of("a", new String[] {encoded})), "ENCODED");
        assertTrue(f.evidence().get(0).text().contains("example.com/path"));
    }

    @Test
    void unreadableClassStillYieldsEvidence() throws Exception {
        byte[] c = Fixtures.type("x/T", false, Map.of("a", new String[] {"\\Google\\Chrome\\User Data"}));
        // Declare an impossible number of fields so that structural parsing fails after the constant pool.
        byte[] broken = java.util.Arrays.copyOf(c, c.length);
        int at = new org.objectweb.asm.ClassReader(c).header;
        broken[at + 8] = (byte) 0xFF;
        broken[at + 9] = (byte) 0xFF;
        Investigation inv = Support.analyze(dir, Map.of("x/T.class", broken));
        assertFalse(inv.complete());
        assertEquals("PARTIAL", inv.classes.get("x/T.class").status.name());
        assertNotNull(Support.finding(inv, "CRED-BROWSER"));
        assertNotNull(Support.finding(inv, "ARC-UNREADABLE"));
        assertTrue(Views.bytecode(inv, "x/T.class").get("text").toString().contains("constant pool"));
    }

    @Test
    void secretsNeverLeaveInFindingsOrStrings() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.suspiciousMod());
        assertFalse(Json.MAPPER.writeValueAsString(Views.summary(inv)).contains("FAKE-FIXTURE"));
        assertFalse(Json.MAPPER.writeValueAsString(Views.strings(inv, "", "", 0, 1000, false)).contains("FAKE-FIXTURE"));
        assertFalse(Json.MAPPER.writeValueAsString(Views.search(inv, "webhooks", 50)).contains("FAKE-FIXTURE"));
        assertTrue(Json.MAPPER.writeValueAsString(Views.strings(inv, "", "", 0, 1000, true)).contains("FAKE-FIXTURE"));
    }

    @Test
    void redactorCoversCommonSecrets() {
        assertEquals("https://[redacted]@host/x", Redactor.redact("https://user:pass@host/x"));
        assertFalse(Redactor.redact("api.telegram.org/bot12345678:AAabcdef").contains("AAabcdef"));
        assertFalse(Redactor.redact("https://x.test/?token=abcdef123").contains("abcdef123"));
        assertEquals("Fixture loaded", Redactor.redact("Fixture loaded"));
    }

    @Test
    void classifiesStrings() {
        assertEquals("url", StringClassifier.classify("https://example.com/a"));
        assertEquals("service", StringClassifier.classify("https://pastebin.com/raw/x"));
        assertEquals("ip", StringClassifier.classify("203.0.113.9:8080"));
        assertEquals("domain", StringClassifier.classify("play.example.net"));
        assertEquals("path", StringClassifier.classify("C:\\Users\\x"));
        assertEquals("config", StringClassifier.classify("key.categories.misc"));
        assertEquals("encoded", StringClassifier.classify("dGhpcyBpcyBhIHRlc3QgU3RyaW5nIDEyMw=="));
        assertEquals("text", StringClassifier.classify("Hello world"));
    }

    @Test
    void coverageCountsEverything() throws Exception {
        Map<String, Object> s = Views.brief(Support.analyze(dir, Fixtures.zip(Map.of("A.class", new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, "B.class", Fixtures.type("B", false, Map.of()))), Limits.DEFAULT));
        Map<?, ?> c = (Map<?, ?>) s.get("counts");
        assertEquals(2, c.get("classes"));
        assertEquals(1, c.get("parsed"));
        assertEquals(1, c.get("failed"));
        assertEquals(false, s.get("complete"));
    }
}
