package dev.unrat.engine;

import static org.junit.jupiter.api.Assertions.*;

import dev.unrat.engine.metadata.MetadataReader;
import dev.unrat.engine.session.Investigation;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MetadataTest {
    @TempDir Path dir;

    private static MetadataReader.Metadata read(String path, String text) {
        MetadataReader.Metadata m = new MetadataReader.Metadata();
        MetadataReader.read(m, path, Fixtures.utf(text));
        return m;
    }

    @Test
    void fabric() throws Exception {
        Investigation inv = Support.analyze(dir, Fixtures.cleanMod("1.0.0"));
        var mod = inv.metadata.mods.get(0);
        assertEquals("fixture", mod.id);
        assertEquals("~1.21", mod.minecraft);
        assertEquals(List.of("Tester", "Second"), mod.authors);
        assertEquals("example/fixture/FixtureMod.class", inv.metadata.entrypoints.get(0).classId());
        assertEquals(List.of("ScreenMixin"), inv.metadata.mixins.get(0).client());
    }

    @Test
    void forgeAndNeoForge() {
        String toml = """
                modLoader="javafml"
                license="MIT"
                [[mods]]
                modId="fixture"
                version="2.0"
                displayName="Fixture"
                description='''Line one
                Line two'''
                [[dependencies.fixture]]
                modId="minecraft"
                mandatory=true
                versionRange="[1.20,1.21)"
                """;
        var m = read("META-INF/mods.toml", toml);
        assertEquals("forge", m.mods.get(0).loader);
        assertEquals("[1.20,1.21)", m.mods.get(0).minecraft);
        assertTrue(m.mods.get(0).description.contains("Line two"));
        assertEquals("neoforge", read("META-INF/neoforge.mods.toml", toml).mods.get(0).loader);
    }

    @Test
    void quiltAndLegacyForge() {
        var q = read("quilt.mod.json", """
                {"quilt_loader": {"id": "q", "version": "1", "entrypoints": {"init": "a.B"},
                 "metadata": {"name": "Q", "contributors": {"Ann": "Owner"}}, "depends": [{"id": "minecraft", "versions": "1.20"}]}}""");
        assertEquals("q", q.mods.get(0).id);
        assertEquals("1.20", q.mods.get(0).minecraft);
        var l = read("mcmod.info", "[{\"modid\": \"old\", \"mcversion\": \"1.8.9\", \"authorList\": [\"X\"]}]");
        assertEquals("1.8.9", l.mods.get(0).minecraft);
    }

    @Test
    void manifestAgentsAndAccessWideners() throws Exception {
        var m = read("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nPremain-Class: a.Agent\r\n\r\n");
        assertEquals("Premain-Class", m.entrypoints.get(0).key());
        var w = read("x.accesswidener", "accessWidener v2 named\n# note\naccessible class a/B\n");
        assertEquals(1, w.access.get(0).entries());
        Map<String, byte[]> jar = new LinkedHashMap<>();
        jar.put("META-INF/MANIFEST.MF", Fixtures.utf("Manifest-Version: 1.0\r\nPremain-Class: a.Agent\r\n\r\n"));
        Investigation inv = Support.analyze(dir, jar);
        assertNotNull(Support.finding(inv, "AGENT"));
        assertNotNull(Support.finding(inv, "MISSING-ENTRY"));
    }

    @Test
    void brokenMetadataBecomesWarning() {
        assertEquals(1, read("fabric.mod.json", "{nope").warnings.size());
        assertEquals(1, read("META-INF/mods.toml", "= = =").warnings.size());
    }
}
