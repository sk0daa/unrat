package dev.unrat.engine;

import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.findings.Finding;
import dev.unrat.engine.session.Analyzer;
import dev.unrat.engine.session.Cancel;
import dev.unrat.engine.session.Investigation;
import dev.unrat.engine.session.Progress;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

final class Support {
    private Support() {}

    static Investigation analyze(Path dir, byte[] data, Limits limits) throws IOException {
        Path f = Files.createTempFile(dir, "fixture", ".jar");
        Files.write(f, data);
        return Analyzer.run("test", f, "fixture.jar", limits, new Cancel(), Progress.NONE);
    }

    static Investigation analyze(Path dir, Map<String, byte[]> entries) throws IOException {
        return analyze(dir, Fixtures.zip(entries), Limits.DEFAULT);
    }

    static Finding finding(Investigation inv, String rule) {
        return inv.findings.stream().filter(f -> f.rule().equals(rule)).findFirst().orElse(null);
    }
}
