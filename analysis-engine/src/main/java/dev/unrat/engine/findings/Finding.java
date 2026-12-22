package dev.unrat.engine.findings;

import java.util.List;

/** One explainable observation. Text fields are already redacted. */
public record Finding(
        String id,
        String rule,
        String title,
        String category,
        Severity severity,
        Confidence confidence,
        String classId,
        String className,
        String method,
        String methodDesc,
        Integer line,
        List<Evidence> evidence,
        String explanation,
        String legitimate,
        String action,
        List<String> context,
        List<String> related) {

    public enum Severity { CRITICAL, HIGH, MEDIUM, LOW, INFO, UNKNOWN }

    public enum Confidence { HIGH, MEDIUM, LOW }

    /**
     * {@code offset} is a real bytecode offset or null; {@code line} is the original debug line or
     * null. Neither is ever estimated.
     */
    public record Evidence(String kind, String text, String targetId, String className, String method,
                           String methodDesc, Integer offset, Integer line) {}
}
