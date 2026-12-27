package dev.unrat.engine.archive;

/** Hard ceilings applied while reading untrusted archives. All sizes are in bytes. */
public record Limits(
        long maxArchiveSize,
        int maxEntries,
        long maxEntrySize,
        long maxExpandedSize,
        long maxClassSize,
        int maxNesting,
        double maxRatio,
        int decompileTimeoutSeconds) {

    public static final Limits DEFAULT =
            new Limits(4L << 30, 250_000, 512L << 20, 4L << 30, 8L << 20, 4, 1200, 45);
}
