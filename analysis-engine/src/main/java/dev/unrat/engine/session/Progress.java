package dev.unrat.engine.session;

/** Receives counts of completed work. {@code total} is 0 while the amount of work is unknown. */
@FunctionalInterface
public interface Progress {
    Progress NONE = (stage, done, total) -> {};

    void update(String stage, long done, long total);
}
