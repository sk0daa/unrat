package dev.unrat.engine.archive;

import java.io.IOException;

/** Raised when an archive (or one of its entries) is unusable or exceeds a limit. */
public final class ArchiveException extends IOException {
    public final boolean limit;

    public ArchiveException(String message) {
        this(message, false);
    }

    public ArchiveException(String message, boolean limit) {
        super(message);
        this.limit = limit;
    }
}
