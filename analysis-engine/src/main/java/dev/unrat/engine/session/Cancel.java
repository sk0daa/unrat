package dev.unrat.engine.session;

import java.util.concurrent.CancellationException;

/** Cooperative cancellation flag shared by every stage of one request. */
public final class Cancel {
    private volatile boolean requested;

    public void request() {
        requested = true;
    }

    public boolean requested() {
        return requested;
    }

    public void check() {
        if (requested) throw new CancellationException("Cancelled");
    }
}
