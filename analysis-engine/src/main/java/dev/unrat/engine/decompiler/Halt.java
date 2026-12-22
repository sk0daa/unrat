package dev.unrat.engine.decompiler;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jetbrains.java.decompiler.main.decompiler.CancelationManager;

/**
 * Stops decompiler threads. Tangled methods can keep Vineflower busy until the memory is used up, and it
 * tries to end them with {@code Thread.stop}, which Java no longer supports. The build therefore adds a call
 * to {@link #check} to every loop in Vineflower, and each job runs in a thread group of this type.
 */
public final class Halt extends ThreadGroup {
    private static final String METHOD_THREAD = "Java decompiler";
    private static final Set<Halt> RUNNING = ConcurrentHashMap.newKeySet();
    private static Thread guard;

    /** Shares of the heap: when to look closer, and how much may be in use after a collection. */
    private static final double LOOK = 0.85;
    private static final double FULL = 0.72;

    private final long started = System.nanoTime();
    private volatile boolean all;
    private volatile boolean evicted;
    private volatile boolean tooBig;

    Halt() {
        super("decompile");
    }

    /** Being stopped is not a fault worth a line in the log. */
    @Override
    public void uncaughtException(Thread t, Throwable e) {
        if (!(e instanceof TooBig || e instanceof CancelationManager.CanceledException)) super.uncaughtException(t, e);
    }

    /** The method being decompiled needs too much memory. The rest of its class can still be recovered. */
    static final class TooBig extends RuntimeException {
        TooBig() {
            super("this method is too complex to decompile within the memory limit", null, false, false);
        }
    }

    /** Called from the loops in Vineflower. */
    public static void check() {
        if (Thread.currentThread().isInterrupted()) leave();
    }

    private static void leave() {
        if (!(Thread.currentThread().getThreadGroup() instanceof Halt h)) return;
        if (h.all) CancelationManager.cancel();
        throw new TooBig();
    }

    /** Takes the place of {@code Thread.stop} in Vineflower. */
    public static void kill(Thread t) {
        t.interrupt();
    }

    /** Whether the job was stopped to make room for others and should run again by itself. */
    boolean evicted() {
        return evicted;
    }

    /** Whether the job was stopped because it needs too much memory by itself. */
    boolean tooBig() {
        return tooBig;
    }

    void begin() {
        RUNNING.add(this);
        synchronized (Halt.class) {
            if (guard == null) {
                guard = new Thread(Halt::watch, "decompiler memory");
                guard.setDaemon(true);
                guard.setPriority(Thread.MAX_PRIORITY);
                guard.start();
            }
        }
    }

    void end() {
        RUNNING.remove(this);
    }

    /** Asks every thread of the job to stop, and returns whether they did. */
    boolean stopAll(Thread job) throws InterruptedException {
        all = true;
        // A waiting thread forgets the request once it wakes up, so it is repeated.
        for (int i = 0; i < 100 && job.isAlive(); i++) {
            interrupt();
            job.join(20);
        }
        return !job.isAlive();
    }

    private static long used() {
        Runtime r = Runtime.getRuntime();
        return r.totalMemory() - r.freeMemory();
    }

    private static void watch() {
        long max = Runtime.getRuntime().maxMemory();
        long next = System.nanoTime();
        while (true) {
            try {
                Thread.sleep(50);
                if (RUNNING.isEmpty() || used() < max * LOOK || System.nanoTime() < next) continue;
                long before = System.nanoTime();
                System.gc();
                long after = System.nanoTime();
                // Collections stop everything, so most of the time has to go to the work itself.
                next = after + 3 * (after - before);
                if (used() < max * FULL) continue;
                relieve();
                next = System.nanoTime();
            } catch (InterruptedException ex) {
                return;
            }
        }
    }

    private static void relieve() throws InterruptedException {
        Halt oldest = null;
        for (Halt h : RUNNING) if (oldest == null || h.started < oldest.started) oldest = h;
        if (oldest == null) return;
        boolean alone = true;
        for (Halt h : RUNNING) {
            if (h == oldest) continue;
            alone = false;
            h.evicted = true;
            h.all = true;
        }
        if (!alone) {
            for (int i = 0; i < 100 && RUNNING.stream().anyMatch(h -> h.evicted); i++) {
                for (Halt h : RUNNING) if (h.evicted) h.interrupt();
                Thread.sleep(20);
            }
            return;
        }
        Thread[] threads = new Thread[oldest.activeCount() + 8];
        int n = oldest.enumerate(threads);
        Thread method = null;
        for (int i = 0; i < n; i++) if (threads[i].getName().equals(METHOD_THREAD)) method = threads[i];
        if (method == null) {
            oldest.tooBig = true;
            oldest.all = true;
            oldest.interrupt();
            Thread.sleep(100);
        } else {
            method.interrupt();
            method.join(2000);
        }
    }
}
