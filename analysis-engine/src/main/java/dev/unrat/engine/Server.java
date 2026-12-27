package dev.unrat.engine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.Limits;
import dev.unrat.engine.comparison.Comparer;
import dev.unrat.engine.decompiler.Libraries;
import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.deobfuscation.Deobfuscator;
import dev.unrat.engine.graph.GraphBuilder;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.Json;
import dev.unrat.engine.session.Analyzer;
import dev.unrat.engine.session.Cancel;
import dev.unrat.engine.session.Investigation;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** Line-delimited JSON request loop. */
public final class Server {
    private final BufferedReader in;
    private final OutputStream out;
    private final Map<String, Investigation> sessions = new ConcurrentHashMap<>();
    private final Map<Long, Cancel> running = new ConcurrentHashMap<>();
    /** Bounded on purpose: a runaway client gets an error instead of exhausting memory. */
    private final ExecutorService pool = new ThreadPoolExecutor(6, 6, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(256),
            r -> new Thread(null, r, "request", 8L << 20));

    public Server(InputStream in, OutputStream out) {
        this.in = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        this.out = out;
    }

    public void run() throws IOException {
        send(Map.of("event", "ready", "data", Map.of("engine", Main.VERSION, "java", Runtime.version().toString(),
                "decompiler", "Vineflower 1.12.0")));
        String line;
        while ((line = in.readLine()) != null) {
            JsonNode request = Json.MAPPER.readTree(line);
            long id = request.path("id").asLong();
            String method = request.path("method").asText();
            JsonNode params = request.path("params");
            if (method.equals("cancel")) {
                Cancel c = running.get(params.path("target").asLong());
                if (c != null) c.request();
                send(Map.of("id", id, "result", c != null));
                continue;
            }
            Cancel cancel = new Cancel();
            running.put(id, cancel);
            try {
                pool.execute(() -> handle(id, method, params, cancel));
            } catch (RejectedExecutionException ex) {
                running.remove(id);
                fail(id, "busy", "The analysis worker has too many requests waiting");
            }
        }
        pool.shutdownNow();
    }

    private void handle(long id, String method, JsonNode p, Cancel cancel) {
        try {
            Object result = dispatch(id, method, p, cancel);
            ObjectNode message = Json.MAPPER.createObjectNode().put("id", id);
            message.set("result", Json.MAPPER.valueToTree(result));
            send(message);
        } catch (CancellationException ex) {
            fail(id, "cancelled", "Cancelled");
        } catch (ArchiveException ex) {
            fail(id, ex.limit ? "limit" : "archive", ex.getMessage());
        } catch (IllegalArgumentException ex) {
            fail(id, "request", ex.getMessage());
        } catch (IOException ex) {
            fail(id, "io", "Could not read the archive (" + ex.getClass().getSimpleName() + ")");
        } catch (OutOfMemoryError ex) {
            fail(id, "memory", "The analysis worker ran out of memory");
        } catch (Throwable ex) {
            StringBuilder trace = new StringBuilder(ex.toString());
            for (Throwable t = ex; t != null; t = t.getCause()) {
                if (t != ex) trace.append("\ncaused by ").append(t);
                for (int i = 0; i < Math.min(8, t.getStackTrace().length); i++) trace.append("\n  at ").append(t.getStackTrace()[i]);
            }
            event(id, "log", Map.of("level", "error", "message", trace.toString()));
            fail(id, "internal", "Unexpected " + ex.getClass().getSimpleName() + " in the analysis worker");
        } finally {
            running.remove(id);
        }
    }

    private Object dispatch(long id, String method, JsonNode p, Cancel cancel) throws IOException {
        return switch (method) {
            case "analyze" -> {
                Investigation inv = analyze(id, p, cancel);
                Investigation old = sessions.put(inv.id, inv);
                if (old != null) old.close();
                yield Views.summary(inv);
            }
            case "inspect" -> {
                try (Investigation inv = analyze(id, p, cancel)) {
                    yield Views.brief(inv);
                }
            }
            case "close" -> {
                Investigation inv = sessions.remove(p.path("session").asText());
                if (inv != null) inv.close();
                yield inv != null;
            }
            case "class" -> Views.classDetail(session(p), p.path("class").asText());
            case "source" -> Views.source(SourceDecompiler.decompile(session(p), p.path("class").asText()));
            case "bytecode" -> Views.bytecode(session(p), p.path("class").asText());
            case "decompileAll" -> decompileAll(id, session(p), p, cancel);
            case "clean" -> clean(id, session(p), p, cancel);
            case "resource" -> Views.resource(session(p), p.path("resource").asText(), p.path("offset").asLong(), p.path("hex").asBoolean());
            case "strings" -> Views.strings(session(p), p.path("query").asText(""), p.path("category").asText(""),
                    p.path("offset").asInt(), p.path("limit").asInt(200), p.path("reveal").asBoolean());
            case "search" -> Views.search(session(p), p.path("query").asText(), p.path("limit").asInt(200));
            case "references" -> Views.references(session(p), p.path("owner").asText(), text(p, "name"), text(p, "desc"), p.path("limit").asInt(500));
            case "graph" -> new GraphBuilder(session(p), p.path("limit").asInt(150)).build(p.path("mode").asText(), text(p, "focus"), p.path("depth").asInt(1));
            case "compare" -> Comparer.compare(session(p), sessions(p.path("reference").asText()));
            case "selftest" -> isolation(p);
            default -> throw new IllegalArgumentException("Unknown method");
        };
    }

    private Investigation analyze(long id, JsonNode p, Cancel cancel) throws IOException {
        AtomicLong last = new AtomicLong();
        return Analyzer.run(p.path("session").asText(), Path.of(p.path("path").asText()), p.path("name").asText("archive.jar"),
                limits(p.path("limits")), cancel, (stage, done, total) -> {
                    long now = System.nanoTime();
                    long previous = last.get();
                    // Report often enough to feel live without flooding the pipe.
                    if (done != 0 && done != total && now - previous < 50_000_000L) return;
                    last.set(now);
                    event(id, "progress", Map.of("request", id, "stage", stage, "done", done, "total", total));
                });
    }

    private Object decompileAll(long id, Investigation inv, JsonNode p, Cancel cancel) throws IOException {
        Set<String> skip = new LinkedHashSet<>();
        p.path("skip").forEach(n -> skip.add(n.asText()));
        Libraries.Split split = units(inv, p);
        List<ClassInfo> units = split.own();
        List<ClassInfo> todo = units.stream().filter(c -> !skip.contains(c.id)).toList();
        AtomicInteger failed = new AtomicInteger();
        int done = each(id, todo, "decompiling", p, cancel, c -> {
            SourceDecompiler.Source s = SourceDecompiler.decompile(inv, c.id);
            if (cancel.requested()) return;
            if (s.text() == null) failed.incrementAndGet();
            event(id, "source", Map.of("session", inv.id, "class", c.id, "source", Views.source(s)));
        });
        return Map.of("done", done, "failed", failed.get(), "total", todo.size(), "cancelled", cancel.requested(),
                "units", units.stream().map(c -> c.id).toList(), "left", split.left());
    }

    /**
     * Undoes obfuscation where possible and decompiles what that changes. Every unit is reported with the
     * path of its new name, and without text when its source would be the same as before.
     */
    private Object clean(long id, Investigation inv, JsonNode p, Cancel cancel) throws IOException {
        List<ClassInfo> units;
        if (p.path("classes").isArray()) {
            units = new ArrayList<>();
            for (JsonNode n : p.path("classes")) units.add(inv.require(n.asText()));
        } else {
            units = units(inv, p).own();
        }
        units = units.stream().filter(c -> c.language.equals("java") || c.language.equals("android")).toList();
        Deobfuscator d = new Deobfuscator(inv, cancel);
        AtomicInteger changed = new AtomicInteger();
        each(id, units, "cleaning", p, cancel, c -> {
            if (c.status != ClassInfo.Status.OK || !d.changed(c)) return;
            changed.incrementAndGet();
            SourceDecompiler.Source s = SourceDecompiler.decompile(inv, c.id, d);
            if (cancel.requested()) return;
            Map<String, Object> unit = new java.util.HashMap<>(Map.of("class", c.id, "path", d.path(c)));
            if (s.text() != null) unit.put("text", heading(c, d) + s.text());
            event(id, "cleaned", unit);
        });
        return Map.of("changed", changed.get(), "cancelled", cancel.requested(), "summary", d.summary(), "names", d.table());
    }

    private static Libraries.Split units(Investigation inv, JsonNode p) {
        List<ClassInfo> all = SourceDecompiler.units(inv);
        return p.path("ownOnly").asBoolean() ? Libraries.split(inv, all) : new Libraries.Split(all, Map.of());
    }

    /** Unreadable names only go into the list of names, where they do not get in the way. */
    private static String heading(ClassInfo c, Deobfuscator d) {
        if (d.name(c).equals(c.name)) return "";
        return c.name.chars().allMatch(x -> x > 0x20 && x < 0x7F) ? "// Original name: " + c.name.replace('/', '.') + "\n" : "// Renamed. See names.txt for the original name.\n";
    }

    private interface Work {
        void run(ClassInfo c) throws IOException;
    }

    /**
     * Runs work for each class on a few threads with progress, and returns how many were finished.
     * The host asks to be {@code careful}, with one class at a time, after a worker stopped halfway.
     */
    private int each(long id, List<ClassInfo> units, String stage, JsonNode p, Cancel cancel, Work work) {
        AtomicInteger done = new AtomicInteger();
        ExecutorService workers = Executors.newFixedThreadPool(p.path("careful").asBoolean() ? 1 : Math.max(1, Math.min(6, Runtime.getRuntime().availableProcessors() / 2)));
        try {
            List<Future<?>> futures = new ArrayList<>();
            for (ClassInfo c : units) {
                futures.add(workers.submit(() -> {
                    if (cancel.requested()) return null;
                    work.run(c);
                    if (cancel.requested()) return null;
                    event(id, "progress", Map.of("request", id, "stage", stage, "done", done.incrementAndGet(), "total", units.size()));
                    return null;
                }));
            }
            for (Future<?> f : futures) {
                try {
                    f.get();
                } catch (ExecutionException ex) {
                    if (ex.getCause() instanceof OutOfMemoryError e) throw e;
                    if (cancel.requested()) continue;
                    event(id, "log", Map.of("level", "error", "message", stage + " failed for one class: " + ex.getCause()));
                }
            }
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } finally {
            workers.shutdownNow();
        }
        return done.get();
    }

    /** Tries things the sandbox must prevent. The port belongs to a listener the host opened locally. */
    private static Map<String, Object> isolation(JsonNode p) {
        boolean network = false;
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new java.net.InetSocketAddress("127.0.0.1", p.path("port").asInt()), 1000);
            network = true;
        } catch (IOException expected) {
            // Refused, as intended.
        }
        boolean read = false;
        try (InputStream in = java.nio.file.Files.newInputStream(Path.of(p.path("path").asText()))) {
            read = in.read() >= 0;
        } catch (IOException expected) {
            // Refused, as intended.
        }
        return Map.of("networkBlocked", !network, "filesBlocked", !read);
    }

    private Investigation session(JsonNode p) {
        return sessions(p.path("session").asText());
    }

    private Investigation sessions(String id) {
        Investigation inv = sessions.get(id);
        if (inv == null) throw new IllegalArgumentException("This investigation is not open in the worker");
        return inv;
    }

    private static Limits limits(JsonNode n) {
        Limits d = Limits.DEFAULT;
        return new Limits(n.path("maxArchiveSize").asLong(d.maxArchiveSize()), n.path("maxEntries").asInt(d.maxEntries()),
                Math.min(n.path("maxEntrySize").asLong(d.maxEntrySize()), 1L << 30), n.path("maxExpandedSize").asLong(d.maxExpandedSize()),
                d.maxClassSize(), Math.min(n.path("maxNesting").asInt(d.maxNesting()), 8), d.maxRatio(),
                n.path("decompileTimeoutSeconds").asInt(d.decompileTimeoutSeconds()));
    }

    private static String text(JsonNode p, String key) {
        String s = p.path(key).asText("");
        return s.isEmpty() ? null : s;
    }

    private void event(long id, String name, Object data) {
        send(Map.of("event", name, "request", id, "data", data));
    }

    private void fail(long id, String code, String message) {
        send(Map.of("id", id, "error", Map.of("code", code, "message", message == null ? "Unknown error" : message)));
    }

    private void send(Object message) {
        try {
            byte[] bytes = Json.MAPPER.writeValueAsBytes(message);
            synchronized (out) {
                out.write(bytes);
                out.write('\n');
                out.flush();
            }
        } catch (IOException ex) {
            // The host closed the pipe, so nobody is left to answer.
            Runtime.getRuntime().halt(1);
        }
    }
}
