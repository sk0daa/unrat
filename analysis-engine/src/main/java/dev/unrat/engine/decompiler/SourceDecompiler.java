package dev.unrat.engine.decompiler;

import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.session.Investigation;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.regex.Pattern;
import org.jetbrains.java.decompiler.main.decompiler.BaseDecompiler;
import org.jetbrains.java.decompiler.main.extern.IContextSource;
import org.jetbrains.java.decompiler.main.extern.IFernflowerLogger;
import org.jetbrains.java.decompiler.main.extern.IFernflowerPreferences;
import org.jetbrains.java.decompiler.main.extern.IResultSaver;
import org.jetbrains.java.decompiler.main.extern.TextTokenVisitor;
import org.jetbrains.java.decompiler.struct.gen.FieldDescriptor;
import org.jetbrains.java.decompiler.struct.gen.MethodDescriptor;
import org.jetbrains.java.decompiler.util.token.TextRange;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Reconstructs Java source with Vineflower, feeding it class bytes from memory only. */
public final class SourceDecompiler {
    private SourceDecompiler() {}

    /** A symbol occurrence: {@code type} is "c", "m" or "f"; offsets are UTF-16 units. */
    public record Token(int start, int length, String type, boolean declaration, String owner, String name, String desc) {}

    /**
     * {@code unitId} is the class whose file contains the text, which is the enclosing class when an
     * inner class was requested. {@code lines} holds pairs of original and reconstructed lines.
     */
    public record Source(String unitId, String text, List<Token> tokens, int[] lines, String error) {}

    /** Where the decompiler gets classes from, which may be cleaned copies under other names. */
    public interface Classes {
        ClassInfo find(String name, String archive);

        byte[] bytes(ClassInfo c) throws IOException;

        String name(ClassInfo c);
    }

    private record AsSubmitted(Investigation inv) implements Classes {
        @Override
        public ClassInfo find(String name, String archive) {
            return inv.find(name, archive);
        }

        @Override
        public byte[] bytes(ClassInfo c) throws IOException {
            return inv.bytes(c.id);
        }

        @Override
        public String name(ClassInfo c) {
            return c.name;
        }
    }

    private static final Set<Thread> STUCK = ConcurrentHashMap.newKeySet();

    /** Decompiler threads that still run although they were told to stop. The host restarts the worker when this grows. */
    public static int stuck() {
        STUCK.removeIf(t -> !t.isAlive());
        return STUCK.size();
    }

    private static final class Collector extends TextTokenVisitor {
        private final Map<String, List<Token>> sink;
        private final List<Token> tokens = new ArrayList<>();
        private String content;

        Collector(TextTokenVisitor next, Map<String, List<Token>> sink) {
            super(next);
            this.sink = sink;
        }

        @Override
        public void start(String text) {
            content = text;
            super.start(text);
        }

        @Override
        public void visitClass(TextRange r, boolean declaration, String name) {
            tokens.add(new Token(r.start, r.length, "c", declaration, name, null, null));
            super.visitClass(r, declaration, name);
        }

        @Override
        public void visitField(TextRange r, boolean declaration, String owner, String name, FieldDescriptor d) {
            tokens.add(new Token(r.start, r.length, "f", declaration, owner, name, d.descriptorString));
            super.visitField(r, declaration, owner, name, d);
        }

        @Override
        public void visitMethod(TextRange r, boolean declaration, String owner, String name, MethodDescriptor d) {
            tokens.add(new Token(r.start, r.length, "m", declaration, owner, name, d.toString()));
            super.visitMethod(r, declaration, owner, name, d);
        }

        @Override
        public void end() {
            if (content != null) sink.put(content, List.copyOf(tokens));
            super.end();
        }
    }

    private static ClassInfo top(Investigation inv, ClassInfo c) {
        ClassInfo top = inv.find(c.topLevel(), c.archive);
        return top == null || !top.archive.equals(c.archive) ? c : top;
    }

    /** Classes that each get a file of their own. */
    public static List<ClassInfo> units(Investigation inv) {
        return inv.all().stream().filter(c -> !c.language.equals("native")).filter(c -> {
            if (inv.code.containsKey(c.id)) return c.outer == null;
            ClassInfo top = top(inv, c);
            // Obfuscators drop the link to the enclosing class. The decompiler then writes a separate file.
            return top == c || top.status != ClassInfo.Status.OK || c.status == ClassInfo.Status.OK && c.outer == null;
        }).toList();
    }

    /** The class with its enclosing and nested classes, which are decompiled together. */
    public static Collection<ClassInfo> parts(Investigation inv, ClassInfo target) {
        ClassInfo top = top(inv, target);
        Map<String, ClassInfo> own = new LinkedHashMap<>();
        own.put(target.name, target);
        if (top.status == ClassInfo.Status.OK) own.put(top.name, top);
        for (ClassInfo c : nested(inv, target.archive, top.name)) own.putIfAbsent(c.name, c);
        return own.values();
    }

    private static List<ClassInfo> nested(Investigation inv, String archive, String top) {
        return inv.nested(archive, top).stream().filter(c -> c.status == ClassInfo.Status.OK).toList();
    }

    public static Source decompile(Investigation inv, String classId) throws IOException {
        return decompile(inv, classId, new AsSubmitted(inv));
    }

    public static Source decompile(Investigation inv, String classId, Classes classes) throws IOException {
        ClassInfo target = inv.require(classId);
        var text = inv.code.get(classId);
        if (text != null) {
            Source s = text.source();
            return s.unitId() == null ? new Source(classId, s.text(), s.tokens(), s.lines(), s.error()) : s;
        }
        if (target.status != ClassInfo.Status.OK) {
            return new Source(classId, null, List.of(), null, target.error);
        }
        ClassInfo top = top(inv, target);
        Map<String, ClassInfo> own = new HashMap<>();
        for (ClassInfo c : parts(inv, target)) own.put(classes.name(c), c);

        Source first = attempt(inv, classId, classes, target, top, own, false);
        if (first.text == null || !FAILED.matcher(first.text).find()) return first;
        // One lambda expression can make Vineflower give up on the whole class. Written as methods, they do not.
        Source second = attempt(inv, classId, classes, target, top, own, true);
        if (second.text == null || FAILED.matcher(second.text).find()) return first;
        String note = "\n// UNRAT: lambda expressions are shown as method references here, without the values they take from around them.\n";
        return new Source(second.unitId, second.text + note, second.tokens, second.lines, null);
    }

    /** A problem reported outside any class, which means that the class itself is missing. */
    private static final Pattern FAILED = Pattern.compile("^// \\$VF: Couldn't be decompiled", Pattern.MULTILINE);

    private static Source attempt(Investigation inv, String classId, Classes classes, ClassInfo target, ClassInfo top, Map<String, ClassInfo> own, boolean plain) {
        Job job = new Job(inv, classes, own, target.archive, plain);
        try {
            String problem = run(job, MEMORY.readLock());
            // Memory ran short while others were working too. Try again without them.
            if (problem == EVICTED) {
                job = new Job(inv, classes, own, target.archive, plain);
                problem = run(job, MEMORY.writeLock());
            }
            if (problem != null) return new Source(classId, null, List.of(), null, problem);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return new Source(classId, null, List.of(), null, "Decompilation was cancelled");
        }

        ClassInfo unit = job.output.containsKey(classes.name(target)) ? target : top;
        Output o = job.output.get(classes.name(unit));
        if (o == null || o.text == null) {
            return new Source(classId, null, List.of(), null, job.error == null ? "Vineflower produced no source for this class" : job.error);
        }
        return new Source(unit.id, o.text, job.tokens.getOrDefault(o.text, List.of()), o.lines, null);
    }

    private static final String EVICTED = "Decompilation was postponed";

    /** Jobs share the memory, unless one of them turns out to need it all. */
    private static final ReentrantReadWriteLock MEMORY = new ReentrantReadWriteLock(true);

    /** Returns what went wrong, or null. */
    private static String run(Job job, Lock turn) throws InterruptedException {
        turn.lockInterruptibly();
        Halt halt = new Halt();
        Thread worker = new Thread(halt, job, "decompile", 32L << 20);
        worker.setDaemon(true);
        halt.begin();
        try {
            worker.start();
            worker.join(job.inv.limits.decompileTimeoutSeconds() * 1000L);
            if (halt.evicted()) {
                worker.join(2000);
                return EVICTED;
            }
            if (halt.tooBig()) return "This class is too complex to decompile within the memory limit";
            if (!worker.isAlive()) return null;
            if (!halt.stopAll(worker)) STUCK.add(worker);
            return "Decompilation timed out";
        } catch (InterruptedException ex) {
            halt.stopAll(worker);
            throw ex;
        } finally {
            halt.end();
            turn.unlock();
        }
    }

    private record Output(String text, int[] lines) {}

    private static final class Job implements Runnable {
        final Investigation inv;
        final Classes classes;
        final Map<String, ClassInfo> own;
        final String archive;
        final Map<String, Output> output = new ConcurrentHashMap<>();
        final Map<String, List<Token>> tokens = new ConcurrentHashMap<>();
        final boolean plain;
        volatile String error;

        Job(Investigation inv, Classes classes, Map<String, ClassInfo> own, String archive, boolean plain) {
            this.plain = plain;
            this.inv = inv;
            this.classes = classes;
            this.own = own;
            this.archive = archive;
        }

        @Override
        public void run() {
            Map<String, Object> options = new HashMap<>(IFernflowerPreferences.DEFAULTS);
            options.put(IFernflowerPreferences.THREADS, "1");
            options.put(IFernflowerPreferences.INDENT_STRING, "    ");
            options.put(IFernflowerPreferences.BANNER, "");
            options.put(IFernflowerPreferences.NEW_LINE_SEPARATOR, "\n");
            options.put(IFernflowerPreferences.MAX_PROCESSING_METHOD, String.valueOf(Math.max(5, inv.limits.decompileTimeoutSeconds() / 2)));
            options.put(IFernflowerPreferences.BYTECODE_SOURCE_MAPPING, "1");
            options.put(IFernflowerPreferences.INCLUDE_JAVA_RUNTIME, "");
            options.put(IFernflowerPreferences.INCLUDE_ENTIRE_CLASSPATH, "0");
            options.put(IFernflowerPreferences.LOG_LEVEL, "error");
            try {
                BaseDecompiler d = new BaseDecompiler(NoFiles.INSTANCE, options, IFernflowerLogger.NO_OP);
                // Visitors belong to the decompiler context that the constructor binds to this thread.
                TextTokenVisitor.addVisitor(next -> new Collector(next, tokens));
                d.addSource(new Own());
                d.addLibrary(new Rest());
                d.decompileContext();
            } catch (Throwable t) {
                if (t instanceof OutOfMemoryError) throw t;
                error = "Vineflower failed: " + t.getClass().getSimpleName();
            }
        }

        private byte[] load(String path) throws IOException {
            String name = path.endsWith(".class") ? path.substring(0, path.length() - 6) : path;
            ClassInfo c = own.get(name);
            if (c == null) c = classes.find(name, archive);
            return c == null || c.status != ClassInfo.Status.OK ? null : plain ? methods(classes.bytes(c)) : classes.bytes(c);
        }

        /** Marks the bodies of lambda expressions as ordinary methods. */
        private static byte[] methods(byte[] bytes) {
            ClassWriter w = new ClassWriter(0);
            new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9, w) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String desc, String signature, String[] exceptions) {
                    boolean bridge = (access & Opcodes.ACC_BRIDGE) != 0;
                    return super.visitMethod(bridge ? access : access & ~Opcodes.ACC_SYNTHETIC, name, desc, signature, exceptions);
                }
            }, 0);
            return w.toByteArray();
        }

        /** The classes to decompile. */
        private final class Own implements IContextSource {
            @Override
            public String getName() {
                return "selected class";
            }

            @Override
            public Entries getEntries() {
                return new Entries(own.keySet().stream().sorted().map(Entry::atBase).toList(), List.of(), List.of());
            }

            @Override
            public InputStream getInputStream(String resource) throws IOException {
                byte[] b = load(resource);
                return b == null ? null : new ByteArrayInputStream(b);
            }

            @Override
            public IOutputSink createOutputSink(IResultSaver saver) {
                return new IOutputSink() {
                    @Override
                    public void begin() {}

                    @Override
                    public void acceptClass(String qualifiedName, String fileName, String content, int[] mapping) {
                        if (content != null) output.put(qualifiedName, new Output(content, mapping));
                    }

                    @Override
                    public void acceptDirectory(String directory) {}

                    @Override
                    public void acceptOther(String path) {}

                    @Override
                    public void close() {}
                };
            }
        }

        /** Everything else in the archive, read only when the decompiler asks for a type. */
        private final class Rest implements IContextSource {
            @Override
            public String getName() {
                return "archive";
            }

            @Override
            public Entries getEntries() {
                return Entries.EMPTY;
            }

            @Override
            public boolean isLazy() {
                return true;
            }

            @Override
            public boolean hasClass(String name) {
                ClassInfo c = classes.find(name, archive);
                return c != null && !own.containsKey(name) && c.status == ClassInfo.Status.OK;
            }

            @Override
            public byte[] getClassBytes(String name) throws IOException {
                return hasClass(name) ? load(name) : null;
            }

            @Override
            public InputStream getInputStream(String resource) throws IOException {
                byte[] b = load(resource);
                return b == null ? null : new ByteArrayInputStream(b);
            }
        }
    }

    /** The decompiler is never given a way to write files. */
    private enum NoFiles implements IResultSaver {
        INSTANCE;

        @Override
        public void saveFolder(String path) {}

        @Override
        public void copyFile(String source, String path, String entryName) {}

        @Override
        public void saveClassFile(String path, String qualifiedName, String entryName, String content, int[] mapping) {}

        @Override
        public void createArchive(String path, String archiveName, java.util.jar.Manifest manifest) {}

        @Override
        public void saveDirEntry(String path, String archiveName, String entryName) {}

        @Override
        public void copyEntry(String source, String path, String archiveName, String entry) {}

        @Override
        public void saveClassEntry(String path, String archiveName, String qualifiedName, String entryName, String content) {}

        @Override
        public void closeArchive(String path, String archiveName) {}
    }
}
