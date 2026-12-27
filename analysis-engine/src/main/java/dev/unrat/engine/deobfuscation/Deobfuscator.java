package dev.unrat.engine.deobfuscation;

import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.session.Cancel;
import dev.unrat.engine.session.Investigation;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InnerClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;

/**
 * Produces easier-to-read copies of an archive's classes for source recovery. The copies stay in
 * memory, are only handed to the decompiler, and are never loaded, run or written out as classes.
 */
public final class Deobfuscator implements Opcodes, SourceDecompiler.Classes {
    private record Cleaned(byte[] bytes, boolean changed) {}

    private final Investigation inv;
    private final Cancel cancel;
    private final Names names;
    /** Methods that assign each static field. */
    private final Map<String, Set<String>> writers = new HashMap<>();
    private final Set<String> neverSet = new HashSet<>();
    private final Map<String, Cleaner.Counts> counts = new ConcurrentHashMap<>();
    private final Map<String, Boolean> decoders = new ConcurrentHashMap<>();
    private final Map<String, ClassNode> parsed = new Recent<>(400);
    private final Map<String, Cleaned> cleaned = new Recent<>(3000);
    private final Set<String> skipped = ConcurrentHashMap.newKeySet();

    /** Keeps the most recently used entries. Callers synchronise on it. */
    private static final class Recent<V> extends LinkedHashMap<String, V> {
        private final int limit;

        Recent(int limit) {
            super(64, 0.75f, true);
            this.limit = limit;
        }

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, V> eldest) {
            return size() > limit;
        }
    }

    public Deobfuscator(Investigation inv, Cancel cancel) throws IOException {
        this.inv = inv;
        this.cancel = cancel;
        Map<String, String> constants = new HashMap<>();
        Map<String, Boolean> numbered = new HashMap<>();
        List<String> unset = new ArrayList<>();
        for (ClassInfo c : inv.all()) {
            if (inv.code.containsKey(c.id)) continue;
            cancel.check();
            if (c.status == ClassInfo.Status.OK) survey(c, constants, unset, numbered);
        }
        names = new Names(inv, constants, numbered);
        for (String key : unset) {
            if (!writers.containsKey(key) && names.scrambled(key.substring(0, key.indexOf('.')))) neverSet.add(key);
        }
    }

    /** Collects which fields are assigned where, and enum constant names, which survive as text. */
    private void survey(ClassInfo c, Map<String, String> constants, List<String> unset, Map<String, Boolean> numbered) throws IOException {
        ClassNode n = read(inv.bytes(c.id), ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        if (n == null) return;
        for (InnerClassNode i : n.innerClasses) {
            if (i.name.equals(n.name) && i.innerName != null && i.innerName.matches("\\d+")) numbered.put(n.name, i.outerName == null);
        }
        for (FieldNode f : n.fields) {
            if ((f.access & ACC_STATIC) != 0 && f.value == null && (f.desc.equals("I") || f.desc.equals("Z"))) unset.add(n.name + "." + f.name + f.desc);
        }
        for (MethodNode m : n.methods) {
            boolean enums = (n.access & ACC_ENUM) != 0 && m.name.equals("<clinit>");
            String label = null;
            for (AbstractInsnNode i : m.instructions) {
                if (enums && i.getOpcode() == NEW && isEnumPart(((TypeInsnNode) i).desc, n.name)) {
                    AbstractInsnNode text = i.getNext() == null ? null : i.getNext().getNext();
                    label = text instanceof LdcInsnNode l && l.cst instanceof String s ? s : null;
                }
                if (i.getOpcode() != PUTSTATIC) continue;
                FieldInsnNode f = (FieldInsnNode) i;
                String key = declared(f.owner, f.name, f.desc);
                writers.computeIfAbsent(key, k -> new HashSet<>()).add(n.name + "." + m.name);
                if (enums && label != null && f.desc.equals("L" + n.name + ";")) {
                    constants.putIfAbsent(key, label);
                    label = null;
                }
            }
        }
    }

    private static boolean isEnumPart(String type, String name) {
        return type.equals(name) || type.startsWith(name + "$");
    }

    /** Key of a static field under the class that declares it. */
    private String declared(String owner, String name, String desc) {
        String at = owner;
        for (int depth = 0; depth < 50; depth++) {
            ClassInfo c = inv.find(at, "");
            if (c == null) break;
            if (c.fields.stream().anyMatch(f -> f.name().equals(name) && f.desc().equals(desc))) return at + "." + name + desc;
            at = c.superName;
        }
        return owner + "." + name + desc;
    }

    private static ClassNode read(byte[] bytes, int flags) {
        try {
            ClassNode n = new ClassNode();
            new ClassReader(bytes).accept(n, flags);
            return n;
        } catch (RuntimeException ex) {
            return null;
        }
    }

    // Views of the archive

    /** The class as submitted, shared between threads and never changed. */
    private ClassNode original(String name) {
        synchronized (parsed) {
            ClassNode n = parsed.get(name);
            if (n != null) return n;
        }
        ClassInfo c = inv.find(name, "");
        if (c == null || c.status != ClassInfo.Status.OK) return null;
        try {
            ClassNode n = read(inv.bytes(c.id), ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            if (n != null) {
                synchronized (parsed) {
                    parsed.put(name, n);
                }
            }
            return n;
        } catch (IOException ex) {
            return null;
        }
    }

    private final Evaluator.Code code = new Evaluator.Code() {
        @Override
        public ClassNode type(String name) {
            return original(name);
        }

        @Override
        public Set<String> writers(String field) {
            return writers.getOrDefault(field, Set.of());
        }
    };

    private boolean decoder(MethodInsnNode call) {
        return decoder(call.owner, call.name, call.desc, 0);
    }

    /** Whether a static method does the kind of arithmetic that hides text. */
    private boolean decoder(String owner, String name, String desc, int depth) {
        String key = owner + "." + name + desc;
        Boolean known = decoders.get(key);
        if (known != null) return known;
        ClassNode c = inv.byName.containsKey(owner) ? original(owner) : null;
        if (c == null) return false;
        boolean mixes = false;
        boolean builds = false;
        boolean arithmetic = false;
        MethodNode m = c.methods.stream().filter(x -> x.name.equals(name) && x.desc.equals(desc) && (x.access & ACC_STATIC) != 0).findFirst().orElse(null);
        if (m == null) return false;
        for (AbstractInsnNode i : m.instructions) {
            int op = i.getOpcode();
            mixes |= op == IXOR || op == LXOR;
            arithmetic |= op >= IADD && op <= LXOR;
            builds |= op == CASTORE;
            if (i instanceof MethodInsnNode x) {
                mixes |= x.owner.startsWith("java/util/Base64") || x.owner.startsWith("javax/crypto/");
                builds |= x.name.equals("append") && x.desc.startsWith("(C)");
                if (depth < 3 && op == INVOKESTATIC && !(x.owner.equals(owner) && x.name.equals(name))) mixes |= decoder(x.owner, x.name, x.desc, depth + 1);
            }
        }
        boolean result = mixes || builds && arithmetic && names.scrambled(owner);
        // A nested look stops early, so only a full one is remembered.
        if (depth == 0 || result) decoders.put(key, result);
        return result;
    }

    private boolean neverSet(FieldInsnNode f) {
        return !neverSet.isEmpty() && neverSet.contains(f.owner + "." + f.name + f.desc);
    }

    private boolean isInterface(String name) {
        ClassInfo c = inv.find(name, "");
        if (c != null) return (c.access & ACC_INTERFACE) != 0;
        if (!name.startsWith("java/")) return false;
        try {
            // Part of Java itself, never of the archive.
            return Class.forName(name.replace('/', '.'), false, ClassLoader.getPlatformClassLoader()).isInterface();
        } catch (ClassNotFoundException | LinkageError ex) {
            return false;
        }
    }

    private Cleaned clean(ClassInfo c) throws IOException {
        synchronized (cleaned) {
            Cleaned done = cleaned.get(c.id);
            if (done != null) return done;
        }
        cancel.check();
        byte[] bytes = inv.bytes(c.id);
        Cleaned result = null;
        try {
            ClassNode n = new ClassNode();
            new ClassReader(bytes).accept(n, ClassReader.SKIP_FRAMES);
            Cleaner cleaner = new Cleaner(n, new Evaluator(code), this::decoder, this::neverSet, this::isInterface, names.scrambled(c.name));
            cleaner.run();
            result = write(n, cleaner.counts.any());
            counts.put(c.id, cleaner.counts);
        } catch (RuntimeException ex) {
            // Unusual code: keep the body as it is and only apply the names.
        }
        if (result == null) {
            skipped.add(c.id);
            try {
                ClassNode n = new ClassNode();
                new ClassReader(bytes).accept(n, ClassReader.SKIP_FRAMES);
                result = write(n, false);
            } catch (RuntimeException ex) {
                result = new Cleaned(bytes, false);
            }
        }
        synchronized (cleaned) {
            cleaned.put(c.id, result);
        }
        return result;
    }

    private Cleaned write(ClassNode n, boolean changed) {
        Renamer r = new Renamer();
        enumValues(n.visibleAnnotations);
        enumValues(n.invisibleAnnotations);
        for (FieldNode f : n.fields) {
            enumValues(f.visibleAnnotations);
            enumValues(f.invisibleAnnotations);
        }
        for (MethodNode m : n.methods) {
            enumValues(m.visibleAnnotations);
            enumValues(m.invisibleAnnotations);
        }
        ClassWriter w = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        n.accept(new ClassRemapper(w, r));
        return new Cleaned(w.toByteArray(), changed || r.used);
    }

    /** Renames enum constants inside annotations, which the ASM remapper leaves alone. */
    private void enumValues(Object value) {
        if (value instanceof AnnotationNode a) enumValues(a.values);
        if (!(value instanceof List<?> list)) return;
        for (Object v : list) {
            if (v instanceof String[] e && e.length == 2 && e[0].startsWith("L")) e[1] = names.member(e[0].substring(1, e[0].length() - 1), e[1], e[0]);
            else enumValues(v);
        }
    }

    /** Applies the chosen names and notes whether any of them mattered. */
    private final class Renamer extends Remapper {
        boolean used;

        Renamer() {
            super(ASM9);
        }

        private String note(String from, String to) {
            used |= !from.equals(to);
            return to;
        }

        @Override
        public String map(String name) {
            return note(name, names.type(name));
        }

        @Override
        public String mapMethodName(String owner, String name, String desc) {
            return note(name, names.member(owner, name, desc));
        }

        @Override
        public String mapFieldName(String owner, String name, String desc) {
            return note(name, names.member(owner, name, desc));
        }

        @Override
        public String mapRecordComponentName(String owner, String name, String desc) {
            return note(name, names.member(owner, name, desc));
        }

        @Override
        public String mapAnnotationAttributeName(String desc, String name) {
            return name == null ? null : note(name, names.annotationMember(Type.getType(desc).getInternalName(), name));
        }

        @Override
        public Object mapValue(Object value) {
            return value instanceof String s ? note(s, names.text(s)) : super.mapValue(value);
        }

        @Override
        public String mapInvokeDynamicMethodName(String name, String desc, Handle bootstrap, Object... args) {
            // For a lambda this is the method of the interface that it implements.
            Type type = Type.getReturnType(desc);
            if (!bootstrap.getOwner().equals("java/lang/invoke/LambdaMetafactory") || type.getSort() != Type.OBJECT || !(args[0] instanceof Type method)) return name;
            return note(name, names.member(type.getInternalName(), name, method.getDescriptor()));
        }
    }

    // Results

    @Override
    public ClassInfo find(String name, String archive) {
        String original = names.originals.get(name);
        if (original == null && names.classes.containsKey(name)) return null;
        return inv.find(original == null ? name : original, archive);
    }

    @Override
    public byte[] bytes(ClassInfo c) throws IOException {
        return clean(c).bytes;
    }

    @Override
    public String name(ClassInfo c) {
        return names.type(c.name);
    }

    /** Whether the source of this class would differ from what the archive gives as it is. */
    public boolean changed(ClassInfo unit) throws IOException {
        for (ClassInfo c : SourceDecompiler.parts(inv, unit)) if (clean(c).changed) return true;
        return false;
    }

    /** Path of a class under its new name, in the form of a class id. */
    public String path(ClassInfo c) {
        return (c.archive.isEmpty() ? "" : c.archive + "!/") + name(c) + ".class";
    }

    /** New names with the original ones. */
    public String table() {
        return names.table();
    }

    public Map<String, Object> summary() {
        Cleaner.Counts t = new Cleaner.Counts();
        for (Cleaner.Counts c : counts.values()) {
            t.strings += c.strings;
            t.calls += c.calls;
            t.kept += c.kept;
            t.removed += c.removed;
            t.numbers += c.numbers;
            t.branches += c.branches;
            t.traps += c.traps;
            t.flags += c.flags;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("classes", names.classes.size());
        m.put("members", names.members.size());
        m.put("strings", t.strings);
        m.put("calls", t.calls);
        m.put("kept", t.kept);
        m.put("removed", t.removed);
        m.put("numbers", t.numbers);
        m.put("branches", t.branches);
        m.put("traps", t.traps);
        m.put("flags", t.flags);
        m.put("skipped", skipped.size());
        return m;
    }
}
