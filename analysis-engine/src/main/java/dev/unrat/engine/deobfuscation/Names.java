package dev.unrat.engine.deobfuscation;

import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.FieldInfo;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.session.Investigation;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Chooses readable, unique names for meaningless ones. Original names cannot be computed, so most new
 * names only state what a thing is. A real name is restored where the class file still holds it.
 */
final class Names implements Opcodes {
    private static final Set<String> KEYWORDS = Set.of("abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class", "const",
            "continue", "default", "do", "double", "else", "enum", "extends", "final", "finally", "float", "for", "goto", "if", "implements", "import",
            "instanceof", "int", "interface", "long", "native", "new", "package", "private", "protected", "public", "return", "short", "static",
            "strictfp", "super", "switch", "synchronized", "this", "throw", "throws", "transient", "try", "void", "volatile", "while", "true", "false",
            "null", "_");
    /** Short words that libraries really use, kept when a class extends something outside the archive. */
    private static final Set<String> WORDS = Set.of("of", "to", "up", "id", "is", "in", "on", "or", "eq", "ne", "lt", "gt", "le", "ge", "go", "x", "y", "z", "w", "dx", "dy", "dz");
    private static final Pattern LOOKALIKE = Pattern.compile("[IilL1oO0]{4,}|[_$]{2,}");
    private static final String MIXIN = "Lorg/spongepowered/asm/mixin/Mixin;";

    private final Investigation inv;
    /** Original to new internal name, for renamed classes only. */
    final Map<String, String> classes = new TreeMap<>();
    /** {@code owner.name(desc)} or {@code owner.name:desc} to new name, for renamed members only. */
    final Map<String, String> members = new LinkedHashMap<>();
    /** New to original internal name. */
    final Map<String, String> originals = new HashMap<>();
    /** Classes in which one- and two-letter names mean nothing. */
    private final Set<String> scrambled = new HashSet<>();
    private final Map<String, String> packages = new HashMap<>();
    private final Set<String> usedClasses = new HashSet<>();
    private final Map<String, Lineage> lineages = new HashMap<>();
    private final Map<String, Set<String>> platform = new HashMap<>();
    private final Map<String, Integer> sourceFiles = new HashMap<>();
    private final Map<String, Boolean> numbered;
    private int classCount;
    private int packageCount;

    /** Ancestors of a class, nearest first. */
    private record Lineage(List<ClassInfo> own, Set<String> external) {}

    /** {@code numbered} maps classes whose own name is just a number to whether they are local to a method. */
    Names(Investigation inv, Map<String, String> enumConstants, Map<String, Boolean> numbered) {
        this.inv = inv;
        this.numbered = numbered;
        List<ClassInfo> all = inv.byName.values().stream().map(l -> l.get(0)).filter(c -> c.status == ClassInfo.Status.OK)
                .sorted((a, b) -> a.name.compareTo(b.name)).toList();
        Set<String> archives = scrambledArchives(all);
        for (ClassInfo c : all) {
            if (archives.contains(c.archive)) scrambled.add(c.name);
            if (c.sourceFile != null && c.name.equals(c.topLevel())) sourceFiles.merge(ClassInfo.packageOf(c.name) + "/" + c.sourceFile, 1, Integer::sum);
            usedClasses.add(c.name.toLowerCase(Locale.ROOT));
        }
        for (ClassInfo c : all) rename(c.name);
        classes.forEach((from, to) -> {
            originals.put(to, from);
            scrambled.add(from);
        });
        methods(all);
        fields(all, enumConstants);
    }

    /** Not a legal Java name, or made to be unreadable. */
    static boolean illegible(String s) {
        if (s.isEmpty() || s.length() > 100 && !s.contains("$") || KEYWORDS.contains(s) || !Character.isJavaIdentifierStart(s.charAt(0)) || LOOKALIKE.matcher(s).matches()) return true;
        return s.chars().anyMatch(c -> c > 0x2FF || !Character.isJavaIdentifierPart(c) || Character.isIdentifierIgnorable(c));
    }

    private static boolean special(MethodInfo m) {
        return m.name.startsWith("<") || m.synthesized;
    }

    private static String simple(String name) {
        return name.substring(name.lastIndexOf('/') + 1);
    }

    /** Archives where so many names are short that it cannot be the authors' style. */
    private static Set<String> scrambledArchives(List<ClassInfo> all) {
        Map<String, int[]> tally = new HashMap<>();
        for (ClassInfo c : all) {
            int[] t = tally.computeIfAbsent(c.archive, k -> new int[4]);
            if (c.name.equals(c.topLevel())) {
                t[0]++;
                if (simple(c.name).length() <= 2 || illegible(simple(c.name))) t[1]++;
            }
            for (MethodInfo m : c.methods) {
                if (special(m) || m.name.contains("$")) continue;
                t[2]++;
                if (m.name.length() <= 2 && !WORDS.contains(m.name) || illegible(m.name)) t[3]++;
            }
        }
        Set<String> out = new HashSet<>();
        tally.forEach((archive, t) -> {
            if (t[1] >= 3 && t[1] * 100L / t[0] >= 30 || t[2] >= 10 && t[3] * 100L / t[2] >= 40) out.add(archive);
        });
        return out;
    }

    // Classes

    private String rename(String name) {
        String done = classes.get(name);
        if (done != null) return done;
        int slash = name.lastIndexOf('/');
        for (int d = name.lastIndexOf('$'); d > slash + 1; d = name.lastIndexOf('$', d - 1)) {
            String parent = name.substring(0, d);
            if (d == name.length() - 1 || !inv.byName.containsKey(parent)) continue;
            String part = name.substring(d + 1);
            String outer = rename(parent);
            Boolean local = numbered.get(name);
            // The compiler only gives a number to a class without a name, so this was a name once.
            if (local != null) return record(name, outer + "$" + (local ? part : "") + label(name));
            // Other numbered parts are anonymous or local classes, which have no name of their own to improve.
            boolean bad = !Character.isDigit(part.charAt(0)) && (illegible(part) || part.length() <= 2 && (scrambled.contains(name) || !outer.equals(parent)));
            return record(name, outer + "$" + (bad ? label(name) : part));
        }
        String simple = name.substring(slash + 1);
        String folder = slash < 0 ? "" : folder(name.substring(0, slash)) + "/";
        if (simple.equals("package-info") || simple.equals("module-info")) return record(name, folder + simple);
        boolean lower = simple.length() <= 3 && simple.equals(simple.toLowerCase(Locale.ROOT));
        if (!lower && !illegible(simple) && (simple.length() > 2 || !scrambled.contains(name))) return record(name, folder + simple);
        String real = fromSourceFile(name, folder);
        return record(name, folder + (real != null ? real : label(name)));
    }

    private String record(String from, String to) {
        if (!from.equals(to)) {
            classes.put(from, to);
            usedClasses.add(to.toLowerCase(Locale.ROOT));
        }
        return to;
    }

    /** Some obfuscators forget the SourceFile attribute, which names the original top-level class. */
    private String fromSourceFile(String name, String folder) {
        String file = inv.byName.get(name).get(0).sourceFile;
        if (file == null || !file.matches(".+\\.(java|kt)") || sourceFiles.get(ClassInfo.packageOf(name) + "/" + file) != 1) return null;
        String s = file.substring(0, file.lastIndexOf('.'));
        return s.length() < 3 || illegible(s) || s.equals("SourceFile") || usedClasses.contains((folder + s).toLowerCase(Locale.ROOT)) ? null : s;
    }

    private String label(String name) {
        ClassInfo c = inv.byName.get(name).get(0);
        String kind = c.kind();
        StringBuilder s = new StringBuilder(kind.substring(0, 1).toUpperCase(Locale.ROOT)).append(kind.substring(1)).append(String.format(Locale.ROOT, "%03d", ++classCount));
        String base = c.superName == null ? "" : c.superName;
        if (kind.equals("class") && !base.equals("java/lang/Object") && !inv.byName.containsKey(base)) {
            String hint = simple(base);
            hint = hint.substring(hint.lastIndexOf('$') + 1);
            if (hint.length() > 2 && !illegible(hint) && !hint.startsWith("class_")) s.append('_').append(hint);
        }
        return s.toString();
    }

    private String folder(String path) {
        String done = packages.get(path);
        if (done != null) return done;
        int slash = path.lastIndexOf('/');
        String part = path.substring(slash + 1);
        String out = (slash < 0 ? "" : folder(path.substring(0, slash)) + "/") + (illegible(part) ? String.format(Locale.ROOT, "package%02d", ++packageCount) : part);
        packages.put(path, out);
        return out;
    }

    // Hierarchy

    private Lineage lineage(String name) {
        Lineage known = lineages.get(name);
        if (known != null) return known;
        List<ClassInfo> own = new ArrayList<>();
        Set<String> external = new LinkedHashSet<>();
        Set<String> seen = new HashSet<>();
        ArrayDeque<String> todo = new ArrayDeque<>(List.of(name));
        while (!todo.isEmpty()) {
            String n = todo.poll();
            if (n == null || !seen.add(n)) continue;
            ClassInfo c = inv.find(n, "");
            if (c == null || c.status != ClassInfo.Status.OK) {
                external.add(n);
                continue;
            }
            own.add(c);
            if (c.superName != null) todo.add(c.superName);
            todo.addAll(c.interfaces);
        }
        Lineage l = new Lineage(own, external);
        lineages.put(name, l);
        return l;
    }

    /** Methods, as name and argument count, of a Java library class. Its class file is only read. */
    private Set<String> platformMethods(String name) {
        Set<String> known = platform.get(name);
        if (known != null) return known;
        Set<String> out = new HashSet<>();
        platform.put(name, out);
        if (!name.startsWith("java/") && !name.startsWith("javax/")) return out;
        try (InputStream in = ClassLoader.getSystemResourceAsStream(name + ".class")) {
            if (in == null) return out;
            new ClassReader(in).accept(new ClassVisitor(ASM9) {
                @Override
                public void visit(int version, int access, String self, String signature, String superName, String[] interfaces) {
                    if (superName != null) out.addAll(platformMethods(superName));
                    for (String i : interfaces) out.addAll(platformMethods(i));
                }

                @Override
                public MethodVisitor visitMethod(int access, String method, String desc, String signature, String[] exceptions) {
                    out.add(method + Type.getArgumentTypes(desc).length);
                    return null;
                }
            }, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG);
        } catch (IOException ex) {
            // Treated like a library that is not available.
        }
        return out;
    }

    // Members

    private static boolean fixed(ClassInfo c, String name) {
        // Mixin members can stand for a member of the target class, but those have legal names.
        return c.annotations.contains(MIXIN) && !illegible(name);
    }

    private boolean unclear(ClassInfo c, String name) {
        return illegible(name) || name.length() <= 2 && !name.equals("ID") && scrambled.contains(c.name);
    }

    private void methods(List<ClassInfo> all) {
        Map<String, String> parent = new LinkedHashMap<>();
        Set<String> wanted = new HashSet<>();
        Set<String> kept = new HashSet<>();
        Map<String, String> accessors = new HashMap<>();
        for (ClassInfo c : all) {
            Map<String, String> inherited = new HashMap<>();
            // A record's field and the method that reads it are one name in source.
            if (c.kind().equals("record")) {
                for (FieldInfo f : c.fields) if ((f.access() & ACC_STATIC) == 0) accessors.put(c.name + "." + f.name() + "()" + f.desc(), hint(f.desc()).replaceFirst("Field$", "Value"));
            }
            Lineage l = lineage(c.name);
            for (ClassInfo a : l.own) {
                for (MethodInfo m : a.methods) {
                    if (special(m) || m.name.length() > 2 && !illegible(m.name)) continue;
                    String key = a.name + "." + m.name + m.desc;
                    parent.putIfAbsent(key, key);
                    if (a == c) {
                        if (unclear(c, m.name)) wanted.add(key);
                        if (fixed(c, m.name) || (m.access & ACC_NATIVE) != 0) kept.add(key);
                        if ((m.access & ACC_BRIDGE) != 0) {
                            // A bridge and the method it forwards to are one method in source.
                            for (var call : m.calls) {
                                if (!call.owner().equals(c.name) || !call.name().equals(m.name) || call.desc().equals(m.desc)) continue;
                                String real = c.name + "." + call.name() + call.desc();
                                parent.putIfAbsent(real, real);
                                union(parent, key, real);
                            }
                        }
                    }
                    if ((m.access & (ACC_PRIVATE | ACC_STATIC)) != 0) continue;
                    String same = inherited.putIfAbsent(m.name + m.desc, key);
                    if (same != null) union(parent, same, key);
                    String shape = m.name + Type.getArgumentTypes(m.desc).length;
                    for (String e : l.external) {
                        if (platformMethods(e).contains(shape) || !e.startsWith("java/") && WORDS.contains(m.name)) kept.add(key);
                    }
                }
            }
        }
        Map<String, List<String>> groups = new LinkedHashMap<>();
        for (String key : parent.keySet()) groups.computeIfAbsent(find(parent, key), k -> new ArrayList<>()).add(key);
        int n = 0;
        for (List<String> g : groups.values()) {
            if (g.stream().noneMatch(wanted::contains) || g.stream().anyMatch(kept::contains)) continue;
            String old = g.get(0).substring(g.get(0).indexOf('.') + 1, g.get(0).indexOf('('));
            String name = reserved(old, g.get(0)) ? old + "_" : String.format(Locale.ROOT, "%s%03d", g.stream().map(accessors::get).filter(x -> x != null).findFirst().orElse("method"), ++n);
            for (String key : g) members.put(key, name);
        }
    }

    /** Kotlin and other languages allow words that Java reserves. Those still say something. */
    private boolean reserved(String name, String key) {
        return KEYWORDS.contains(name) && name.length() > 1 && !scrambled.contains(key.substring(0, key.indexOf('.')));
    }

    private static String find(Map<String, String> parent, String key) {
        String root = key;
        while (!parent.get(root).equals(root)) root = parent.get(root);
        while (!key.equals(root)) key = parent.put(key, root);
        return root;
    }

    private static void union(Map<String, String> parent, String a, String b) {
        parent.put(find(parent, b), find(parent, a));
    }

    private void fields(List<ClassInfo> all, Map<String, String> enumConstants) {
        int n = 0;
        for (ClassInfo c : all) {
            Set<String> used = new HashSet<>();
            for (FieldInfo f : c.fields) used.add(f.name());
            for (FieldInfo f : c.fields) {
                if (!unclear(c, f.name()) || fixed(c, f.name())) continue;
                String key = c.name + "." + f.name() + ":" + f.desc();
                String accessor = c.kind().equals("record") && (f.access() & ACC_STATIC) == 0 ? members.get(c.name + "." + f.name() + "()" + f.desc()) : null;
                String real = accessor != null ? accessor : enumConstants.get(c.name + "." + f.name() + f.desc());
                String name = real != null && !illegible(real) && used.add(real) ? real : null;
                if (name == null && reserved(f.name(), key) && used.add(f.name() + "_")) name = f.name() + "_";
                if (name == null) name = ((f.access() & ACC_ENUM) != 0 ? "VALUE_" : hint(f.desc())) + String.format(Locale.ROOT, "%03d", ++n);
                members.put(key, name);
            }
        }
    }

    private String hint(String desc) {
        Type t = Type.getType(desc);
        boolean array = t.getSort() == Type.ARRAY;
        if (array) t = t.getElementType();
        String s = t.getSort() == Type.OBJECT ? simple(t.getInternalName()) : t.getClassName();
        s = s.substring(s.lastIndexOf('$') + 1);
        if (t.getSort() == Type.OBJECT && (classes.containsKey(t.getInternalName()) || s.length() < 3 || illegible(s) || s.startsWith("class_"))) s = "object";
        return Character.toLowerCase(s.charAt(0)) + s.substring(1) + (array ? "Array" : "Field");
    }

    /** New name of a member, looked up like the JVM does when a subclass is named as the owner. */
    String member(String owner, String name, String desc) {
        String key = desc.startsWith("(") ? name + desc : name + ":" + desc;
        String direct = members.get(owner + "." + key);
        if (direct != null) return direct;
        if (members.isEmpty() || name.length() > 2 && !illegible(name) || !inv.byName.containsKey(owner)) return name;
        for (ClassInfo a : lineageOf(owner).own) {
            String m = members.get(a.name + "." + key);
            if (m != null) return m;
        }
        return name;
    }

    /** New name of a value in an annotation, which only gives the name of the annotation's method. */
    String annotationMember(String annotation, String name) {
        ClassInfo c = inv.find(annotation, "");
        if (c == null || !c.kind().equals("annotation")) return name;
        for (MethodInfo m : c.methods) if (m.name.equals(name)) return member(annotation, name, m.desc);
        return name;
    }

    /** Text that names a renamed class, as used for looking classes up while the program runs. */
    String text(String s) {
        if (s.length() > 300 || s.indexOf('.') < 0 && s.indexOf('/') < 0 && !illegible(s)) return s;
        String to = classes.get(s.replace('.', '/'));
        return to == null ? s : s.indexOf('/') >= 0 ? to : to.replace('/', '.');
    }

    private synchronized Lineage lineageOf(String owner) {
        return lineage(owner);
    }

    String type(String name) {
        return classes.getOrDefault(name, name);
    }

    /** True when the archive's own naming suggests that this class was scrambled. */
    boolean scrambled(String name) {
        return scrambled.contains(name);
    }

    /** A member as Java would write it, such as {@code void a(java.lang.String)}. */
    private static String readable(String member) {
        int paren = member.indexOf('(');
        if (paren > 0) {
            Type t = Type.getMethodType(member.substring(paren));
            List<String> arguments = new ArrayList<>();
            for (Type a : t.getArgumentTypes()) arguments.add(a.getClassName());
            return t.getReturnType().getClassName() + " " + member.substring(0, paren) + "(" + String.join(", ", arguments) + ")";
        }
        int colon = member.lastIndexOf(':');
        return Type.getType(member.substring(colon + 1)).getClassName() + " " + member.substring(0, colon);
    }

    /** The mapping as text, new names first. */
    String table() {
        StringBuilder s = new StringBuilder();
        Map<String, List<String>> byClass = new TreeMap<>();
        for (String c : classes.keySet()) byClass.put(c, new ArrayList<>());
        for (var e : members.entrySet()) {
            int dot = e.getKey().indexOf('.');
            byClass.computeIfAbsent(e.getKey().substring(0, dot), k -> new ArrayList<>()).add(e.getValue() + " = " + readable(e.getKey().substring(dot + 1)));
        }
        byClass.forEach((c, list) -> {
            s.append(type(c).replace('/', '.')).append(" = ").append(c.replace('/', '.')).append('\n');
            for (String m : list) s.append("    ").append(m).append('\n');
        });
        return s.toString();
    }
}
