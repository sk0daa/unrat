package dev.unrat.engine;

import static org.junit.jupiter.api.Assertions.*;

import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.deobfuscation.Deobfuscator;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.session.Cancel;
import dev.unrat.engine.session.Investigation;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Handle;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.commons.SimpleRemapper;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

/** Fixtures are ordinary harmless code, compiled here and scrambled the way obfuscators do. Nothing runs them. */
class DeobfuscationTest implements Opcodes {
    @TempDir Path dir;

    private record Result(Investigation inv, Deobfuscator tool, Map<String, String> sources) {
        String of(String original) {
            return sources.get(original + ".class");
        }

        String all() {
            return String.join("\n", sources.values());
        }
    }

    private Map<String, byte[]> compile(String... sources) throws Exception {
        Path in = Files.createTempDirectory(dir, "src");
        Path out = Files.createTempDirectory(dir, "out");
        List<String> args = new ArrayList<>(List.of("-d", out.toString(), "-g:none", "--release", "17", "-proc:none", "-nowarn"));
        for (String s : sources) {
            String name = s.replaceFirst("(?s).*?(?:class|interface|enum) (\\w+).*", "$1");
            args.add(Files.writeString(in.resolve(name + ".java"), s).toString());
        }
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, args.toArray(String[]::new)));
        Map<String, byte[]> classes = new LinkedHashMap<>();
        try (var files = Files.walk(out)) {
            for (Path f : files.filter(Files::isRegularFile).sorted().toList()) classes.put(out.relativize(f).toString().replace('\\', '/'), Files.readAllBytes(f));
        }
        return classes;
    }

    private static byte[] edit(byte[] bytes, Consumer<ClassNode> change) {
        ClassNode n = new ClassNode();
        new ClassReader(bytes).accept(n, ClassReader.SKIP_FRAMES);
        change.accept(n);
        ClassWriter w = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        n.accept(w);
        return w.toByteArray();
    }

    private static MethodNode method(ClassNode n, String name) {
        return n.methods.stream().filter(m -> m.name.equals(name)).findFirst().orElseThrow();
    }

    private Result clean(Map<String, byte[]> classes) throws Exception {
        Investigation inv = Support.analyze(dir, classes);
        Deobfuscator d = new Deobfuscator(inv, new Cancel());
        Map<String, String> sources = new LinkedHashMap<>();
        for (ClassInfo c : SourceDecompiler.units(inv)) {
            if (!d.changed(c)) continue;
            var s = SourceDecompiler.decompile(inv, c.id, d);
            assertNull(s.error(), c.name);
            sources.put(c.id, s.text());
        }
        return new Result(inv, d, sources);
    }

    private static String xor(String s, int key) {
        return s.chars().mapToObj(c -> String.format("\\%03o", c ^ key)).collect(Collectors.joining());
    }

    private static final String DECODER = """
            package m; public class b {
              static String a(String s, int k) { char[] c = s.toCharArray(); for (int i = 0; i < c.length; i++) c[i] = (char) (c[i] ^ k); return new String(c); }
              static int a(int v) { return v ^ 0x55; }
            }""";

    @Test
    void decodesHiddenText() throws Exception {
        String b64 = Base64.getEncoder().encodeToString("plain from base64".getBytes(StandardCharsets.UTF_8));
        Result r = clean(compile(DECODER, """
                package m; public class a {
                  static final String[] a = new String[2];
                  static { String s = "%s"; int i = 0; for (String p : s.split1()) a[i++] = p; }
                  void a() { System.out.println(b.a("%s", 42)); }
                  void b() { System.out.println(new String(java.util.Base64.getDecoder().decode("%s"), java.nio.charset.StandardCharsets.UTF_8)); }
                  void c() { System.out.println(a[1]); }
                  int d() { return b.a(0x55 ^ 1234); }
                  void e() { System.out.println(new StringBuilder("desrever").reverse().toString()); }
                  void f() { System.out.println(new String(new char[] {'c', 'h', 'a', 'r', 's'})); }
                }""".formatted("", xor("plain from xor", 42), b64).replace("String s = \"\"; int i = 0; for (String p : s.split1()) a[i++] = p;",
                "a[0] = b.a(\"" + xor("pool zero", 7) + "\", 7); a[1] = b.a(\"" + xor("pool one", 9) + "\", 9);"), """
                package m; public class c {
                  static String a(String s) { StackTraceElement e = new Throwable().getStackTrace()[1]; int k = (e.getClassName() + e.getMethodName()).hashCode() & 31;
                    StringBuilder o = new StringBuilder(); for (char x : s.toCharArray()) o.append((char) (x ^ k)); return o.toString(); }
                  static void z() { System.out.println(a("%s")); }
                }""".formatted(xor("keyed by caller", "m.cz".hashCode() & 31))));
        String all = r.all();
        for (String s : List.of("plain from xor", "plain from base64", "pool one", "1234", "reversed", "chars", "keyed by caller")) assertTrue(all.contains(s), s + "\n" + all);
        assertTrue(r.of("m/a").contains("println(\"pool one\")"), all);
        assertTrue((Integer) r.tool.summary().get("strings") >= 8);
    }

    @Test
    void refusesToEvaluateAnythingWithEffects() throws Exception {
        Path marker = dir.resolve("marker");
        Result r = clean(compile("""
                package m; public class a {
                  static String a(String s) { try { java.nio.file.Files.createFile(java.nio.file.Path.of(s)); } catch (Exception e) { } return s + (s.length() ^ 1); }
                  static String b(String s) { while (true) { if ((s.hashCode() ^ 1) == 0) return s; } }
                  static String c(String s) { return System.getProperty(s) + (1 ^ s.length()); }
                  static String d(int s) { char[] c = new char[s]; return new String(c) + (s ^ 1); }
                  static String k = "k";
                  static String e(String s) { return s + k + (s.length() ^ 1); }
                  void f() { System.out.println(a("%s") + b("spin") + c("user.name") + d(2000000000) + e("changing")); k = "other"; }
                }""".formatted(marker.toString().replace("\\", "\\\\"))));
        assertFalse(Files.exists(marker));
        assertEquals(0, r.tool.summary().get("strings"));
        assertTrue(r.of("m/a").contains("\"spin\"") && r.of("m/a").contains("\"changing\""), r.all());
        assertFalse(r.all().contains(System.getProperty("user.name") + "5"));
    }

    @Test
    void namesStayConsistentAcrossClasses() throws Exception {
        Result r = clean(compile(
                "package m; public interface a { void a(String s); default void b() { a(\"x\"); } }",
                "package m; public class b implements a, Runnable { int a; long b; String c; public void a(String s) { c = s; } public void run() { a = 1; b = 2; } public String toString() { return c; } }",
                "package m; public class c extends b { public void a(String s) { super.a(s); a = 5; } }",
                "package m; public class d { static void a(a v) { v.a(\"lambda user\"); } void b() { a(s -> System.out.println(s)); a(new c()); a(System.out::println); } }",
                "package m; public enum e { a, b; static e a(int i) { return values()[i]; } }",
                "package m; public class f extends Thread { f() { super(\"worker\"); } public void run() { new d().b(); } }",
                "package m; public class Main { public static void main(String[] args) { new f().start(); } }"));
        String table = r.tool.table();
        String i = table.replaceFirst("(?s).*m\\.(Interface\\d+) = m\\.a\n.*", "$1");
        String name = table.replaceFirst("(?s).*m\\.Interface\\d+ = m\\.a\n.*?(method\\d+) = void a\\(.*", "$1");
        assertTrue(r.of("m/a").contains("interface " + i), table + r.all());
        // The interface method and everything that overrides or implements it share one name.
        for (String c : List.of("m/a", "m/b", "m/c", "m/d")) assertTrue(r.of(c).contains(name + "("), c + "\n" + r.all());
        assertTrue(r.of("m/d").contains(".println(") && r.of("m/d").contains("->") || r.of("m/d").contains("::"), r.of("m/d"));
        assertTrue(r.of("m/b").contains("void run()") && r.of("m/b").contains("String toString()"));
        assertTrue(r.of("m/c").contains("super." + name));
        assertTrue(r.of("m/f").contains("_Thread extends Thread"), r.of("m/f"));
        assertTrue(r.of("m/Main").contains("class Main") && r.of("m/Main").contains("main(String[]"));
        assertTrue(table.contains("VALUE") || r.of("m/e").contains("a,"), r.of("m/e"));
        assertTrue(table.contains(" = long b\n") && table.contains(" = void a(java.lang.String)\n"), table);
        recompiles(r);
    }

    /** Source that still compiles shows that names and structure agree with each other. */
    private void recompiles(Result r) throws Exception {
        Path in = Files.createTempDirectory(dir, "again");
        List<String> args = new ArrayList<>(List.of("-d", Files.createTempDirectory(dir, "againout").toString(), "-proc:none", "-nowarn"));
        for (ClassInfo c : SourceDecompiler.units(r.inv)) {
            String text = r.sources.containsKey(c.id) ? r.sources.get(c.id) : SourceDecompiler.decompile(r.inv, c.id).text();
            Path f = in.resolve(r.tool.path(c).replace(".class", ".java"));
            Files.createDirectories(f.getParent());
            args.add(Files.writeString(f, text).toString());
        }
        var err = new java.io.ByteArrayOutputStream();
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, err, args.toArray(String[]::new)), () -> err + "\n" + r.all());
    }

    @Test
    void restoresNamesThatTheFileStillHolds() throws Exception {
        Map<String, byte[]> classes = compile("package m; public enum a { a, b, c }", "package m; public class b { Object o = a.a; }", "package m; public class c { }");
        classes.computeIfPresent("m/a.class", (k, v) -> edit(v, n -> {
            // Obfuscators rename the field but leave the text that Enum.name() returns.
            Map<String, String> real = Map.of("a", "NORTH", "b", "SOUTH", "c", "WEST");
            method(n, "<clinit>").instructions.forEach(i -> {
                if (i instanceof LdcInsnNode l) l.cst = real.get(l.cst);
            });
        }));
        classes.computeIfPresent("m/b.class", (k, v) -> edit(v, n -> n.sourceFile = "Navigator.java"));
        Result r = clean(classes);
        assertTrue(r.of("m/a").contains("NORTH,") && r.of("m/a").contains("WEST"), r.all());
        assertTrue(r.of("m/b").contains("class Navigator") && r.of("m/b").contains(".NORTH"), r.all());
        recompiles(r);
    }

    @Test
    void removesJunkControlFlow() throws Exception {
        Map<String, byte[]> classes = compile(DECODER, """
                package m; public class a {
                  static boolean z;
                  int a(int x) { boolean v = z; int t = 0; for (int i = 0; i < x; i++) { t += i; if (v) { t = t * 31; System.out.println("never"); } } return t; }
                  int b(int x) { return x + 1; }
                }""", "package m; public class c { }");
        classes.computeIfPresent("m/a.class", (k, v) -> edit(v, n -> {
            n.access |= ACC_SYNTHETIC;
            n.signature = "<broken";
            MethodNode m = method(n, "b");
            m.access |= ACC_SYNTHETIC | ACC_BRIDGE;
            LabelNode start = new LabelNode();
            LabelNode end = new LabelNode();
            LabelNode handler = new LabelNode();
            LabelNode real = new LabelNode();
            var junk = new org.objectweb.asm.tree.InsnList();
            junk.add(start);
            junk.add(new InsnNode(ICONST_3));
            junk.add(new InsnNode(ICONST_4));
            junk.add(new InsnNode(IMUL));
            junk.add(new org.objectweb.asm.tree.IntInsnNode(BIPUSH, 12));
            junk.add(new JumpInsnNode(IF_ICMPEQ, real));
            junk.add(new FieldInsnNode(GETSTATIC, "java/lang/System", "out", "Ljava/io/PrintStream;"));
            junk.add(new LdcInsnNode("junk"));
            junk.add(new MethodInsnNode(INVOKEVIRTUAL, "java/io/PrintStream", "println", "(Ljava/lang/String;)V", false));
            junk.add(new InsnNode(ACONST_NULL));
            junk.add(new InsnNode(ATHROW));
            junk.add(real);
            m.instructions.insert(junk);
            m.instructions.add(end);
            m.instructions.add(handler);
            m.instructions.add(new InsnNode(ATHROW));
            m.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, "java/lang/Throwable"));
        }));
        Result r = clean(classes);
        String s = r.of("m/a");
        assertFalse(s.contains("never") || s.contains("junk") || s.contains("catch") || s.contains("throw"), s);
        assertTrue(s.contains("+ 1;") && s.contains("for ("), s);
        assertTrue((Integer) r.tool.summary().get("traps") == 1 && (Integer) r.tool.summary().get("flags") >= 3, r.tool.summary().toString());
        recompiles(r);
    }

    @Test
    void replacesIllegalNamesEvenInReadableMods() throws Exception {
        Map<String, byte[]> classes = compile("package mod; public class Renderer { int size; void draw() { size++; new Hidden().open(); } }",
                "package mod; public class Hidden { void open() { } }", "package mod; public class Settings { int id; int x() { return id; } }");
        Map<String, byte[]> scrambled = new LinkedHashMap<>();
        var names = new SimpleRemapper(ASM9, Map.of("mod/Hidden", "mod/\u2603\u2603", "mod/Hidden.open()V", "if", "mod/Settings.x()I", "import"));
        classes.forEach((k, v) -> {
            ClassWriter w = new ClassWriter(0);
            new ClassReader(v).accept(new ClassRemapper(w, names), 0);
            scrambled.put(k.replace("Hidden", "h"), w.toByteArray());
        });
        Result r = clean(scrambled);
        assertTrue(r.of("mod/Renderer").matches("(?s).*new Class001\\(\\)\\.method001\\(\\).*"), r.all());
        assertTrue(r.of("mod/Renderer").contains("size") && r.of("mod/Renderer").contains("draw"));
        assertTrue(r.of("mod/Settings").contains("int import_()") && r.of("mod/Settings").contains("int id;"), "Kotlin allows such names");
    }

    @Test
    void cleansRecordsAnnotationsAndDisguisedNestedClasses() throws Exception {
        Map<String, byte[]> classes = compile(
                "package mod; public class Main { record Size(int width, String label, Kind kind) { double half() { return width() / 2.0 + width; } } enum Kind { BIG, SMALL }"
                        + " @interface Mark { int level(); Kind kind(); } interface Sized { int width(); }"
                        + " @Mark(level = 3, kind = Kind.SMALL) static class Box implements Sized { public int width() { return new Size(4, \"four\", Kind.BIG).width(); } }"
                        + " static Class<?> find() throws Exception { return Class.forName(\"mod.Main$Box\"); } }");
        Map<String, String> names = new LinkedHashMap<>();
        String[] nested = {"Size", "Kind", "Mark", "Sized", "Box"};
        // Numbers as class names and unreadable member names, as seen in a real obfuscated client.
        for (int i = 0; i < nested.length; i++) names.put("mod/Main$" + nested[i], "mod/Main$" + (i + 1));
        for (String m : List.of("mod/Main$Size.width()I", "mod/Main$Size.width|I", "mod/Main$Sized.width()I", "mod/Main$Box.width()I")) names.put(m.replace("|", ""), "\u9f98\u4dae");
        names.put("mod/Main$Size.label()Ljava/lang/String;", "\u6724");
        names.put("mod/Main$Mark.level()I", "\u7229");
        names.put("mod/Main$Kind.SMALL", "\u73cf");
        Remapper map = new Remapper(ASM9) {
            @Override public String map(String name) { return names.getOrDefault(name, name); }
            @Override public String mapMethodName(String owner, String name, String desc) { return names.getOrDefault(owner + "." + name + desc, name); }
            @Override public String mapFieldName(String owner, String name, String desc) {
                return name.equals("SMALL") ? "\u73cf" : names.getOrDefault(owner + "." + name + "()" + desc, name);
            }
            @Override public String mapRecordComponentName(String owner, String name, String desc) { return mapFieldName(owner, name, desc); }
            @Override public String mapAnnotationAttributeName(String desc, String name) { return "level".equals(name) ? "\u7229" : name; }
            @Override public Object mapValue(Object v) { return "mod.Main$Box".equals(v) ? "mod.Main$5" : super.mapValue(v); }
        };
        Map<String, byte[]> scrambled = new LinkedHashMap<>();
        for (byte[] b : classes.values()) {
            ClassReader r = new ClassReader(b);
            ClassNode node = new ClassNode();
            r.accept(new ClassRemapper(node, map), 0);
            node.innerClasses.forEach(i -> i.innerName = i.name.substring(i.name.indexOf('$') + 1));
            if (node.invisibleAnnotations != null) node.invisibleAnnotations.forEach(a -> a.values.forEach(v -> { if (v instanceof String[] e) e[1] = "\u73cf"; }));
            ClassWriter w = new ClassWriter(0);
            node.accept(w);
            scrambled.put(names.getOrDefault(r.getClassName(), r.getClassName()) + ".class", w.toByteArray());
        }
        Result r = clean(scrambled);
        String s = r.of("mod/Main");
        assertTrue(s.chars().allMatch(c -> c < 128), s);
        assertTrue(s.matches("(?s).*record Record\\d+\\(int intValue\\d+, String stringValue\\d+, .* kind\\).*"), s);
        assertTrue(s.contains("SMALL"), s);
        assertTrue(s.matches("(?s).*forName\\(\"mod\\.Main\\$Class\\d+\"\\).*"), s);
        recompiles(r);
    }

    @Test
    void decodesTextJoinedWithValues() throws Exception {
        Map<String, byte[]> classes = compile("""
                package m; public class b {
                  static String a(String s, int k) { char[] c = s.toCharArray(); for (int i = 0; i < c.length; i++) c[i] = (char) (c[i] ^ k); return new String(c); }
                  static java.lang.invoke.CallSite b(java.lang.invoke.MethodHandles.Lookup l, String n, java.lang.invoke.MethodType t, String s, int k, Object... o) throws Throwable {
                    String r = a(s, k); for (int i = 0; i < o.length; i++) if (o[i] instanceof String) o[i] = a((String) o[i], k);
                    return java.lang.invoke.StringConcatFactory.makeConcatWithConstants(l, n, t, r, o); }
                }""", "package m; public class a { String a(int x, String y) { return \"Found \" + x + \" of \" + y + \" here\"; } }", "package m; public class c { }");
        classes.computeIfPresent("m/a.class", (k, v) -> edit(v, n -> method(n, "a").instructions.forEach(i -> {
            if (!(i instanceof InvokeDynamicInsnNode d)) return;
            StringBuilder hidden = new StringBuilder();
            d.bsmArgs[0].toString().chars().forEach(c -> hidden.append((char) (c ^ 77)));
            d.bsm = new Handle(H_INVOKESTATIC, "m/b", "b", "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;I[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false);
            d.bsmArgs = new Object[] {hidden.toString(), 77};
        })));
        Result r = clean(classes);
        assertTrue(r.of("m/a").contains("return \"Found \" + var1 + \" of \" + var2 + \" here\";"), r.of("m/a"));
    }

    /** Hides calls the way a real obfuscated client does: the text of each call is decoded when it is linked. */
    @Test
    void restoresHiddenCalls() throws Exception {
        Map<String, byte[]> classes = compile("""
                package m; public class b {
                  int v; static String s = "set"; b(int v) { this.v = v; } int a(int x) { return v + x; } static String a(String t, long l) { return t + l; }
                }""", """
                package m; import java.lang.invoke.*; public class a {
                  static MethodHandle[] table = new MethodHandle[8];
                  static String d(String t) { StringBuilder o = new StringBuilder(t); for (int i = 0; i < o.length(); i++) o.setCharAt(i, (char) (o.charAt(i) ^ 90)); return o.toString(); }
                  static Object link(MethodHandles.Lookup l, String n, MethodType t, Object... o) throws Throwable {
                    int at = (Integer) o[4];
                    MethodHandle h = table[at];
                    if (h == null) {
                      Class<?> c = Class.forName(d((String) o[1]), false, a.class.getClassLoader());
                      MethodType y = MethodType.fromMethodDescriptorString(d((String) o[3]), a.class.getClassLoader());
                      String name = d((String) o[2]);
                      switch ((Integer) o[0] ^ 77) {
                        case 1: h = l.findVirtual(c, name, y); break;
                        case 2: h = l.findStatic(c, name, y); break;
                        case 3: h = l.findConstructor(c, y); break;
                        case 4: h = l.findGetter(c, name, y.returnType()); break;
                        case 5: h = l.findStaticSetter(c, name, y.parameterType(0)); break;
                        default: throw new UnsupportedOperationException();
                      }
                      table[at] = h;
                    }
                    return new MutableCallSite(h.asType(t));
                  }
                  String run() { b x = new b(7); b.s = "changed"; return b.a("sum", (long) (x.a(5) + x.v)); }
                }""", "package m; public class c { }");
        int[] n = {0};
        classes.computeIfPresent("m/a.class", (k, v) -> edit(v, c -> {
            MethodNode m = method(c, "run");
            for (var i : m.instructions.toArray()) {
                String owner = i instanceof MethodInsnNode x ? x.owner : i instanceof FieldInsnNode f ? f.owner : "";
                if (i instanceof org.objectweb.asm.tree.TypeInsnNode t && t.desc.equals("m/b") && t.getOpcode() == NEW) {
                    m.instructions.remove(i.getNext());
                    m.instructions.remove(i);
                }
                if (!owner.equals("m/b")) continue;
                int kind;
                String name;
                String desc;
                String call;
                if (i instanceof MethodInsnNode x) {
                    kind = x.name.equals("<init>") ? 3 : x.getOpcode() == INVOKESTATIC ? 2 : 1;
                    name = x.name;
                    desc = x.desc;
                    call = kind == 3 ? "(I)Lm/b;" : kind == 1 ? "(Ljava/lang/Object;" + desc.substring(1) : desc;
                } else {
                    FieldInsnNode f = (FieldInsnNode) i;
                    kind = f.getOpcode() == GETFIELD ? 4 : 5;
                    name = f.name;
                    desc = kind == 4 ? "()" + f.desc : "(" + f.desc + ")V";
                    call = kind == 4 ? "(Ljava/lang/Object;)" + f.desc : desc;
                }
                Handle link = new Handle(H_INVOKESTATIC, "m/a", "link", "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;[Ljava/lang/Object;)Ljava/lang/Object;", false);
                m.instructions.set(i, new InvokeDynamicInsnNode("JNT", call, link, kind ^ 77, hide("m.b"), hide(name), hide(desc), n[0]++));
            }
        }));
        assertEquals(5, n[0]);
        Result r = clean(classes);
        assertEquals(5, r.tool.summary().get("calls"));
        String a = r.of("m/a");
        assertFalse(a.contains("JNT") || a.contains("findVirtual") || a.contains("MethodHandle[]"), a);
        assertTrue(a.contains("\"sum\"") && a.contains("\"changed\""), a);
        recompiles(r);
    }

    private static String hide(String s) {
        return s.chars().mapToObj(c -> String.valueOf((char) (c ^ 90))).collect(Collectors.joining());
    }

    @Test
    void decodesTextInsideOtherCodeAndPutsTheCodeInOrder() throws Exception {
        Map<String, byte[]> classes = compile("""
                package m; public class a {
                  void a(int x) { System.out.println("%s"); }
                  int b(int x) {
                    int s = 9; int t = 0;
                    while (true) switch ((s ^ 21) - 3) {
                      case 25: if (x > 5) { t = x * 2; s = 40; } else s = 77; break;
                      case 58: t += 11; s = 77; break;
                      case 85: return t + 1000;
                      default: throw new IllegalStateException();
                    }
                  }
                }""".formatted(xor("inline text", 90)), "package m; public class b { }", "package m; public class c { }");
        classes.computeIfPresent("m/a.class", (k, v) -> edit(v, n -> {
            MethodNode m = method(n, "a");
            for (var i : m.instructions.toArray()) {
                if (!(i instanceof LdcInsnNode l)) continue;
                // Position and text stay on the stack below a loop that goes backwards.
                LabelNode loop = new LabelNode();
                LabelNode done = new LabelNode();
                var c = new org.objectweb.asm.tree.InsnList();
                c.add(new InsnNode(ICONST_0));
                c.add(new org.objectweb.asm.tree.TypeInsnNode(NEW, "java/lang/StringBuilder"));
                c.add(new InsnNode(DUP));
                c.add(new LdcInsnNode(l.cst));
                c.add(new MethodInsnNode(INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "(Ljava/lang/String;)V", false));
                c.add(loop);
                c.add(new InsnNode(SWAP));
                c.add(new org.objectweb.asm.tree.IntInsnNode(BIPUSH, 11));
                c.add(new InsnNode(DUP2));
                c.add(new JumpInsnNode(IF_ICMPGE, done));
                c.add(new InsnNode(POP));
                c.add(new InsnNode(DUP2));
                c.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder", "charAt", "(I)C", false));
                c.add(new org.objectweb.asm.tree.IntInsnNode(BIPUSH, 90));
                c.add(new InsnNode(IXOR));
                c.add(new InsnNode(I2C));
                for (int op : new int[] {DUP, DUP2_X2, POP2, DUP2_X2, DUP2_X1, POP2}) c.add(new InsnNode(op));
                c.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder", "setCharAt", "(IC)V", false));
                c.add(new InsnNode(POP));
                c.add(new InsnNode(ICONST_1));
                c.add(new InsnNode(IADD));
                c.add(new InsnNode(SWAP));
                c.add(new JumpInsnNode(GOTO, loop));
                c.add(done);
                c.add(new InsnNode(POP2));
                c.add(new MethodInsnNode(INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false));
                m.instructions.insert(i, c);
                m.instructions.remove(i);
            }
        }));
        Result r = clean(classes);
        String a = r.of("m/a");
        assertTrue(a.contains("println(\"inline text\")"), a);
        assertFalse(a.contains("switch") || a.contains("while") || a.contains("setCharAt"), a);
        assertTrue(a.contains("> 5") && a.contains("+ 1000"), a);
        recompiles(r);
    }

    @Test
    void leavesReadableCodeAlone() throws Exception {
        Result r = clean(compile("""
                package mod; public class Vec {
                  final int x, y; static final String[] NAMES = {"one", "two"}; static boolean debug;
                  Vec(int x, int y) { this.x = x; this.y = y; }
                  static Vec of(int x, int y) { return new Vec(x, y); }
                  static String repeat(char c, int n) { StringBuilder s = new StringBuilder(); for (int i = 0; i < n; i++) s.append(c); return s.toString(); }
                  static int mix(int a, int b) { return a * 31 ^ b; }
                  String name() { if (debug) System.out.println(repeat('-', 3)); return NAMES[1] + mix(1, 2); }
                }""", "package mod; public interface Shape { int id(); }", "package mod; public class Square implements Shape { public int id() { return 4; } class In { } }"));
        assertEquals(Map.of(), r.sources.entrySet().stream().filter(e -> !e.getKey().equals("mod/Vec.class")).collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue)));
        assertEquals("", r.tool.table());
        assertTrue(r.sources.isEmpty() || r.of("mod/Vec").contains("repeat('-', 3)"), r.all());
    }

    @Test
    void separatedNestedClassesGetTheirOwnFile() throws Exception {
        Map<String, byte[]> classes = compile("package mod; public class Outer { static class Part { int value() { return 77; } } int get() { return new Part().value(); } }");
        classes.replaceAll((k, v) -> edit(v, n -> {
            n.innerClasses.clear();
            n.nestMembers = null;
            n.nestHostClass = null;
        }));
        Investigation inv = Support.analyze(dir, classes);
        assertEquals(List.of("mod/Outer$Part.class", "mod/Outer.class"), SourceDecompiler.units(inv).stream().map(c -> c.id).sorted().toList());
        assertTrue(SourceDecompiler.decompile(inv, "mod/Outer$Part.class").text().contains("77"));
    }

    @Test
    void stopsWhenCancelled() throws Exception {
        Investigation inv = Support.analyze(dir, compile(DECODER));
        Cancel cancel = new Cancel();
        cancel.request();
        assertThrows(CancellationException.class, () -> new Deobfuscator(inv, cancel));
    }
}
