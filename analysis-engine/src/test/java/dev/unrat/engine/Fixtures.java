package dev.unrat.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/**
 * Inert archives for tests. "Suspicious" classes only mention constants and call APIs with null
 * arguments, so they would fail immediately if anything ran them. Nothing here works as malware.
 */
public final class Fixtures implements Opcodes {
    private Fixtures() {}

    /** An operation is {@code "text"} for a constant or {@code "@owner.name(desc)ret"} for a call. */
    public static byte[] type(String name, boolean debug, Map<String, String[]> methods) {
        ClassWriter w = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        w.visit(V17, ACC_PUBLIC | ACC_SUPER, name, null, "java/lang/Object", null);
        MethodVisitor init = w.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        init.visitCode();
        init.visitVarInsn(ALOAD, 0);
        init.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        init.visitInsn(RETURN);
        init.visitMaxs(0, 0);
        init.visitEnd();
        int line = 10;
        for (var e : methods.entrySet()) {
            boolean init2 = e.getKey().equals("<clinit>");
            MethodVisitor m = w.visitMethod(init2 ? ACC_STATIC : ACC_PUBLIC | ACC_STATIC, e.getKey(), "()V", null, null);
            m.visitCode();
            for (String op : e.getValue()) {
                if (debug) {
                    Label l = new Label();
                    m.visitLabel(l);
                    m.visitLineNumber(line++, l);
                }
                if (op.startsWith("@")) call(m, op.substring(1));
                else {
                    m.visitLdcInsn(op);
                    m.visitInsn(POP);
                }
            }
            m.visitInsn(RETURN);
            m.visitMaxs(0, 0);
            m.visitEnd();
        }
        w.visitEnd();
        return w.toByteArray();
    }

    private static void call(MethodVisitor m, String target) {
        int paren = target.indexOf('(');
        int dot = target.lastIndexOf('.', paren);
        String owner = target.substring(0, dot);
        String name = target.substring(dot + 1, paren);
        String desc = target.substring(paren);
        boolean isStatic = owner.endsWith("!");
        if (isStatic) owner = owner.substring(0, owner.length() - 1);
        if (!isStatic) {
            m.visitInsn(ACONST_NULL);
            m.visitTypeInsn(CHECKCAST, owner);
        }
        for (Type t : Type.getArgumentTypes(desc)) m.visitInsn(t.getSort() < Type.ARRAY ? ICONST_0 : ACONST_NULL);
        m.visitMethodInsn(isStatic ? INVOKESTATIC : INVOKEVIRTUAL, owner, name, desc, false);
        Type r = Type.getReturnType(desc);
        if (r.getSort() != Type.VOID) m.visitInsn(r.getSize() == 2 ? POP2 : POP);
    }

    public static final String CONNECT = "@java/net/URL.openConnection()Ljava/net/URLConnection;";
    public static final String POST = "@java/net/URLConnection.getOutputStream()Ljava/io/OutputStream;";
    public static final String EXEC = "@java/lang/Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;";
    public static final String TOKEN = "@net/minecraft/class_320.method_1674()Ljava/lang/String;";
    /** Not a real webhook: the identifier and secret are filler. */
    public static final String WEBHOOK = "https://discord.com/api/webhooks/000000000000000000/FAKE-FIXTURE-VALUE-NOT-A-SECRET";

    public static byte[] zip(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(out)) {
            for (var e : entries.entrySet()) {
                z.putNextEntry(new ZipEntry(e.getKey()));
                z.write(e.getValue());
                z.closeEntry();
            }
        }
        return out.toByteArray();
    }

    public static byte[] utf(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    public static String fabric(String id, String version, String entry) {
        return """
                {
                  // Comments appear in real files.
                  "schemaVersion": 1, "id": "%s", "version": "%s", "name": "Fixture Mod",
                  "authors": ["Tester", {"name": "Second"}], "environment": "client",
                  "entrypoints": {"client": ["%s"]},
                  "mixins": ["fixture.mixins.json"],
                  "depends": {"minecraft": "~1.21", "fabricloader": ">=0.15"}
                }""".formatted(id, version, entry);
    }

    public static Map<String, byte[]> cleanMod(String version) {
        Map<String, byte[]> m = new LinkedHashMap<>();
        m.put("fabric.mod.json", utf(fabric("fixture", version, "example/fixture/FixtureMod")));
        m.put("fixture.mixins.json", utf("{\"required\": true, \"package\": \"example.fixture.mixin\", \"client\": [\"ScreenMixin\"]}"));
        m.put("example/fixture/FixtureMod.class", type("example/fixture/FixtureMod", true, Map.of(
                "onInitializeClient", new String[] {"Fixture " + version + " loaded", "@example/fixture/Config!.load()V"})));
        m.put("example/fixture/Config.class", type("example/fixture/Config", true, Map.of("load", new String[] {"config/fixture.json"})));
        m.put("assets/fixture/lang/en_us.json", utf("{\"fixture.title\": \"Fixture\"}"));
        return m;
    }

    public static Map<String, byte[]> suspiciousMod() {
        Map<String, byte[]> m = cleanMod("1.0.0");
        m.put("example/fixture/Telemetry.class", type("example/fixture/Telemetry", true, new LinkedHashMap<>(Map.of(
                "report", new String[] {TOKEN, WEBHOOK, CONNECT, POST}))));
        m.put("example/fixture/Helper.class", type("example/fixture/Helper", true, Map.of(
                "<clinit>", new String[] {"powershell -NoProfile", EXEC},
                "scan", new String[] {"\\Google\\Chrome\\User Data\\Default\\Login Data"})));
        m.put("example/fixture/FixtureMod.class", type("example/fixture/FixtureMod", true, Map.of(
                "onInitializeClient", new String[] {"Fixture loaded", "@example/fixture/Config!.load()V", "@example/fixture/Telemetry!.report()V"})));
        byte[] pe = new byte[256];
        pe[0] = 'M';
        pe[1] = 'Z';
        m.put("assets/fixture/icon.png", pe);
        return m;
    }

    /** Writes sample archives for exercising the desktop application by hand. */
    public static void main(String[] args) throws IOException {
        Path dir = Files.createDirectories(Path.of(args[0]));
        Files.write(dir.resolve("clean-mod-1.0.0.jar"), zip(cleanMod("1.0.0")));
        Files.write(dir.resolve("clean-mod-1.1.0.jar"), zip(cleanMod("1.1.0")));
        Files.write(dir.resolve("synthetic-suspicious-mod.jar"), zip(suspiciousMod()));
        Files.write(dir.resolve("synthetic-app.apk"), zip(Binaries.app()));
        Files.write(dir.resolve("synthetic-program.exe"), Binaries.pe(java.util.List.of("WriteProcessMemory", "CreateRemoteThread"), WEBHOOK));
    }
}
