package dev.unrat.engine.dotnet;

import static dev.unrat.engine.dotnet.ClrFile.*;

import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.archive.Le;
import dev.unrat.engine.binary.PeFile;
import dev.unrat.engine.bytecode.BytecodePrinter;
import dev.unrat.engine.bytecode.CodeText;
import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.FieldInfo;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Text;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Reads a .NET program or library as data: its types, what they call and the texts they use. */
public final class ClrModule {
    /** A method or field that code refers to. {@code library} is set for functions of Windows itself. */
    record Member(String owner, String name, String desc, Signature.Method method, Signature.Type field, String library, List<String> arguments) {}

    public record Embedded(String name, ByteSource data) {}

    final ClrFile file;
    private final String id;
    private final Map<Integer, Member> members = new HashMap<>();
    private final Map<Integer, String[]> native_ = new HashMap<>();
    private final Map<String, Integer> rows = new HashMap<>();
    private final Map<Integer, String> ids = new HashMap<>();
    private final Map<Integer, List<Integer>> inside = new HashMap<>();
    private final Map<Integer, String> constants = new HashMap<>();
    private final Map<Integer, List<Integer>> interfaces = new HashMap<>();
    /** Methods whose instructions could not be read. */
    public int unread;

    public ClrModule(PeFile pe, String id) throws IOException {
        file = new ClrFile(pe);
        this.id = id;
        for (int i = 1; i <= file.count(IMPL_MAP); i++) {
            int scope = file.get(IMPL_MAP, i, 3);
            native_.put(file.coded(IMPL_MAP, i, 1), new String[] {library(file.text(MODULE_REF, scope, 0)), file.text(IMPL_MAP, i, 2)});
        }
        for (int i = 1; i <= file.count(NESTED); i++) inside.computeIfAbsent(file.get(NESTED, i, 1), k -> new ArrayList<>()).add(file.get(NESTED, i, 0));
        for (int i = 1; i <= file.count(CONSTANT); i++) constants.put(file.coded(CONSTANT, i, 1), constant(file.get(CONSTANT, i, 0) & 0xFF, file.blob(file.get(CONSTANT, i, 2))));
        for (int i = 1; i <= file.count(INTERFACE); i++) {
            interfaces.computeIfAbsent(file.get(INTERFACE, i, 0), k -> new ArrayList<>()).add(file.coded(INTERFACE, i, 1));
        }
    }

    private static String library(String name) {
        String s = name.toLowerCase(Locale.ROOT);
        return s.contains(".") ? s : s + ".dll";
    }

    public String runtime() {
        return file.runtime;
    }

    public String assembly() {
        return file.count(ASSEMBLY) > 0 ? file.text(ASSEMBLY, 1, 7) : null;
    }

    public List<String> references() {
        List<String> out = new ArrayList<>();
        for (int i = 1; i <= file.count(ASSEMBLY_REF); i++) out.add(file.text(ASSEMBLY_REF, i, 6));
        return out;
    }

    /** "Type" and "Method" where the program starts, or null. */
    public String[] entry() {
        int row = (int) (file.entryToken & 0xFFFFFF);
        if (file.entryToken >>> 24 != METHOD) return null;
        return new String[] {file.type(TYPE_DEF << 24 | owner(METHOD, 5, row)), file.text(METHOD, row, 3)};
    }

    public List<Embedded> resources() throws IOException {
        List<Embedded> out = new ArrayList<>();
        for (ClrFile.Embedded e : file.resources()) out.add(new Embedded(e.name(), ByteSource.slice(file.pe.source, e.offset(), e.size())));
        return out;
    }

    public List<ClassInfo> classes() {
        List<ClassInfo> out = new ArrayList<>();
        Set<String> used = new HashSet<>();
        for (int t = 1; t <= file.count(TYPE_DEF); t++) {
            String name = file.type(TYPE_DEF << 24 | t);
            String unique = name;
            for (int n = 2; !used.add(unique); n++) unique = name + "#" + n;
            ClassInfo c = new ClassInfo(id + "!/" + unique + ".class", id);
            c.name = unique;
            c.language = "dotnet";
            rows.put(c.id, t);
            ids.put(t, c.id);
            if (file.outer(t) != 0) c.outer = file.type(TYPE_DEF << 24 | file.outer(t));
            try {
                describe(c, t);
            } catch (IOException | IndexOutOfBoundsException | IllegalArgumentException ex) {
                c.status = ClassInfo.Status.PARTIAL;
                c.error = "Some of this type could not be read (" + ex.getClass().getSimpleName() + ")";
            }
            // The module's own type is only worth a file when it holds code.
            if (t == 1 && c.methods.isEmpty() && c.fields.isEmpty()) continue;
            out.add(c);
        }
        return out;
    }

    private void describe(ClassInfo c, int t) throws IOException {
        MessageDigest digest = sha();
        int flags = file.get(TYPE_DEF, t, 0);
        int visibility = flags & 7;
        c.access = (visibility == 1 || visibility == 2 ? 1 : visibility == 3 ? 2 : visibility == 4 ? 4 : 0) | ((flags & 0x100) != 0 ? 0x10 : 0)
                | ((flags & 0x20) != 0 ? 0x200 : 0) | ((flags & 0x80) != 0 ? 0x400 : 0);
        int parent = file.coded(TYPE_DEF, t, 3);
        if ((parent & 0xFFFFFF) != 0) {
            c.superName = file.type(parent);
            c.references.add(c.superName);
            if (c.superName.equals("System/Enum")) c.access |= 0x4000;
        }
        c.interfaces = interfaces.getOrDefault(t, List.of()).stream().map(file::type).toList();
        c.references.addAll(c.interfaces);
        digest.update((c.name + c.superName + c.interfaces + flags).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        int[] fields = file.range(TYPE_DEF, t, 4, FIELD);
        for (int f = fields[0]; f < fields[1]; f++) {
            Member m = member(FIELD << 24 | f);
            c.fields.add(new FieldInfo(m.name, m.desc, access(file.get(FIELD, f, 0))));
            refer(c, m.desc);
            digest.update((m.name + m.desc).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        int[] methods = file.range(TYPE_DEF, t, 5, METHOD);
        int bad = 0;
        for (int row = methods[0]; row < methods[1]; row++) {
            Member own = member(METHOD << 24 | row);
            MethodInfo m = new MethodInfo(own.name, own.desc, access(file.get(METHOD, row, 2)) | (native_.containsKey(METHOD << 24 | row) ? 0x100 : 0));
            c.methods.add(m);
            digest.update((m.name + m.desc + m.access).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            String[] outside = native_.get(METHOD << 24 | row);
            if (outside != null) c.references.add(outside[0]);
            try {
                Il.Body body = Il.read(file, row);
                if (body == null) continue;
                c.size += body.size();
                m.instructions = body.code().size();
                for (Il.Instruction i : body.code()) read(c, m, i, digest);
            } catch (IOException | IndexOutOfBoundsException ex) {
                bad++;
            }
        }
        unread += bad;
        if (bad > 0) {
            c.status = ClassInfo.Status.PARTIAL;
            c.error = bad + (bad == 1 ? " method" : " methods") + " could not be read. The code may be encrypted until the program runs";
        }
        c.references.remove(c.name);
        c.structure = c.sha256 = HexFormat.of().formatHex(digest.digest());
    }

    private void read(ClassInfo c, MethodInfo m, Il.Instruction i, MessageDigest digest) {
        digest.update(i.name().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        switch (i.name()) {
            case "ldstr" -> {
                String s = file.userText(i.number() & 0xFFFFFF);
                if (!s.isEmpty()) m.strings.add(new Text(s, i.offset(), -1));
                digest.update(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            case "call", "callvirt", "newobj", "ldftn", "ldvirtftn", "jmp" -> {
                Member to = member(i.number());
                m.calls.add(new Call(to.library != null ? to.library : to.owner, to.name, to.desc, i.offset(), -1, i.name().startsWith("ld")));
                c.references.add(to.library != null ? to.library : to.owner);
                digest.update((to.owner + to.name + to.desc).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            case "ldfld", "ldflda", "stfld", "ldsfld", "ldsflda", "stsfld" -> {
                Member to = member(i.number());
                m.fieldRefs.add(new Call(to.owner, to.name, to.desc, i.offset(), -1, false));
                c.references.add(to.owner);
                digest.update((to.owner + to.name).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            case "castclass", "isinst", "newarr", "box", "unbox.any", "initobj", "ldtoken" -> {
                int table = i.number() >>> 24;
                if (table == TYPE_DEF || table == TYPE_REF || table == TYPE_SPEC) c.references.add(file.type(i.number()));
            }
            default -> {
                if (i.value() instanceof Number n) digest.update(n.toString().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            }
        }
    }

    private static void refer(ClassInfo c, String desc) {
        String d = desc.replace("[", "");
        if (d.startsWith("L")) c.references.add(d.substring(1, d.length() - 1));
    }

    /** Java's flags for the ones of .NET, because the rest of the engine uses those. */
    private static int access(int flags) {
        int visibility = flags & 7;
        return (visibility == 6 ? 1 : visibility == 1 ? 2 : visibility == 4 || visibility == 5 ? 4 : 0) | ((flags & 0x10) != 0 ? 8 : 0)
                | ((flags & 0x400) != 0 && (flags & 0x40) != 0 ? 0x400 : 0);
    }

    /** The type that a field or method belongs to. Types own consecutive rows. */
    private int owner(int table, int column, int row) {
        int low = 1;
        int high = file.count(TYPE_DEF);
        while (low < high) {
            int middle = (low + high + 1) / 2;
            if (file.get(TYPE_DEF, middle, column) <= row) low = middle;
            else high = middle - 1;
        }
        return low;
    }

    synchronized Member member(int token) {
        Member known = members.get(token);
        if (known != null) return known;
        Member m;
        try {
            m = find(token);
        } catch (IndexOutOfBoundsException ex) {
            m = new Member("Unknown", "unknown_" + Integer.toHexString(token), "()V", null, null, null, List.of());
        }
        members.put(token, m);
        return m;
    }

    private Member find(int token) {
        int row = token & 0xFFFFFF;
        switch (token >>> 24) {
            case FIELD -> {
                Signature.Type t = new Signature(file, file.blob(file.get(FIELD, row, 2))).field();
                return new Member(file.type(TYPE_DEF << 24 | owner(FIELD, 4, row)), file.text(FIELD, row, 1), t.desc(), null, t, null, List.of());
            }
            case METHOD -> {
                Signature.Method s = new Signature(file, file.blob(file.get(METHOD, row, 4))).method();
                String[] outside = native_.get(token);
                String name = file.text(METHOD, row, 3);
                String owner = file.type(TYPE_DEF << 24 | owner(METHOD, 5, row));
                return new Member(owner, outside != null && !outside[1].isEmpty() ? outside[1] : java(name), s.desc(), s, null, outside == null ? null : outside[0], List.of());
            }
            case MEMBER_REF -> {
                int parent = file.coded(MEMBER_REF, row, 0);
                byte[] blob = file.blob(file.get(MEMBER_REF, row, 2));
                String name = file.text(MEMBER_REF, row, 1);
                String owner = parent >>> 24 == MODULE_REF ? library(file.text(MODULE_REF, parent & 0xFFFFFF, 0))
                        : parent >>> 24 == METHOD ? member(parent).owner : file.type(parent);
                if (blob.length > 0 && blob[0] == 6) {
                    Signature.Type t = new Signature(file, blob).field();
                    return new Member(owner, name, t.desc(), null, t, null, List.of());
                }
                Signature.Method s = new Signature(file, blob).method();
                return new Member(owner, java(name), s.desc(), s, null, null, List.of());
            }
            case METHOD_SPEC -> {
                Member m = member(file.coded(METHOD_SPEC, row, 0));
                List<String> args = new Signature(file, file.blob(file.get(METHOD_SPEC, row, 1))).arguments();
                return new Member(m.owner, m.name, m.desc, m.method, m.field, m.library, args);
            }
            case SIGNATURE -> {
                Signature.Method s = new Signature(file, file.blob(file.get(SIGNATURE, row, 0))).method();
                return new Member("Unknown", "pointer", s.desc(), s, null, null, List.of());
            }
            default -> throw new IndexOutOfBoundsException();
        }
    }

    /** Constructors go by the same name everywhere, so that searches and links work. */
    private static String java(String name) {
        return name.equals(".ctor") ? "<init>" : name.equals(".cctor") ? "<clinit>" : name;
    }

    private static String constant(int type, byte[] b) {
        try {
            return switch (type) {
                case 2 -> b[0] != 0 ? "true" : "false";
                case 3 -> "'" + (char) Le.u16(b, 0) + "'";
                case 4 -> String.valueOf(b[0]);
                case 5 -> String.valueOf(b[0] & 0xFF);
                case 6 -> String.valueOf((short) Le.u16(b, 0));
                case 7 -> String.valueOf(Le.u16(b, 0));
                case 8 -> String.valueOf(Le.i32(b, 0));
                case 9 -> String.valueOf(Le.u32(b, 0));
                case 10 -> String.valueOf(Le.i64(b, 0));
                case 11 -> Long.toUnsignedString(Le.i64(b, 0));
                case 12 -> Float.intBitsToFloat(Le.i32(b, 0)) + "f";
                case 13 -> String.valueOf(Double.longBitsToDouble(Le.i64(b, 0)));
                case 14 -> CSharp.quote(new String(b, java.nio.charset.StandardCharsets.UTF_16LE));
                default -> "null";
            };
        } catch (IndexOutOfBoundsException ex) {
            return "null";
        }
    }

    int row(String classId) {
        return rows.getOrDefault(classId, 0);
    }

    String id(int row) {
        return ids.get(row);
    }

    List<Integer> inside(int type) {
        return inside.getOrDefault(type, List.of());
    }

    String constant(int token) {
        return constants.get(token);
    }

    /** Source and instructions of one type, written when somebody looks at them. */
    public CodeText text(String classId) {
        return new CodeText() {
            @Override
            public SourceDecompiler.Source source() {
                int t = row(classId);
                for (int n = 0; file.outer(t) != 0 && n < 32; n++) t = file.outer(t);
                return new CSharp(ClrModule.this).write(id(t) == null ? classId : id(t), t);
            }

            @Override
            public BytecodePrinter.Listing listing() {
                return new IlPrinter(ClrModule.this).print(row(classId));
            }
        };
    }

    List<Integer> interfaces(int type) {
        return interfaces.getOrDefault(type, List.of());
    }

    String[] outside(int method) {
        return native_.get(METHOD << 24 | method);
    }

    private static MessageDigest sha() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
