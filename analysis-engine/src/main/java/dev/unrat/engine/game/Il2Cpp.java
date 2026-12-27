package dev.unrat.engine.game;

import dev.unrat.engine.android.DexDigest;
import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.Le;
import dev.unrat.engine.bytecode.BytecodePrinter;
import dev.unrat.engine.bytecode.CodeText;
import dev.unrat.engine.decompiler.SourceDecompiler;
import dev.unrat.engine.decompiler.SourceDecompiler.Token;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.FieldInfo;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Text;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads the names that Unity stores next to a game whose C# code was compiled to machine code: classes, functions,
 * fields and all texts. The instructions themselves are in another file and cannot be turned back into C#.
 */
public final class Il2Cpp {
    public static final int MAGIC = 0xFAB11BAF;

    private final byte[] b;
    public final int version;
    /** False when only loose names could be read, because the layout is newer than what is known here. */
    public final boolean structured;
    public final List<Text> texts = new ArrayList<>();
    public final List<ClassInfo> classes = new ArrayList<>();
    /** Types of Unity and .NET that were left out. */
    public int libraryTypes;
    public int libraryAssemblies;
    public final List<String> assemblies = new ArrayList<>();
    /** Functions of .NET that Unity would have removed if nothing in the game could reach them. */
    public final Set<String> kept = new HashSet<>();
    private final Map<String, Integer> rows = new HashMap<>();
    private final Map<Integer, String> names = new HashMap<>();
    /** Since version 38 every section also says how many records it has, and row numbers take only as much space as needed. */
    private final boolean counted;
    private int typeSize;
    private int methodSize;
    private int fieldSize;
    private int parameterSize;

    public Il2Cpp(byte[] data, String id) throws ArchiveException {
        b = data;
        if (data.length < 256 || Le.i32(data, 0) != MAGIC) throw new ArchiveException("The list of the game's classes is encrypted or damaged");
        version = Le.i32(data, 4);
        counted = version >= 38 && Le.i32(data, 8) == 8 + 31 * 12;
        boolean ok = false;
        if (version >= 24) {
            try {
                texts();
                typeSize = size(160, 80, 112, -4, 2);
                methodSize = size(48, 28, 60, -12, 6);
                fieldSize = size(96, 8, 20, -4, 4);
                parameterSize = size(88, 12, 16, 4, 8);
                if (typeSize > 0 && methodSize > 0 && fieldSize > 0) {
                    types(id);
                    ok = true;
                }
            } catch (IndexOutOfBoundsException ex) {
                classes.clear();
                rows.clear();
            }
        }
        structured = ok;
    }

    private int start(int header) {
        return Le.i32(b, counted ? 8 + (header - 8) / 8 * 12 : header);
    }

    private int length(int header) {
        return Le.i32(b, (counted ? 8 + (header - 8) / 8 * 12 : header) + 4);
    }

    /** How long a record of a section is, for versions that say so. */
    private int record(int header) {
        int count = Le.i32(b, 8 + (header - 8) / 8 * 12 + 8);
        return count <= 0 || length(header) % count != 0 ? 0 : length(header) / count;
    }

    private int number(int at, int width) {
        return switch (width) {
            case 1 -> b[at] == -1 ? -1 : b[at] & 0xFF;
            case 2 -> Le.u16(b, at) == 0xFFFF ? -1 : Le.u16(b, at);
            default -> Le.i32(b, at);
        };
    }

    /** Record sizes differ between versions. Every record has a number of its own kind at a known place, which tells them apart. */
    private int size(int header, int from, int to, int token, int kind) {
        int start = start(header);
        int length = length(header);
        for (int size = counted ? record(header) : from; size <= to && size > 0; size += counted ? to : 4) {
            if (length <= 0 || length % size != 0) continue;
            int count = length / size;
            boolean fits = true;
            for (int i = 0; i < 64 && fits; i++) {
                int row = (int) ((long) i * (count - 1) / 63);
                fits = Le.i32(b, start + row * size + (token < 0 ? size + token : token)) >>> 24 == kind;
            }
            if (fits) return size;
        }
        return 0;
    }

    private void texts() {
        int table = start(8);
        int data = start(16);
        // Newer versions only say where each text starts.
        boolean starts = version > 31 && length(8) >= 8;
        for (int i = 4; i < length(8) && starts; i += 4) starts = Le.i32(b, table + i) >= Le.i32(b, table + i - 4);
        int count = starts ? length(8) / 4 : length(8) / 8;
        for (int i = 0; i < count && texts.size() < 400_000; i++) {
            int n = starts ? (i + 1 < count ? Le.i32(b, table + i * 4 + 4) : counted ? Le.i32(b, 28) == count ? length(16) : 0 : length(16)) - Le.i32(b, table + i * 4) : Le.i32(b, table + i * 8);
            int at = data + Le.i32(b, starts ? table + i * 4 : table + i * 8 + 4);
            if (n <= 0 || at < 0 || at > b.length - n) continue;
            texts.add(new Text(new String(b, at, n, StandardCharsets.UTF_8), at, -1));
        }
    }

    private String name(int index) {
        int at = start(24) + index;
        int end = Math.min(b.length, start(24) + length(24));
        if (index < 0 || at >= end) return "";
        int n = at;
        while (n < end && b[n] != 0 && n - at < 1024) n++;
        return ArchiveReader.printable(new String(b, at, n - at, StandardCharsets.UTF_8));
    }

    private static final List<String> LIBRARY = List.of("mscorlib", "system", "netstandard", "unity.", "unityengine", "mono.", "newtonsoft.json", "microsoft.", "__generated",
            "oculus.", "meta.", "photon", "dotween", "bouncycastle", "i18n", "windowsbase", "steamworks", "facepunch.steamworks", "openxr", "sharpziplib", "icsharpcode");

    static boolean library(String assembly) {
        String s = assembly.toLowerCase(Locale.ROOT);
        return LIBRARY.stream().anyMatch(s::startsWith);
    }

    private void types(String id) {
        int types = length(160) / typeSize;
        int start = start(160);
        int nested = counted ? record(128) : 4;
        Map<Integer, Integer> outer = new HashMap<>();
        for (int t = 0; t < types; t++) {
            int row = start + t * typeSize;
            int first = Le.i32(b, row + typeSize - 40);
            int count = Le.u16(b, row + typeSize - 16);
            for (int i = 0; i < count && first >= 0; i++) outer.put(number(start(128) + (first + i) * nested, nested), t);
        }
        boolean[] skip = new boolean[types];
        images(types, skip);
        Set<String> used = new HashSet<>();
        for (int t = 0; t < types; t++) {
            String full = type(t, outer, 0);
            if (skip[t]) {
                libraryTypes++;
                if (full.equals("System/Diagnostics/Process")) keep(t, "Start", "System.Diagnostics.Process.Start");
                continue;
            }
            String unique = full;
            for (int n = 2; !used.add(unique); n++) unique = full + "#" + n;
            classes.add(read(t, id, unique, outer.containsKey(t) ? type(outer.get(t), outer, 0) : null));
        }
    }

    private void keep(int type, String method, String shown) {
        int row = start(160) + type * typeSize;
        int first = Le.i32(b, row + typeSize - 52);
        for (int i = 0; i < Le.u16(b, row + typeSize - 24); i++) if (name(Le.i32(b, start(48) + (first + i) * methodSize)).equals(method)) kept.add(shown);
    }

    /** Marks the types of assemblies that come with Unity or .NET. */
    private void images(int types, boolean[] skip) {
        for (int header : new int[] {168, 176}) {
            for (int size : counted ? new int[] {record(header)} : new int[] {40, 32}) {
                int wide = counted ? (size - 32) / 2 : 4;
                if (size < 32) continue;
                int length = length(header);
                if (length <= 0 || length % size != 0) continue;
                int next = 0;
                boolean fits = true;
                for (int i = 0; i < length / size && fits; i++) {
                    int row = start(header) + i * size;
                    fits = number(row + 8, wide) == next && Le.i32(b, row + 8 + wide) >= 0;
                    next += Le.i32(b, row + 8 + wide);
                }
                if (!fits || next != types) continue;
                for (int i = 0; i < length / size; i++) {
                    int row = start(header) + i * size;
                    String name = name(Le.i32(b, row));
                    if (!library(name)) {
                        assemblies.add(name);
                        continue;
                    }
                    libraryAssemblies++;
                    for (int t = 0; t < Le.i32(b, row + 8 + wide); t++) skip[number(row + 8, wide) + t] = true;
                }
                // Someone who hides code under a library's name should not get away with it when nothing else is left.
                if (assemblies.isEmpty()) {
                    java.util.Arrays.fill(skip, false);
                    libraryAssemblies = 0;
                }
                return;
            }
        }
    }

    private String type(int t, Map<Integer, Integer> outer, int depth) {
        String known = names.get(t);
        if (known != null) return known;
        int row = start(160) + t * typeSize;
        String own = name(Le.i32(b, row)).replace('/', '_').replace('.', '_').replaceAll("`\\d+$", "");
        String space = name(Le.i32(b, row + 4));
        Integer parent = outer.get(t);
        String full = parent != null && depth < 16 ? type(parent, outer, depth + 1) + "$" + own : space.isEmpty() ? own : space.replace('/', '_').replace('.', '/') + "/" + own;
        names.put(t, full);
        return full;
    }

    private ClassInfo read(int t, String id, String name, String outer) {
        int row = start(160) + t * typeSize;
        ClassInfo c = new ClassInfo(id + "!/" + name + ".class", id);
        c.name = name;
        c.language = "il2cpp";
        c.outer = outer;
        int flags = Le.i32(b, row + typeSize - 60);
        c.access = ((flags & 7) == 1 || (flags & 7) == 2 ? 1 : 0) | ((flags & 0x20) != 0 ? 0x200 : 0) | ((flags & 0x80) != 0 ? 0x400 : 0);
        int fieldStart = Le.i32(b, row + typeSize - 56);
        for (int i = 0; i < Le.u16(b, row + typeSize - 20); i++) c.fields.add(new FieldInfo(name(Le.i32(b, start(96) + (fieldStart + i) * fieldSize)), "", 0));
        int methodStart = Le.i32(b, row + typeSize - 52);
        for (int i = 0; i < Le.u16(b, row + typeSize - 24); i++) {
            int m = start(48) + (methodStart + i) * methodSize;
            int a = Le.u16(b, m + methodSize - 8);
            int count = Le.u16(b, m + methodSize - 2);
            StringBuilder desc = new StringBuilder("(");
            // Older versions keep other numbers between the parameters and the end of the record.
            int first = counted ? firstParameter(m) : Le.i32(b, methodSize > 36 ? m + 12 : m + methodSize - 20);
            for (int p = 0; p < count; p++) {
                String n = parameterSize == 0 || first < 0 ? "" : name(Le.i32(b, start(88) + (first + p) * parameterSize));
                desc.append(p == 0 ? "" : ", ").append(n.isEmpty() ? "arg" + p : n);
            }
            c.methods.add(new MethodInfo(name(Le.i32(b, m)), desc.append(")").toString(), ((a & 7) == 6 ? 1 : (a & 7) == 1 ? 2 : 0) | ((a & 0x10) != 0 ? 8 : 0)));
        }
        c.structure = c.sha256 = DexDigest.sha(c.name + c.methods.stream().map(m -> m.name + m.desc).toList() + c.fields);
        rows.put(c.id, t);
        return c;
    }

    private int firstParameter(int method) {
        int type = parameterSize - 8;
        int owner = (record(168) - 32) / 2;
        int generic = typeSize - 68 - 3 * type;
        return number(method + 8 + owner + type, methodSize - 20 - owner - type - generic);
    }

    /** An outline of a class. What its functions do is in machine code. */
    public static CodeText outline(ClassInfo c, List<ClassInfo> inside) {
        return new CodeText() {
            @Override
            public SourceDecompiler.Source source() {
                StringBuilder out = new StringBuilder("// Outline from the names that Unity stores with the game. The code itself was compiled to machine code,\n"
                        + "// so what these functions do cannot be shown.\n");
                List<Token> tokens = new ArrayList<>();
                write(out, tokens, c, 0);
                return new SourceDecompiler.Source(c.id, out.toString(), tokens, null, null);
            }

            private void write(StringBuilder out, List<Token> tokens, ClassInfo c, int depth) {
                String pad = "    ".repeat(depth);
                out.append('\n').append(pad).append((c.access & 1) != 0 ? "public " : "").append((c.access & 0x200) != 0 ? "interface " : "class ");
                token(out, tokens, c.name.substring(Math.max(c.name.lastIndexOf('/'), c.name.lastIndexOf('$')) + 1), "c", c.name, null, null);
                out.append('\n').append(pad).append("{\n");
                for (FieldInfo f : c.fields) {
                    out.append(pad).append("    field ");
                    token(out, tokens, f.name(), "f", c.name, f.name(), f.desc());
                    out.append(";\n");
                }
                for (MethodInfo m : c.methods) {
                    out.append(pad).append("    ").append((m.access & 1) != 0 ? "public " : "").append((m.access & 8) != 0 ? "static " : "").append("function ");
                    token(out, tokens, m.name, "m", c.name, m.name, m.desc);
                    out.append(m.desc).append(";\n");
                }
                if (depth < 8) for (ClassInfo i : inside) if (c.name.equals(i.outer)) write(out, tokens, i, depth + 1);
                out.append(pad).append("}\n");
            }

            private static void token(StringBuilder out, List<Token> tokens, String text, String type, String owner, String name, String desc) {
                tokens.add(new Token(out.length(), text.length(), type, true, owner, name, desc));
                out.append(text);
            }

            @Override
            public BytecodePrinter.Listing listing() {
                return new BytecodePrinter.Listing("// The instructions of this class are part of the game's machine code and are not stored under its name.\n", List.of());
            }
        };
    }
}
