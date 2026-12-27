package dev.unrat.engine.dotnet;

import java.util.ArrayList;
import java.util.List;

/** Reads the compact descriptions of types and parameters. */
final class Signature {
    /** {@code desc} follows the notation of Java class files, which the rest of the engine uses. {@code shown} is C#. */
    record Type(String desc, String shown) {
        String owner() {
            return desc.startsWith("L") ? desc.substring(1, desc.length() - 1) : desc.startsWith("[") ? "System/Array" : "System/Object";
        }

        boolean none() {
            return desc.equals("V");
        }
    }

    record Method(boolean instance, Type result, List<Type> parameters) {
        String desc() {
            StringBuilder b = new StringBuilder("(");
            for (Type t : parameters) b.append(t.desc);
            return b.append(')').append(result.desc).toString();
        }
    }

    private static final Type OBJECT = new Type("LSystem/Object;", "object");
    private final ClrFile file;
    private final byte[] b;
    private final int[] at = {0};
    private int depth;

    Signature(ClrFile file, byte[] blob) {
        this.file = file;
        b = blob;
    }

    static Type named(String name) {
        return new Type("L" + name + ";", name.substring(name.lastIndexOf('/') + 1).replace('$', '.'));
    }

    Type type() {
        if (++depth > 64) throw new IndexOutOfBoundsException();
        try {
            int kind = b[at[0]++] & 0xFF;
            return switch (kind) {
                case 0x01 -> new Type("V", "void");
                case 0x02 -> new Type("Z", "bool");
                case 0x03 -> new Type("C", "char");
                case 0x04 -> new Type("B", "sbyte");
                case 0x05 -> new Type("LSystem/Byte;", "byte");
                case 0x06 -> new Type("S", "short");
                case 0x07 -> new Type("LSystem/UInt16;", "ushort");
                case 0x08 -> new Type("I", "int");
                case 0x09 -> new Type("LSystem/UInt32;", "uint");
                case 0x0A -> new Type("J", "long");
                case 0x0B -> new Type("LSystem/UInt64;", "ulong");
                case 0x0C -> new Type("F", "float");
                case 0x0D -> new Type("D", "double");
                case 0x0E -> new Type("LSystem/String;", "string");
                case 0x0F -> {
                    Type t = type();
                    yield new Type("LSystem/IntPtr;", t.shown + "*");
                }
                case 0x10 -> {
                    Type t = type();
                    yield new Type(t.desc, "ref " + t.shown);
                }
                case 0x11, 0x12 -> named(file.type(coded()));
                case 0x13 -> new Type(OBJECT.desc, "T" + ClrFile.number(b, at));
                case 0x1E -> new Type(OBJECT.desc, "M" + ClrFile.number(b, at));
                case 0x14 -> {
                    Type t = type();
                    int rank = ClrFile.number(b, at);
                    for (int n = ClrFile.number(b, at); n > 0; n--) ClrFile.number(b, at);
                    for (int n = ClrFile.number(b, at); n > 0; n--) ClrFile.number(b, at);
                    yield new Type("[" + t.desc, t.shown + "[" + ",".repeat(Math.max(0, Math.min(rank, 32) - 1)) + "]");
                }
                case 0x15 -> {
                    Type t = type();
                    int n = ClrFile.number(b, at);
                    List<String> args = new ArrayList<>();
                    for (int i = 0; i < n; i++) args.add(type().shown);
                    yield new Type(t.desc, t.shown + "<" + String.join(", ", args) + ">");
                }
                case 0x16 -> new Type("LSystem/TypedReference;", "TypedReference");
                case 0x18 -> new Type("LSystem/IntPtr;", "IntPtr");
                case 0x19 -> new Type("LSystem/UIntPtr;", "UIntPtr");
                case 0x1B -> {
                    method();
                    yield new Type("LSystem/IntPtr;", "delegate*");
                }
                case 0x1C -> OBJECT;
                case 0x1D -> {
                    Type t = type();
                    yield new Type("[" + t.desc, t.shown + "[]");
                }
                case 0x1F, 0x20 -> {
                    coded();
                    yield type();
                }
                case 0x41, 0x45 -> type();
                default -> throw new IndexOutOfBoundsException();
            };
        } finally {
            depth--;
        }
    }

    private int coded() {
        int v = ClrFile.number(b, at);
        return new int[] {2, 1, 27, 0}[v & 3] << 24 | v >>> 2;
    }

    Method method() {
        int flags = b[at[0]++] & 0xFF;
        if ((flags & 0x10) != 0) ClrFile.number(b, at);
        int count = ClrFile.number(b, at);
        Type result = type();
        List<Type> parameters = new ArrayList<>();
        for (int i = 0; i < count; i++) parameters.add(type());
        return new Method((flags & 0x20) != 0, result, parameters);
    }

    Type field() {
        at[0]++;
        return type();
    }

    List<Type> locals() {
        List<Type> out = new ArrayList<>();
        if (b.length < 2) return out;
        at[0]++;
        for (int n = Math.min(ClrFile.number(b, at), 5000); n > 0; n--) out.add(type());
        return out;
    }

    List<String> arguments() {
        List<String> out = new ArrayList<>();
        at[0]++;
        for (int n = ClrFile.number(b, at); n > 0; n--) out.add(type().shown);
        return out;
    }
}
