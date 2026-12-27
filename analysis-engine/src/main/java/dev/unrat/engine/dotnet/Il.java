package dev.unrat.engine.dotnet;

import dev.unrat.engine.archive.Le;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** The instructions of .NET methods. */
final class Il {
    private Il() {}

    /** {@code value} is a number, a token, a branch target or an int[] of targets. */
    record Instruction(int offset, String name, Object value) {
        int number() {
            return value instanceof Number n ? n.intValue() : 0;
        }
    }

    record Handler(int kind, int from, int to, int start, int end, int type) {}

    record Body(List<Instruction> code, List<Handler> handlers, List<Signature.Type> locals, long place, int size) {}

    private static final String[] ONE = new String[256];
    private static final String[] TWO = new String[32];

    /** Suffix: b, w, i, l, f, d numbers of 1, 2, 4, 8 bytes and fractions; t token; s, r short and long branch; x switch. */
    static {
        fill(ONE, 0x00, "nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3 ldarg.s:b ldarga.s:b starg.s:b ldloc.s:b ldloca.s:b stloc.s:b"
                + " ldnull ldc.i4.m1 ldc.i4.0 ldc.i4.1 ldc.i4.2 ldc.i4.3 ldc.i4.4 ldc.i4.5 ldc.i4.6 ldc.i4.7 ldc.i4.8 ldc.i4.s:c ldc.i4:i ldc.i8:l ldc.r4:f ldc.r8:d - dup pop jmp:t call:t calli:t ret"
                + " br.s:s brfalse.s:s brtrue.s:s beq.s:s bge.s:s bgt.s:s ble.s:s blt.s:s bne.un.s:s bge.un.s:s bgt.un.s:s ble.un.s:s blt.un.s:s"
                + " br:r brfalse:r brtrue:r beq:r bge:r bgt:r ble:r blt:r bne.un:r bge.un:r bgt.un:r ble.un:r blt.un:r switch:x"
                + " ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8"
                + " add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 conv.r8 conv.u4 conv.u8"
                + " callvirt:t cpobj:t ldobj:t ldstr:t newobj:t castclass:t isinst:t conv.r.un - - unbox:t throw ldfld:t ldflda:t stfld:t ldsfld:t ldsflda:t stsfld:t stobj:t"
                + " conv.ovf.i1.un conv.ovf.i2.un conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un conv.ovf.u.un"
                + " box:t newarr:t ldlen ldelema:t ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref"
                + " stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 stelem.r8 stelem.ref ldelem:t stelem:t unbox.any:t");
        fill(ONE, 0xB3, "conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8");
        fill(ONE, 0xC2, "refanyval:t ckfinite - - mkrefany:t");
        fill(ONE, 0xD0, "ldtoken:t conv.u2 conv.u1 conv.i conv.ovf.i conv.ovf.u add.ovf add.ovf.un mul.ovf mul.ovf.un sub.ovf sub.ovf.un endfinally leave:r leave.s:s stind.i conv.u");
        fill(TWO, 0x00, "arglist ceq cgt cgt.un clt clt.un ldftn:t ldvirtftn:t - ldarg:w ldarga:w starg:w ldloc:w ldloca:w stloc:w localloc - endfilter unaligned.:b volatile. tail. initobj:t constrained.:t cpblk initblk no.:b rethrow - sizeof:t refanytype readonly.");
    }

    private static void fill(String[] table, int at, String names) {
        for (String n : names.split(" ")) table[at++] = n.equals("-") ? null : n;
    }

    /** True for a jump to one place. */
    static boolean jumps(String name) {
        return name.startsWith("br") && !name.equals("break") || name.startsWith("b") && (name.startsWith("beq") || name.startsWith("bge") || name.startsWith("bgt")
                || name.startsWith("ble") || name.startsWith("blt") || name.startsWith("bne")) || name.startsWith("leave");
    }

    /** True when the value names a type or member. */
    static boolean token(String name) {
        for (String[] table : new String[][] {ONE, TWO}) for (String s : table) if (s != null && s.endsWith(":t") && s.length() == name.length() + 2 && s.startsWith(name)) return true;
        return false;
    }

    /** Returns null for a method without code. Stops at the first instruction that does not exist. */
    static Body read(ClrFile file, int method) throws IOException {
        long rva = file.get(ClrFile.METHOD, method, 0) & 0xFFFFFFFFL;
        if (rva == 0 || (file.get(ClrFile.METHOD, method, 1) & 3) != 0) return null;
        byte[] h = file.read(rva, 12);
        int header;
        int size;
        List<Signature.Type> locals = List.of();
        boolean more = false;
        if ((h[0] & 3) == 2) {
            header = 1;
            size = (h[0] & 0xFF) >> 2;
        } else {
            if (h.length < 12) throw new IndexOutOfBoundsException();
            header = (h[1] >> 4 & 0xF) * 4;
            more = (h[0] & 8) != 0;
            size = Le.i32(h, 4);
            int token = Le.i32(h, 8);
            if (token >>> 24 == ClrFile.SIGNATURE) locals = new Signature(file, file.blob(file.get(ClrFile.SIGNATURE, token & 0xFFFFFF, 0))).locals();
        }
        if (size < 0 || size > (16 << 20)) throw new IndexOutOfBoundsException();
        byte[] all = file.read(rva, header + size + (more ? 1 << 16 : 0));
        List<Instruction> code = decode(all, header, Math.min(all.length, header + size));
        List<Handler> handlers = more ? handlers(all, header + size + 3 & ~3) : List.of();
        return new Body(code, handlers, locals, file.pe.place(rva) + header, size);
    }

    static List<Instruction> decode(byte[] b, int start, int end) {
        List<Instruction> out = new ArrayList<>();
        int at = start;
        while (at < end) {
            int offset = at - start;
            int op = b[at++] & 0xFF;
            String row = op == 0xFE && at < end ? (b[at] & 0xFF) < 32 ? TWO[b[at++] & 0xFF] : null : ONE[op];
            if (row == null) throw new IndexOutOfBoundsException();
            int colon = row.indexOf(':');
            String name = colon < 0 ? row : row.substring(0, colon);
            Object value = null;
            switch (colon < 0 ? ' ' : row.charAt(colon + 1)) {
                case 'b' -> value = b[at++] & 0xFF;
                case 'c' -> value = (int) b[at++];
                case 'w' -> {
                    value = Le.u16(b, at);
                    at += 2;
                }
                case 'i', 't' -> {
                    value = Le.i32(b, at);
                    at += 4;
                }
                case 'l' -> {
                    value = Le.i64(b, at);
                    at += 8;
                }
                case 'f' -> {
                    value = Float.intBitsToFloat(Le.i32(b, at));
                    at += 4;
                }
                case 'd' -> {
                    value = Double.longBitsToDouble(Le.i64(b, at));
                    at += 8;
                }
                case 's' -> {
                    int by = b[at++];
                    value = at - start + by;
                }
                case 'r' -> {
                    int by = Le.i32(b, at);
                    at += 4;
                    value = at - start + by;
                }
                case 'x' -> {
                    int n = Le.i32(b, at);
                    at += 4;
                    if (n < 0 || n > (end - at) / 4) throw new IndexOutOfBoundsException();
                    int[] targets = new int[n];
                    for (int i = 0; i < n; i++) targets[i] = at - start + n * 4 + Le.i32(b, at + i * 4);
                    at += n * 4;
                    value = targets;
                }
                default -> {}
            }
            out.add(new Instruction(offset, name, value));
        }
        return out;
    }

    private static List<Handler> handlers(byte[] b, int at) {
        List<Handler> out = new ArrayList<>();
        while (at + 4 <= b.length && out.size() < 4000) {
            int flags = b[at] & 0xFF;
            boolean fat = (flags & 0x40) != 0;
            int size = fat ? Le.i32(b, at) >>> 8 : b[at + 1] & 0xFF;
            for (int i = at + 4; i + (fat ? 24 : 12) <= Math.min(b.length, at + size); i += fat ? 24 : 12) {
                int kind = fat ? Le.i32(b, i) : Le.u16(b, i);
                int from = fat ? Le.i32(b, i + 4) : Le.u16(b, i + 2);
                int length = fat ? Le.i32(b, i + 8) : b[i + 4] & 0xFF;
                int start = fat ? Le.i32(b, i + 12) : Le.u16(b, i + 5);
                int body = fat ? Le.i32(b, i + 16) : b[i + 7] & 0xFF;
                out.add(new Handler(kind, from, from + length, start, start + body, Le.i32(b, i + (fat ? 20 : 8))));
            }
            if ((flags & 0x80) == 0 || size <= 0) break;
            at = at + size + 3 & ~3;
        }
        return out;
    }
}
