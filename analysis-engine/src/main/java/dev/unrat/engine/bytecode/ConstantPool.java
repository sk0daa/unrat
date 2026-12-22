package dev.unrat.engine.bytecode;

import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Status;
import dev.unrat.engine.models.ClassInfo.Text;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;

/**
 * Last-resort reader for classes ASM rejects. It recovers strings and references straight from the
 * constant pool, so a deliberately broken class still yields evidence.
 */
public final class ConstantPool {
    private ConstantPool() {}

    static void recover(ClassInfo info, byte[] bytes) {
        String fallbackName = info.id.substring(info.id.lastIndexOf("!/") < 0 ? 0 : info.id.lastIndexOf("!/") + 2)
                .replaceFirst("\\.class$", "");
        info.name = fallbackName;
        MethodInfo pool = new MethodInfo("(constant pool)", "", 0);
        pool.synthesized = true;
        try {
            Pool p = Pool.read(bytes);
            info.major = p.major;
            info.status = p.complete ? Status.PARTIAL : Status.FAILED;
            for (int i = 1; i < p.tags.length; i++) {
                switch (p.tags[i]) {
                    case 8 -> {
                        String s = p.utf(p.a[i]);
                        if (s != null && !s.isEmpty()) pool.strings.add(new Text(s, -1, -1));
                    }
                    case 7 -> {
                        String s = p.utf(p.a[i]);
                        if (s != null && !s.startsWith("[")) info.references.add(s);
                    }
                    case 10, 11 -> {
                        String owner = p.className(p.a[i]);
                        String name = p.nameOf(p.b[i], true);
                        String desc = p.nameOf(p.b[i], false);
                        if (owner != null && name != null) {
                            pool.calls.add(new Call(owner, name, desc == null ? "" : desc, -1, -1, false));
                        }
                    }
                    default -> {}
                }
            }
            if (p.thisName != null) info.name = p.thisName;
            info.superName = p.superName;
            info.access = p.access;
            info.references.remove(info.name);
        } catch (IOException | RuntimeException ex) {
            info.status = Status.FAILED;
        }
        if (!pool.strings.isEmpty() || !pool.calls.isEmpty()) info.methods.add(pool);
    }

    /** Raw constant pool. Entries that cannot be read end the walk with {@code complete=false}. */
    static final class Pool {
        int major;
        int access;
        String thisName;
        String superName;
        boolean complete;
        int[] tags = new int[1];
        int[] a = new int[1];
        int[] b = new int[1];
        String[] text = new String[1];

        static Pool read(byte[] bytes) throws IOException {
            Pool p = new Pool();
            DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytes));
            if (in.readInt() != 0xCAFEBABE) throw new IOException("Not a class file");
            in.readUnsignedShort();
            p.major = in.readUnsignedShort();
            int n = in.readUnsignedShort();
            p.tags = new int[n];
            p.a = new int[n];
            p.b = new int[n];
            p.text = new String[n];
            try {
                for (int i = 1; i < n; i++) {
                    int tag = in.readUnsignedByte();
                    switch (tag) {
                        case 1 -> p.text[i] = in.readUTF();
                        case 3, 4 -> in.readInt();
                        case 5, 6 -> in.readLong();
                        case 7, 8, 16, 19, 20 -> p.a[i] = in.readUnsignedShort();
                        case 9, 10, 11, 12, 17, 18 -> {
                            p.a[i] = in.readUnsignedShort();
                            p.b[i] = in.readUnsignedShort();
                        }
                        case 15 -> {
                            p.a[i] = in.readUnsignedByte();
                            p.b[i] = in.readUnsignedShort();
                        }
                        default -> throw new IOException("Unknown constant tag " + tag);
                    }
                    p.tags[i] = tag;
                    if (tag == 5 || tag == 6) i++;
                }
                p.access = in.readUnsignedShort();
                p.thisName = p.className(in.readUnsignedShort());
                p.superName = p.className(in.readUnsignedShort());
                p.complete = true;
            } catch (IOException ex) {
                p.complete = false;
            }
            return p;
        }

        String utf(int i) {
            return i > 0 && i < text.length ? text[i] : null;
        }

        String className(int i) {
            return i > 0 && i < tags.length && tags[i] == 7 ? utf(a[i]) : null;
        }

        String nameOf(int i, boolean first) {
            return i > 0 && i < tags.length && tags[i] == 12 ? utf(first ? a[i] : b[i]) : null;
        }
    }
}
