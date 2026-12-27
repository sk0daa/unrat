package dev.unrat.engine.android;

import com.googlecode.d2j.Method;
import com.googlecode.d2j.dex.ClassVisitorFactory;
import com.googlecode.d2j.dex.DexExceptionHandler;
import com.googlecode.d2j.dex.ExDex2Asm;
import com.googlecode.d2j.node.DexClassNode;
import com.googlecode.d2j.node.DexFileNode;
import com.googlecode.d2j.node.DexMethodNode;
import com.googlecode.d2j.reader.DexFileReader;
import dev.unrat.engine.archive.ArchiveException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

/** Turns the classes of a DEX file into Java class files. The result is data for the other parts and is never loaded. */
public final class DexCode {
    /** {@code problem} describes methods that could not be converted, or is null. {@code bytes} is null when nothing could be. */
    public record Converted(byte[] bytes, String problem) {}

    private static final class Converter extends ExDex2Asm {
        Converter(DexExceptionHandler handler) {
            super(handler);
        }

        /** How classes enclose each other, which is the same for every class of a file. */
        static final class Enclosing {
            private final Map<String, Clz> classes;

            Enclosing(DexFileNode file) {
                classes = collectClzInfo(file);
            }
        }

        void convert(DexFileNode file, DexClassNode c, ClassVisitorFactory out, Enclosing enclosing) {
            convertClass(file, c, out, enclosing.classes);
        }
    }

    private final DexFileNode file = new DexFileNode();
    private final Converter.Enclosing enclosing;

    public DexCode(byte[] dex) throws ArchiveException {
        try {
            // Keeps names as they are, and skips what is damaged instead of giving up.
            new DexFileReader(dex).accept(file, DexFileReader.IGNORE_READ_EXCEPTION | DexFileReader.DONT_SANITIZE_NAMES | DexFileReader.KEEP_ALL_METHODS);
            enclosing = new Converter.Enclosing(file);
        } catch (RuntimeException ex) {
            throw new ArchiveException("The Android code is damaged or in an unknown format (" + ex.getClass().getSimpleName() + ")");
        }
    }

    public List<DexClassNode> classes() {
        return file.clzs;
    }

    /** "a/b/C" for a class of this file. */
    public static String name(DexClassNode c) {
        String n = c.className;
        return n != null && n.length() > 2 && n.startsWith("L") && n.endsWith(";") ? n.substring(1, n.length() - 1) : "unnamed";
    }

    /** Stays the same for the same class, whatever file it is in. */
    public static String digest(DexClassNode c) {
        return DexDigest.of(c);
    }

    public Converted convert(DexClassNode c) {
        AtomicInteger bad = new AtomicInteger();
        String[] first = {null};
        ClassWriter[] out = {null};
        Converter converter = new Converter(new DexExceptionHandler() {
            @Override
            public void handleFileException(Exception e) {
                bad.incrementAndGet();
            }

            @Override
            public void handleMethodTranslateException(Method method, DexMethodNode node, MethodVisitor mv, Exception e) {
                if (bad.getAndIncrement() == 0) first[0] = method.getName();
                stub(mv);
            }
        });
        try {
            converter.convert(file, c, new ClassVisitorFactory() {
                @Override
                public ClassVisitor create(String name) {
                    return out[0] = new ClassWriter(ClassWriter.COMPUTE_MAXS);
                }
            }, enclosing);
            byte[] bytes = out[0] == null ? null : out[0].toByteArray();
            String problem = bad.get() == 0 ? null : bad + (bad.get() == 1 ? " method" : " methods") + " could not be read" + (first[0] == null ? "" : ", starting with " + first[0]);
            return new Converted(bytes, bytes == null ? "The class could not be converted" : problem);
        } catch (RuntimeException | StackOverflowError ex) {
            return new Converted(null, "The class could not be converted (" + ex.getClass().getSimpleName() + ")");
        }
    }

    /** A body for a method that could not be read, which says so in recovered source. */
    private static void stub(MethodVisitor mv) {
        mv.visitTypeInsn(Opcodes.NEW, "java/lang/UnsupportedOperationException");
        mv.visitInsn(Opcodes.DUP);
        mv.visitLdcInsn("UNRAT: this method could not be read");
        mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/UnsupportedOperationException", "<init>", "(Ljava/lang/String;)V", false);
        mv.visitInsn(Opcodes.ATHROW);
    }
}
