package dev.unrat.engine.bytecode;

import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.FieldInfo;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Text;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

/** Reads a class file as data. Nothing here defines, links or initialises the class. */
public final class ClassScanner {
    private ClassScanner() {}

    public static final int API = Opcodes.ASM9;

    /** ClassReader that exposes the bytecode offset of the instruction being visited. */
    static final class OffsetReader extends ClassReader {
        int offset = -1;

        OffsetReader(byte[] bytes) {
            super(bytes);
        }

        @Override
        protected void readBytecodeInstructionOffset(int bytecodeOffset) {
            offset = bytecodeOffset;
        }
    }

    public static ClassInfo scan(String id, String archive, byte[] bytes) {
        ClassInfo info = new ClassInfo(id, archive);
        info.size = bytes.length;
        info.sha256 = hex(sha().digest(bytes));
        try {
            OffsetReader reader = new OffsetReader(bytes);
            info.major = major(bytes);
            info.name = reader.getClassName();
            reader.accept(new Collector(info, reader), ClassReader.SKIP_FRAMES);
        } catch (RuntimeException | StackOverflowError ex) {
            ClassInfo fallback = new ClassInfo(id, archive);
            fallback.size = info.size;
            fallback.sha256 = info.sha256;
            fallback.structure = info.sha256;
            fallback.error = "ASM could not parse this class (" + ex.getClass().getSimpleName() + ")";
            ConstantPool.recover(fallback, bytes);
            return fallback;
        }
        return info;
    }

    static int major(byte[] b) {
        return b.length >= 8 ? (b[6] & 0xFF) << 8 | b[7] & 0xFF : 0;
    }

    static MessageDigest sha() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] digest) {
        return HexFormat.of().formatHex(digest);
    }

    private static final class Collector extends ClassVisitor {
        private final ClassInfo info;
        private final OffsetReader reader;
        private final List<String> members = new ArrayList<>();

        Collector(ClassInfo info, OffsetReader reader) {
            super(API);
            this.info = info;
            this.reader = reader;
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
            info.name = name;
            info.access = access;
            info.superName = superName;
            info.interfaces = interfaces == null ? List.of() : List.of(interfaces);
            if (superName != null) info.references.add(superName);
            info.references.addAll(info.interfaces);
        }

        @Override
        public void visitSource(String source, String debug) {
            info.sourceFile = source;
        }

        @Override
        public void visitOuterClass(String owner, String name, String descriptor) {
            info.outer = owner;
        }

        @Override
        public void visitInnerClass(String name, String outerName, String innerName, int access) {
            if (name.equals(info.name)) {
                info.outer = outerName != null ? outerName : info.outer;
                // The InnerClasses attribute carries the real static/private flags.
                info.access |= access & (Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE | Opcodes.ACC_PROTECTED);
            }
        }

        @Override
        public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
            info.annotations.add(descriptor);
            reference(Type.getType(descriptor));
            return new AnnotationStrings(null);
        }

        @Override
        public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
            info.fields.add(new FieldInfo(name, descriptor, access));
            reference(Type.getType(descriptor));
            members.add("F" + access + name + descriptor + value);
            if (value instanceof String s && !s.isEmpty()) {
                pseudo("(field constants)").strings.add(new Text(s, -1, -1));
            }
            return null;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
            MethodInfo method = new MethodInfo(name, descriptor, access);
            info.methods.add(method);
            for (Type t : Type.getArgumentTypes(descriptor)) reference(t);
            reference(Type.getReturnType(descriptor));
            if (exceptions != null) Collections.addAll(info.references, exceptions);
            return new Code(method);
        }

        @Override
        public void visitEnd() {
            Collections.sort(members);
            MessageDigest digest = sha();
            put(digest, info.name + info.superName + info.interfaces + info.access);
            for (String m : members) put(digest, m);
            info.structure = hex(digest.digest());
            info.references.remove(info.name);
        }

        private MethodInfo pseudo(String name) {
            for (MethodInfo m : info.methods) if (m.synthesized && m.name.equals(name)) return m;
            MethodInfo m = new MethodInfo(name, "", 0);
            m.synthesized = true;
            info.methods.add(m);
            return m;
        }

        private void reference(Type type) {
            while (type.getSort() == Type.ARRAY) type = type.getElementType();
            if (type.getSort() == Type.OBJECT) info.references.add(type.getInternalName());
        }

        private static void put(MessageDigest digest, String s) {
            digest.update(s.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) 0);
        }

        /** Collects string constants from annotations, such as mixin targets. */
        private final class AnnotationStrings extends AnnotationVisitor {
            private final MethodInfo target;

            AnnotationStrings(MethodInfo target) {
                super(API);
                this.target = target;
            }

            @Override
            public void visit(String name, Object value) {
                if (value instanceof String s && !s.isEmpty()) {
                    (target != null ? target : pseudo("(annotations)")).strings.add(new Text(s, -1, -1));
                } else if (value instanceof Type t) {
                    reference(t);
                }
            }

            @Override
            public AnnotationVisitor visitArray(String name) {
                return this;
            }

            @Override
            public AnnotationVisitor visitAnnotation(String name, String descriptor) {
                return this;
            }
        }

        private final class Code extends MethodVisitor {
            private final MethodInfo method;
            private final MessageDigest digest = sha();
            private int line = -1;

            Code(MethodInfo method) {
                super(API);
                this.method = method;
                put(digest, method.access + method.name + method.desc);
            }

            private void op(int opcode, String operands) {
                method.instructions++;
                put(digest, opcode + operands);
            }

            @Override
            public AnnotationVisitor visitAnnotation(String descriptor, boolean visible) {
                reference(Type.getType(descriptor));
                return new AnnotationStrings(method);
            }

            @Override
            public void visitLineNumber(int number, Label start) {
                line = number;
                if (method.firstLine < 0) method.firstLine = number;
            }

            @Override
            public void visitInsn(int opcode) {
                op(opcode, "");
            }

            @Override
            public void visitIntInsn(int opcode, int operand) {
                op(opcode, " " + operand);
            }

            @Override
            public void visitVarInsn(int opcode, int index) {
                op(opcode, " " + index);
            }

            @Override
            public void visitIincInsn(int index, int increment) {
                op(Opcodes.IINC, index + "+" + increment);
            }

            @Override
            public void visitTypeInsn(int opcode, String type) {
                op(opcode, type);
                reference(Type.getObjectType(type));
            }

            @Override
            public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
                op(opcode, owner + name + descriptor);
                reference(Type.getObjectType(owner));
                method.fieldRefs.add(new Call(owner, name.intern(), descriptor.intern(), reader.offset, line, false));
            }

            @Override
            public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
                op(opcode, owner + name + descriptor);
                call(owner, name, descriptor, false);
            }

            private void call(String owner, String name, String descriptor, boolean handle) {
                reference(Type.getObjectType(owner));
                method.calls.add(new Call(owner.intern(), name.intern(), descriptor.intern(), reader.offset, line, handle));
            }

            @Override
            public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrap, Object... args) {
                StringBuilder operands = new StringBuilder(name).append(descriptor).append(bootstrap);
                for (Object a : args) {
                    operands.append(a);
                    constant(a);
                }
                op(Opcodes.INVOKEDYNAMIC, operands.toString());
                // A bootstrap method inside the archive is itself invoked, a common string-hiding trick.
                if (!bootstrap.getOwner().startsWith("java/")) {
                    call(bootstrap.getOwner(), bootstrap.getName(), bootstrap.getDesc(), true);
                }
            }

            @Override
            public void visitLdcInsn(Object value) {
                op(Opcodes.LDC, value.getClass().getSimpleName() + value);
                constant(value);
            }

            private void constant(Object value) {
                switch (value) {
                    case String s -> {
                        if (!s.isEmpty()) method.strings.add(new Text(s, reader.offset, line));
                    }
                    case Type t when t.getSort() != Type.METHOD -> reference(t);
                    case Handle h -> {
                        if (h.getTag() >= Opcodes.H_INVOKEVIRTUAL) call(h.getOwner(), h.getName(), h.getDesc(), true);
                    }
                    case ConstantDynamic c -> {
                        for (int i = 0; i < c.getBootstrapMethodArgumentCount(); i++) constant(c.getBootstrapMethodArgument(i));
                    }
                    default -> {}
                }
            }

            @Override
            public void visitJumpInsn(int opcode, Label l) {
                op(opcode, "");
            }

            @Override
            public void visitTableSwitchInsn(int min, int max, Label dflt, Label... ls) {
                op(Opcodes.TABLESWITCH, min + ".." + max);
            }

            @Override
            public void visitLookupSwitchInsn(Label dflt, int[] keys, Label[] ls) {
                op(Opcodes.LOOKUPSWITCH, java.util.Arrays.toString(keys));
            }

            @Override
            public void visitMultiANewArrayInsn(String descriptor, int dimensions) {
                op(Opcodes.MULTIANEWARRAY, descriptor + dimensions);
                reference(Type.getType(descriptor));
            }

            @Override
            public void visitTryCatchBlock(Label start, Label end, Label handler, String type) {
                put(digest, "try" + type);
                if (type != null) reference(Type.getObjectType(type));
            }

            @Override
            public void visitEnd() {
                members.add("M" + hex(digest.digest()));
            }
        }
    }
}
