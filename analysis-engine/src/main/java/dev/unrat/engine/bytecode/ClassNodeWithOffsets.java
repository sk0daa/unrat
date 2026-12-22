package dev.unrat.engine.bytecode;

import java.util.HashMap;
import java.util.Map;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

/** Fills a ClassNode while remembering the bytecode offset of the n-th instruction of each method. */
final class ClassNodeWithOffsets extends ClassVisitor {
    private final ClassNode node;
    private final ClassScanner.OffsetReader reader;
    private final Map<MethodNode, Map<Integer, Integer>> offsets;

    ClassNodeWithOffsets(ClassNode node, ClassScanner.OffsetReader reader, Map<MethodNode, Map<Integer, Integer>> offsets) {
        super(ClassScanner.API, node);
        this.node = node;
        this.reader = reader;
        this.offsets = offsets;
    }

    @Override
    public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        MethodVisitor inner = super.visitMethod(access, name, descriptor, signature, exceptions);
        Map<Integer, Integer> map = new HashMap<>();
        offsets.put(node.methods.get(node.methods.size() - 1), map);
        return new MethodVisitor(ClassScanner.API, inner) {
            private void mark() {
                map.put(map.size(), reader.offset);
            }

            @Override
            public void visitInsn(int o) { mark(); super.visitInsn(o); }

            @Override
            public void visitIntInsn(int o, int v) { mark(); super.visitIntInsn(o, v); }

            @Override
            public void visitVarInsn(int o, int v) { mark(); super.visitVarInsn(o, v); }

            @Override
            public void visitTypeInsn(int o, String t) { mark(); super.visitTypeInsn(o, t); }

            @Override
            public void visitFieldInsn(int o, String w, String n, String d) { mark(); super.visitFieldInsn(o, w, n, d); }

            @Override
            public void visitMethodInsn(int o, String w, String n, String d, boolean i) { mark(); super.visitMethodInsn(o, w, n, d, i); }

            @Override
            public void visitInvokeDynamicInsn(String n, String d, Handle b, Object... a) { mark(); super.visitInvokeDynamicInsn(n, d, b, a); }

            @Override
            public void visitJumpInsn(int o, Label l) { mark(); super.visitJumpInsn(o, l); }

            @Override
            public void visitLdcInsn(Object v) { mark(); super.visitLdcInsn(v); }

            @Override
            public void visitIincInsn(int v, int i) { mark(); super.visitIincInsn(v, i); }

            @Override
            public void visitTableSwitchInsn(int a, int b, Label d, Label... l) { mark(); super.visitTableSwitchInsn(a, b, d, l); }

            @Override
            public void visitLookupSwitchInsn(Label d, int[] k, Label[] l) { mark(); super.visitLookupSwitchInsn(d, k, l); }

            @Override
            public void visitMultiANewArrayInsn(String d, int n) { mark(); super.visitMultiANewArrayInsn(d, n); }
        };
    }
}
