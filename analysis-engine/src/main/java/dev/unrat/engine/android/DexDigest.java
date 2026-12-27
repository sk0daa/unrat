package dev.unrat.engine.android;

import com.googlecode.d2j.CallSite;
import com.googlecode.d2j.DexLabel;
import com.googlecode.d2j.Field;
import com.googlecode.d2j.Method;
import com.googlecode.d2j.MethodHandle;
import com.googlecode.d2j.Proto;
import com.googlecode.d2j.node.DexClassNode;
import com.googlecode.d2j.node.DexFieldNode;
import com.googlecode.d2j.node.DexMethodNode;
import com.googlecode.d2j.reader.Op;
import com.googlecode.d2j.visitors.DexCodeVisitor;
import com.googlecode.d2j.visitors.DexDebugVisitor;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.Map;

/**
 * Identifies an Android class by its own instructions. The Java form made from them is not suited for that, because
 * the order of some of its instructions changes from one conversion to the next.
 */
public final class DexDigest extends DexCodeVisitor {
    private final StringBuilder out = new StringBuilder();
    private final Map<DexLabel, Integer> labels = new IdentityHashMap<>();

    static String of(DexClassNode c) {
        DexDigest d = new DexDigest();
        d.add(c.access, c.superClass, Arrays.toString(c.interfaceNames));
        if (c.fields != null) for (DexFieldNode f : c.fields) d.add(f.access, f.field, value(f.cst));
        if (c.methods != null) for (DexMethodNode m : c.methods) {
            d.add(m.access, m.method);
            d.labels.clear();
            if (m.codeNode != null) m.codeNode.accept(d);
        }
        return sha(d.out.toString());
    }

    public static String sha(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private void add(Object... parts) {
        for (Object p : parts) out.append(p).append(' ');
        out.append('\n');
    }

    private static String value(Object o) {
        return switch (o) {
            case byte[] a -> Arrays.toString(a);
            case short[] a -> Arrays.toString(a);
            case int[] a -> Arrays.toString(a);
            case long[] a -> Arrays.toString(a);
            case float[] a -> Arrays.toString(a);
            case double[] a -> Arrays.toString(a);
            case Object[] a -> Arrays.stream(a).map(DexDigest::value).toList().toString();
            case Proto p -> p.getDesc();
            case MethodHandle h -> h.getType() + " " + h.getField() + " " + h.getMethod();
            case null, default -> o instanceof String s ? "\"" + s + "\"" : String.valueOf(o);
        };
    }

    private int label(DexLabel l) {
        return labels.computeIfAbsent(l, k -> labels.size());
    }

    private String all(DexLabel[] l) {
        return Arrays.toString(Arrays.stream(l).mapToInt(this::label).toArray());
    }

    @Override
    public void visitRegister(int total) {
        add(total);
    }

    @Override
    public void visitStmt0R(Op op) {
        add(op);
    }

    @Override
    public void visitStmt1R(Op op, int a) {
        add(op, a);
    }

    @Override
    public void visitStmt2R(Op op, int a, int b) {
        add(op, a, b);
    }

    @Override
    public void visitStmt3R(Op op, int a, int b, int c) {
        add(op, a, b, c);
    }

    @Override
    public void visitStmt2R1N(Op op, int a, int b, int n) {
        add(op, a, b, n);
    }

    @Override
    public void visitTypeStmt(Op op, int a, int b, String type) {
        add(op, a, b, type);
    }

    @Override
    public void visitConstStmt(Op op, int a, Object value) {
        add(op, a, value(value));
    }

    @Override
    public void visitFillArrayDataStmt(Op op, int a, Object array) {
        add(op, a, value(array));
    }

    @Override
    public void visitFieldStmt(Op op, int a, int b, Field f) {
        add(op, a, b, f);
    }

    @Override
    public void visitFilledNewArrayStmt(Op op, int[] args, String type) {
        add(op, Arrays.toString(args), type);
    }

    @Override
    public void visitJumpStmt(Op op, int a, int b, DexLabel to) {
        add(op, a, b, label(to));
    }

    @Override
    public void visitLabel(DexLabel l) {
        add("label", label(l));
    }

    @Override
    public void visitPackedSwitchStmt(Op op, int a, int first, DexLabel[] to) {
        add(op, a, first, all(to));
    }

    @Override
    public void visitSparseSwitchStmt(Op op, int a, int[] cases, DexLabel[] to) {
        add(op, a, Arrays.toString(cases), all(to));
    }

    @Override
    public void visitMethodStmt(Op op, int[] args, Method m) {
        add(op, Arrays.toString(args), m);
    }

    @Override
    public void visitMethodStmt(Op op, int[] args, CallSite site) {
        add(op, Arrays.toString(args), site.getMethodName(), site.getMethodProto().getDesc(), value(site.getBootstrapMethodHandler()), value(site.getExtraArguments()));
    }

    @Override
    public void visitMethodStmt(Op op, int[] args, Method m, Proto proto) {
        add(op, Arrays.toString(args), m, proto.getDesc());
    }

    @Override
    public void visitTryCatch(DexLabel from, DexLabel to, DexLabel[] handlers, String[] types) {
        add("try", label(from), label(to), all(handlers), Arrays.toString(types));
    }

    @Override
    public DexDebugVisitor visitDebug() {
        return null;
    }
}
