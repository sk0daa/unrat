package dev.unrat.engine.deobfuscation;

import java.lang.reflect.Array;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/**
 * Works out what a string decoder would return by reading its instructions as data.
 *
 * <p>The JVM never loads or runs a submitted class. This evaluator knows numbers, text and arrays,
 * plus the fixed list of side-effect-free library functions in {@link #library}. Anything else, such
 * as files, network, reflection or creating the archive's own objects, ends the attempt. Steps and
 * memory are limited.
 */
final class Evaluator implements Opcodes {
    /** The code does something this evaluator deliberately does not support. */
    static final class Unsupported extends Exception {
        Unsupported(String what) {
            super(what, null, false, false);
        }
    }

    /** Looks up classes of the archive. */
    interface Code {
        ClassNode type(String name);

        /** Methods, as {@code owner.name}, that assign a static field. */
        Set<String> writers(String field);
    }

    private record Site(String owner, String method) {}

    /** Text with gaps for values, as {@code StringConcatFactory} takes it. */
    record Concat(String recipe, Object[] constants) {}

    /** A method, constructor or field that a method handle stands for. The tag is one of the {@code H_} constants. */
    record Link(int tag, String owner, String name, String desc) {}

    /** What a decoding loop leaves behind, and where the program goes on. */
    record Decoded(String text, AbstractInsnNode after) {}

    /** Names of types, which are only ever passed on. */
    private record TypeName(Type type) {}

    private record Signature(String desc) {}

    private enum Marker { LOOKUP, LOADER, THREAD, THROWABLE, DECODER, URL_DECODER, MIME_DECODER }

    private static final class Fresh {
        final String type;

        Fresh(String type) {
            this.type = type;
        }
    }

    private static final int CALL_STEPS = 3_000_000;
    private static final int MAX_MEMORY = 8 << 20;
    private static final int MAX_DEPTH = 24;
    private static final Set<String> CIPHERS = Set.of("AES", "DES", "DESEDE", "BLOWFISH", "RC4", "ARCFOUR");
    private static final Set<String> THROWABLES = Set.of("java/lang/Throwable", "java/lang/Exception", "java/lang/RuntimeException", "java/lang/Error");

    private final Code code;
    private final Map<String, Object> statics = new HashMap<>();
    private final Set<String> started = new HashSet<>();
    private final Set<String> unfinished = new HashSet<>();
    private final ArrayDeque<Site> calls = new ArrayDeque<>();
    /** Instructions left for the class being cleaned, so that a hostile class cannot stall the clean-up. */
    private long remaining = 150_000_000;
    private int steps;
    private int memory;

    Evaluator(Code code) {
        this.code = code;
    }

    /** Value left by the straight-line code from {@code first} to {@code last}, found in the given method. */
    Object expression(String owner, String method, AbstractInsnNode first, AbstractInsnNode last) throws Unsupported {
        begin(owner, method);
        return guarded(first, last.getNext(), new Object[1]);
    }

    /** Follows a loop that decodes the text loaded at or just after {@code start}, which may use nothing but that text. */
    Decoded decode(String owner, String method, AbstractInsnNode start) throws Unsupported {
        begin(owner, method);
        steps = Math.min(steps, 600_000);
        try {
            if (run(start, null, new Object[1], true) instanceof Decoded d) return d;
        } catch (ArithmeticException | IndexOutOfBoundsException | ClassCastException | NullPointerException
                | NegativeArraySizeException | ArrayStoreException | IllegalArgumentException | GeneralSecurityException ex) {
            // Not a loop of that kind.
        }
        throw new Unsupported("loop");
    }

    /** What a bootstrap method of the archive links a call to: a {@link Concat} or a {@link Link}. */
    Object bootstrap(String callerClass, String callerMethod, InvokeDynamicInsnNode call) throws Unsupported {
        begin(callerClass, callerMethod);
        ClassNode c = code.type(call.bsm.getOwner());
        MethodNode m = c == null ? null : c.methods.stream().filter(x -> x.name.equals(call.bsm.getName()) && x.desc.equals(call.bsm.getDesc())).findFirst().orElse(null);
        if (m == null) throw new Unsupported("bootstrap");
        List<Object> args = new ArrayList<>(List.of(Marker.LOOKUP, call.name, new Signature(call.desc)));
        for (Object a : call.bsmArgs) {
            if (a instanceof Handle h) args.add(new Link(h.getTag(), h.getOwner(), h.getName(), h.getDesc()));
            else if (a instanceof Type t) args.add(t.getSort() == Type.METHOD ? new Signature(t.getDescriptor()) : new TypeName(t));
            else args.add(a);
        }
        if ((m.access & ACC_VARARGS) != 0) {
            int fixed = Type.getArgumentTypes(m.desc).length - 1;
            if (fixed < 3 || fixed > args.size()) throw new Unsupported("bootstrap");
            List<Object> rest = args.subList(fixed, args.size());
            Object[] packed = rest.toArray();
            rest.clear();
            args.add(packed);
        }
        Object result = invoke(c.name, m.name, m.desc, args.toArray());
        if (result instanceof Concat r && r.recipe != null || result instanceof Link) return result;
        throw new Unsupported("bootstrap");
    }

    private void begin(String owner, String method) throws Unsupported {
        if (remaining <= 0) throw new Unsupported("budget");
        steps = CALL_STEPS;
        memory = MAX_MEMORY;
        calls.clear();
        calls.push(new Site(owner, method));
    }

    private Object invoke(String owner, String name, String desc, Object[] args) throws Unsupported {
        ClassNode c = code.type(owner);
        MethodNode m = c == null ? null : c.methods.stream().filter(x -> x.name.equals(name) && x.desc.equals(desc)).findFirst().orElse(null);
        if (m == null || (m.access & ACC_STATIC) == 0 || m.instructions.size() == 0) throw new Unsupported("call to " + owner + "." + name);
        if (calls.size() > MAX_DEPTH) throw new Unsupported("depth");
        if (!name.equals("<clinit>")) initialise(owner);
        calls.push(new Site(owner, name));
        try {
            Object[] locals = new Object[Math.max(m.maxLocals, args.length * 2) + 1];
            int slot = 0;
            for (Object a : args) {
                locals[slot] = a;
                slot += a instanceof Long || a instanceof Double ? 2 : 1;
            }
            return guarded(m.instructions.getFirst(), null, locals);
        } finally {
            calls.pop();
        }
    }

    private Object guarded(AbstractInsnNode from, AbstractInsnNode end, Object[] locals) throws Unsupported {
        try {
            return run(from, end, locals, false);
        } catch (ArithmeticException | IndexOutOfBoundsException | ClassCastException | NullPointerException
                | NegativeArraySizeException | ArrayStoreException | IllegalArgumentException | GeneralSecurityException ex) {
            // The real program would have thrown here, or a value had an unexpected type.
            throw new Unsupported(ex.getClass().getSimpleName());
        }
    }

    private void initialise(String owner) {
        ClassNode c = code.type(owner);
        if (c == null || !started.add(owner)) return;
        for (FieldNode f : c.fields) if ((f.access & ACC_STATIC) != 0 && f.value != null) statics.put(owner + "." + f.name + f.desc, f.value);
        if (c.methods.stream().noneMatch(m -> m.name.equals("<clinit>"))) return;
        try {
            invoke(owner, "<clinit>", "()V", new Object[0]);
        } catch (Unsupported ex) {
            // Values assigned before this point stay usable. Others are unknown.
            unfinished.add(owner);
        }
    }

    private Object read(String owner, String name, String desc) throws Unsupported {
        initialise(owner);
        String key = owner + "." + name + desc;
        for (String w : code.writers(key)) {
            // Other code, such as the calling method, may have changed the field by the time this runs for real.
            if (!w.equals(owner + ".<clinit>") && calls.stream().limit(calls.size() - 1L).noneMatch(c -> w.equals(c.owner + "." + c.method))) throw new Unsupported("changing field");
        }
        if (statics.containsKey(key)) return statics.get(key);
        ClassNode c = code.type(owner);
        if (c == null || unfinished.contains(owner) || c.fields.stream().noneMatch(f -> f.name.equals(name) && f.desc.equals(desc))) throw new Unsupported("field " + key);
        return zero(Type.getType(desc));
    }

    private static Object zero(Type t) {
        return switch (t.getSort()) {
            case Type.LONG -> 0L;
            case Type.FLOAT -> 0f;
            case Type.DOUBLE -> 0d;
            case Type.OBJECT, Type.ARRAY -> null;
            default -> 0;
        };
    }

    private void take(long size) throws Unsupported {
        if (size < 0 || size > memory) throw new Unsupported("memory");
        memory -= (int) size;
    }

    /** Operand stack. A long or double is one element here, unlike in the JVM. */
    private static final class Stack extends ArrayList<Object> {
        void push(Object o) {
            add(o);
        }

        Object pop() {
            return remove(size() - 1);
        }

        int i() {
            return (Integer) pop();
        }

        long l() {
            return (Long) pop();
        }

        float f() {
            return (Float) pop();
        }

        double d() {
            return (Double) pop();
        }

        boolean wideTop() {
            Object o = get(size() - 1);
            return o instanceof Long || o instanceof Double;
        }
    }

    /** Runs to a return instruction, or up to {@code end} when that is given. */
    private Object run(AbstractInsnNode from, AbstractInsnNode end, Object[] locals, boolean loop) throws Unsupported, GeneralSecurityException {
        Stack s = new Stack();
        AbstractInsnNode at = from;
        int changes = 0;
        while (at != null && (end == null || at != end)) {
            int op = at.getOpcode();
            if (op < 0) {
                at = at.getNext();
                continue;
            }
            remaining--;
            if (--steps < 0) throw new Unsupported("steps");
            // A loop inside other code may not depend on that code or change anything in it.
            if (loop && (op >= ILOAD && op <= ALOAD || op >= ISTORE && op <= ASTORE || op == IINC || op >= IRETURN && op <= PUTFIELD || op == INVOKEDYNAMIC)) throw new Unsupported("not a loop");
            AbstractInsnNode next = at.getNext();
            switch (op) {
                case NOP -> {}
                case ACONST_NULL -> s.push(null);
                case ICONST_M1, ICONST_0, ICONST_1, ICONST_2, ICONST_3, ICONST_4, ICONST_5 -> s.push(op - ICONST_0);
                case LCONST_0, LCONST_1 -> s.push((long) (op - LCONST_0));
                case FCONST_0, FCONST_1, FCONST_2 -> s.push((float) (op - FCONST_0));
                case DCONST_0, DCONST_1 -> s.push((double) (op - DCONST_0));
                case BIPUSH, SIPUSH -> s.push(((IntInsnNode) at).operand);
                case LDC -> {
                    Object v = ((LdcInsnNode) at).cst;
                    if (v instanceof Type t && t.getSort() != Type.METHOD) v = new TypeName(t);
                    else if (!(v instanceof Number || v instanceof String)) throw new Unsupported("constant");
                    s.push(v);
                }
                case ILOAD, LLOAD, FLOAD, DLOAD, ALOAD -> s.push(locals[((VarInsnNode) at).var]);
                case ISTORE, LSTORE, FSTORE, DSTORE, ASTORE -> locals[((VarInsnNode) at).var] = s.pop();
                case IINC -> {
                    IincInsnNode i = (IincInsnNode) at;
                    locals[i.var] = (Integer) locals[i.var] + i.incr;
                }
                case IALOAD, LALOAD, FALOAD, DALOAD, AALOAD -> {
                    int i = s.i();
                    s.push(Array.get(s.pop(), i));
                }
                case BALOAD, SALOAD, CALOAD -> {
                    int i = s.i();
                    Object a = s.pop();
                    s.push(a instanceof char[] c ? (int) c[i] : a instanceof boolean[] b ? (b[i] ? 1 : 0) : Array.getInt(a, i));
                }
                case IASTORE, LASTORE, FASTORE, DASTORE, AASTORE -> {
                    Object v = s.pop();
                    int i = s.i();
                    Array.set(s.pop(), i, v);
                }
                case BASTORE, SASTORE, CASTORE -> {
                    int v = s.i();
                    int i = s.i();
                    Object a = s.pop();
                    if (a instanceof byte[] b) b[i] = (byte) v;
                    else if (a instanceof char[] c) c[i] = (char) v;
                    else if (a instanceof short[] h) h[i] = (short) v;
                    else ((boolean[]) a)[i] = (v & 1) != 0;
                }
                case POP -> s.pop();
                case POP2 -> {
                    if (!s.wideTop()) s.pop();
                    s.pop();
                }
                case DUP -> s.push(s.get(s.size() - 1));
                case DUP_X1 -> s.add(s.size() - 2, s.get(s.size() - 1));
                case DUP_X2 -> {
                    Object v = s.pop();
                    int below = s.wideTop() ? 1 : 2;
                    s.push(v);
                    s.add(s.size() - 1 - below, v);
                }
                case DUP2 -> {
                    if (s.wideTop()) s.push(s.get(s.size() - 1));
                    else s.addAll(new ArrayList<>(s.subList(s.size() - 2, s.size())));
                }
                case DUP2_X1, DUP2_X2 -> {
                    // The top one or two slots go below the next one or two.
                    boolean wide = s.wideTop();
                    List<Object> top = new ArrayList<>(s.subList(s.size() - (wide ? 1 : 2), s.size()));
                    for (int i = 0; i < top.size(); i++) s.pop();
                    int below = op == DUP2_X1 || s.wideTop() ? 1 : 2;
                    s.addAll(s.size() - below, top);
                    s.addAll(top);
                }
                case SWAP -> {
                    Object v = s.pop();
                    s.add(s.size() - 1, v);
                }
                case INEG -> s.push(-s.i());
                case LNEG -> s.push(-s.l());
                case FNEG -> s.push(-s.f());
                case DNEG -> s.push(-s.d());
                case I2L, I2F, I2D, L2I, L2F, L2D, F2I, F2L, F2D, D2I, D2L, D2F, I2B, I2C, I2S -> s.push(Numbers.convert(op, s.pop()));
                case IFEQ, IFNE, IFLT, IFGE, IFGT, IFLE -> {
                    if (Numbers.test(op, s.i(), 0)) next = ((JumpInsnNode) at).label;
                }
                case IF_ICMPEQ, IF_ICMPNE, IF_ICMPLT, IF_ICMPGE, IF_ICMPGT, IF_ICMPLE -> {
                    int b = s.i();
                    if (Numbers.test(op, s.i(), b)) next = ((JumpInsnNode) at).label;
                }
                case IFNULL -> {
                    if (s.pop() == null) next = ((JumpInsnNode) at).label;
                }
                case IFNONNULL -> {
                    if (s.pop() != null) next = ((JumpInsnNode) at).label;
                }
                case GOTO -> next = ((JumpInsnNode) at).label;
                case TABLESWITCH -> {
                    TableSwitchInsnNode t = (TableSwitchInsnNode) at;
                    int v = s.i();
                    next = v < t.min || v > t.max ? t.dflt : t.labels.get(v - t.min);
                }
                case LOOKUPSWITCH -> {
                    LookupSwitchInsnNode t = (LookupSwitchInsnNode) at;
                    int i = t.keys.indexOf(s.i());
                    next = i < 0 ? t.dflt : t.labels.get(i);
                }
                case IRETURN, LRETURN, FRETURN, DRETURN, ARETURN -> {
                    return s.pop();
                }
                case RETURN -> {
                    return null;
                }
                case GETSTATIC -> {
                    FieldInsnNode f = (FieldInsnNode) at;
                    s.push(f.owner.startsWith("java/") ? constant(f.owner, f.name) : read(f.owner, f.name, f.desc));
                }
                case PUTSTATIC -> {
                    FieldInsnNode f = (FieldInsnNode) at;
                    if (code.type(f.owner) == null) throw new Unsupported("field");
                    initialise(f.owner);
                    statics.put(f.owner + "." + f.name + f.desc, s.pop());
                }
                case NEW -> s.push(new Fresh(((TypeInsnNode) at).desc));
                case NEWARRAY -> {
                    int n = s.i();
                    int kind = ((IntInsnNode) at).operand;
                    take(8L * Math.max(n, 0));
                    s.push(switch (kind) {
                        case T_BOOLEAN -> new boolean[n];
                        case T_CHAR -> new char[n];
                        case T_FLOAT -> new float[n];
                        case T_DOUBLE -> new double[n];
                        case T_BYTE -> new byte[n];
                        case T_SHORT -> new short[n];
                        case T_INT -> new int[n];
                        default -> new long[n];
                    });
                }
                case ANEWARRAY -> {
                    int n = s.i();
                    take(8L * Math.max(n, 0));
                    s.push(new Object[n]);
                }
                case ARRAYLENGTH -> s.push(Array.getLength(s.pop()));
                case CHECKCAST -> {}
                case INSTANCEOF -> {
                    Object v = s.pop();
                    if (v != null && !((TypeInsnNode) at).desc.equals("java/lang/String")) throw new Unsupported("instanceof");
                    s.push(v instanceof String ? 1 : 0);
                }
                case INVOKESTATIC, INVOKEVIRTUAL, INVOKESPECIAL, INVOKEINTERFACE -> {
                    MethodInsnNode c = (MethodInsnNode) at;
                    Object[] a = arguments(s, c.desc);
                    Type result = Type.getReturnType(c.desc);
                    if (op == INVOKESTATIC && code.type(c.owner) != null) {
                        Object v = invoke(c.owner, c.name, c.desc, a);
                        if (result.getSort() != Type.VOID) s.push(v);
                    } else {
                        Object self = op == INVOKESTATIC ? null : s.pop();
                        if (op != INVOKESTATIC && self == null) throw new Unsupported("null");
                        Object v = library(c.owner, c.name, c.desc, self, a);
                        if (c.name.equals("<init>")) {
                            // Every copy of the unfinished object now refers to the finished one.
                            s.replaceAll(x -> x == self ? v : x);
                            for (int i = 0; i < locals.length; i++) if (locals[i] == self) locals[i] = v;
                        } else if (result.getSort() != Type.VOID) {
                            s.push(v);
                        }
                    }
                }
                case INVOKEDYNAMIC -> s.push(concat((InvokeDynamicInsnNode) at, s));
                default -> {
                    boolean shift = op == LSHL || op == LSHR || op == LUSHR;
                    Object b = s.pop();
                    Object r = Numbers.binary(op, s.pop(), shift ? (Object) (long) (Integer) b : b);
                    if (r == null) throw new Unsupported("instruction " + op);
                    s.push(r);
                }
            }
            if (loop && at instanceof MethodInsnNode c) {
                if (c.name.equals("setCharAt") || c.name.equals("append")) changes++;
                if (changes > 0 && c.name.equals("toString") && s.size() == 1 && s.get(0) instanceof String text) return new Decoded(text, next);
            }
            at = next;
        }
        if (end == null || s.size() != 1) throw new Unsupported("end of code");
        return s.pop();
    }

    private static Object[] arguments(Stack s, String desc) {
        Object[] a = new Object[Type.getArgumentTypes(desc).length];
        for (int i = a.length - 1; i >= 0; i--) a[i] = s.pop();
        return a;
    }

    private String concat(InvokeDynamicInsnNode d, Stack s) throws Unsupported {
        if (!d.bsm.getOwner().equals("java/lang/invoke/StringConcatFactory") || !d.name.equals("makeConcatWithConstants")) throw new Unsupported("dynamic call");
        Type[] types = Type.getArgumentTypes(d.desc);
        Object[] a = arguments(s, d.desc);
        StringBuilder out = new StringBuilder();
        int arg = 0;
        int extra = 1;
        for (char c : ((String) d.bsmArgs[0]).toCharArray()) {
            if (c == 1) {
                out.append(show(types[arg], a[arg]));
                arg++;
            } else if (c == 2) out.append(d.bsmArgs[extra++]);
            else out.append(c);
        }
        take(2L * out.length());
        return out.toString();
    }

    private static String show(Type t, Object v) throws Unsupported {
        if (t.getSort() == Type.CHAR) return String.valueOf((char) (int) (Integer) v);
        if (t.getSort() == Type.BOOLEAN) return String.valueOf((Integer) v != 0);
        if (v == null || v instanceof String || v instanceof Number || v instanceof StringBuilder) return String.valueOf(v);
        throw new Unsupported("text of an object");
    }

    private static Object constant(String owner, String name) throws Unsupported {
        if (!owner.equals("java/nio/charset/StandardCharsets")) throw new Unsupported("field");
        return charset(name.replace('_', '-'));
    }

    private static Charset charset(Object name) throws Unsupported {
        if (name instanceof Charset c) return c;
        return switch (String.valueOf(name).toUpperCase(java.util.Locale.ROOT)) {
            case "UTF-8", "UTF8" -> StandardCharsets.UTF_8;
            case "ISO-8859-1", "ISO8859-1", "ISO8859_1", "LATIN1" -> StandardCharsets.ISO_8859_1;
            case "US-ASCII", "ASCII" -> StandardCharsets.US_ASCII;
            case "UTF-16" -> StandardCharsets.UTF_16;
            case "UTF-16BE" -> StandardCharsets.UTF_16BE;
            case "UTF-16LE" -> StandardCharsets.UTF_16LE;
            default -> throw new Unsupported("charset");
        };
    }

    private static String algorithm(Object name) throws Unsupported {
        String s = (String) name;
        if (!CIPHERS.contains(s.split("/")[0].toUpperCase(java.util.Locale.ROOT))) throw new Unsupported("cipher");
        return s;
    }

    /** The complete list of library functions. None of them can reach outside this evaluator. */
    private Object library(String owner, String name, String desc, Object self, Object[] a) throws Unsupported, GeneralSecurityException {
        String call = owner.substring(owner.lastIndexOf('/') + 1) + "." + name;
        if (!owner.startsWith("java/") && !owner.startsWith("javax/crypto/")) throw new Unsupported(call);
        if (name.equals("<init>")) return create(((Fresh) self).type, desc, a);
        if (self instanceof Link || self instanceof Signature || self instanceof TypeName || self == Marker.LOOKUP) return linking(self, name, a, call);
        if (self instanceof String s) return text(s, name, desc, a, call);
        if (self instanceof StringBuilder b) return builder(b, name, desc, a, call);
        if (self instanceof Site site) {
            return switch (name) {
                case "getClassName" -> site.owner.replace('/', '.');
                case "getMethodName" -> site.method;
                default -> throw new Unsupported(call);
            };
        }
        if (name.equals("getStackTrace") && self instanceof Marker) {
            List<Object> trace = new ArrayList<>(calls);
            if (self == Marker.THREAD) trace.add(0, new Site("java/lang/Thread", "getStackTrace"));
            return trace.toArray();
        }
        if (self instanceof Marker m && name.equals("decode")) {
            byte[] in = a[0] instanceof String s ? s.getBytes(StandardCharsets.ISO_8859_1) : (byte[]) a[0];
            take(in.length);
            return (m == Marker.DECODER ? Base64.getDecoder() : m == Marker.URL_DECODER ? Base64.getUrlDecoder() : Base64.getMimeDecoder()).decode(in);
        }
        if (self instanceof Cipher c) {
            switch (name + desc.substring(0, desc.indexOf(')') + 1)) {
                case "init(ILjava/security/Key;)" -> c.init((Integer) a[0], (SecretKeySpec) a[1]);
                case "init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)" -> c.init((Integer) a[0], (SecretKeySpec) a[1], (IvParameterSpec) a[2]);
                case "doFinal([B)" -> {
                    take(((byte[]) a[0]).length + 64L);
                    return c.doFinal((byte[]) a[0]);
                }
                default -> throw new Unsupported(call);
            }
            return null;
        }
        if (self instanceof MessageDigest d) {
            switch (name + desc.substring(0, desc.indexOf(')') + 1)) {
                case "update([B)" -> d.update((byte[]) a[0]);
                case "digest()" -> {
                    return d.digest();
                }
                case "digest([B)" -> {
                    return d.digest((byte[]) a[0]);
                }
                default -> throw new Unsupported(call);
            }
            return null;
        }
        if (self instanceof Integer i && owner.equals("java/lang/Integer") && name.equals("intValue")) return i;
        if (self instanceof Integer i && owner.equals("java/lang/Character") && name.equals("charValue")) return i;
        if (self != null) throw new Unsupported(call);
        return switch (call + desc.substring(0, desc.indexOf(')') + 1)) {
            case "Base64.getDecoder()" -> Marker.DECODER;
            case "Base64.getUrlDecoder()" -> Marker.URL_DECODER;
            case "Base64.getMimeDecoder()" -> Marker.MIME_DECODER;
            case "StringConcatFactory.makeConcatWithConstants(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)" ->
                    new Concat((String) a[3], (Object[]) a[4]);
            case "Class.forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)", "Class.forName(Ljava/lang/String;)" -> {
                String type = ((String) a[0]).replace('.', '/');
                yield new TypeName(type.startsWith("[") ? Type.getType(type) : Type.getObjectType(type));
            }
            case "MethodType.fromMethodDescriptorString(Ljava/lang/String;Ljava/lang/ClassLoader;)" -> signature((String) a[0]);
            case "Thread.currentThread()" -> Marker.THREAD;
            case "Cipher.getInstance(Ljava/lang/String;)" -> Cipher.getInstance(algorithm(a[0]));
            case "MessageDigest.getInstance(Ljava/lang/String;)" -> MessageDigest.getInstance((String) a[0]);
            case "Charset.forName(Ljava/lang/String;)" -> charset(a[0]);
            case "Integer.parseInt(Ljava/lang/String;)", "Integer.valueOf(Ljava/lang/String;)" -> Integer.parseInt((String) a[0]);
            case "Integer.parseInt(Ljava/lang/String;I)" -> Integer.parseInt((String) a[0], (Integer) a[1]);
            case "Integer.valueOf(I)", "Character.valueOf(C)" -> a[0];
            case "Integer.rotateLeft(II)" -> Integer.rotateLeft((Integer) a[0], (Integer) a[1]);
            case "Integer.rotateRight(II)" -> Integer.rotateRight((Integer) a[0], (Integer) a[1]);
            case "Integer.reverse(I)" -> Integer.reverse((Integer) a[0]);
            case "Long.parseLong(Ljava/lang/String;)" -> Long.parseLong((String) a[0]);
            case "Character.digit(CI)" -> Character.digit((char) (int) (Integer) a[0], (Integer) a[1]);
            case "Math.abs(I)" -> Math.abs((Integer) a[0]);
            case "Math.min(II)" -> Math.min((Integer) a[0], (Integer) a[1]);
            case "Math.max(II)" -> Math.max((Integer) a[0], (Integer) a[1]);
            case "Math.floorMod(II)" -> Math.floorMod((Integer) a[0], (Integer) a[1]);
            case "String.valueOf([C)", "String.copyValueOf([C)" -> {
                take(2L * ((char[]) a[0]).length);
                yield new String((char[]) a[0]);
            }
            case "String.valueOf(C)" -> String.valueOf((char) (int) (Integer) a[0]);
            case "String.valueOf(I)", "Integer.toString(I)" -> String.valueOf(((Integer) a[0]).intValue());
            case "String.valueOf(Ljava/lang/Object;)" -> show(Type.getType(Object.class), a[0]);
            case "Arrays.copyOf([BI)" -> {
                take((Integer) a[1]);
                yield Arrays.copyOf((byte[]) a[0], (Integer) a[1]);
            }
            case "Arrays.copyOfRange([BII)" -> {
                take((long) (Integer) a[2] - (Integer) a[1]);
                yield Arrays.copyOfRange((byte[]) a[0], (Integer) a[1], (Integer) a[2]);
            }
            case "System.arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)" -> {
                take((Integer) a[4] / 8L);
                System.arraycopy(a[0], (Integer) a[1], a[2], (Integer) a[3], (Integer) a[4]);
                yield null;
            }
            default -> throw new Unsupported(call);
        };
    }

    private static Signature signature(String desc) {
        // Rejects text that is no descriptor.
        Type.getArgumentTypes(desc);
        Type.getReturnType(desc);
        return new Signature(desc);
    }

    /** Method handles are followed by name only. Nothing is looked up or called. */
    private static Object linking(Object self, String name, Object[] a, String call) throws Unsupported {
        if (self instanceof Link) {
            if (name.equals("asType") || name.equals("dynamicInvoker") || name.equals("getTarget")) return self;
        } else if (self instanceof Signature s) {
            Type[] types = Type.getArgumentTypes(s.desc);
            if (name.equals("returnType")) return new TypeName(Type.getReturnType(s.desc));
            if (name.equals("parameterType")) return new TypeName(types[(Integer) a[0]]);
            if (name.equals("parameterCount")) return types.length;
            if (name.equals("toMethodDescriptorString")) return s.desc;
        } else if (self instanceof TypeName t) {
            if (name.equals("getClassLoader")) return Marker.LOADER;
            if (name.equals("getName")) return t.type.getSort() == Type.OBJECT ? t.type.getClassName() : t.type.getDescriptor().replace('/', '.');
        } else if (a.length > 0 && a[0] instanceof TypeName in && in.type.getSort() == Type.OBJECT) {
            String owner = in.type.getInternalName();
            if (name.equals("findConstructor")) return new Link(H_NEWINVOKESPECIAL, owner, "<init>", ((Signature) a[1]).desc);
            int tag = switch (name) {
                case "findVirtual" -> H_INVOKEVIRTUAL;
                case "findStatic" -> H_INVOKESTATIC;
                case "findSpecial" -> H_INVOKESPECIAL;
                case "findGetter" -> H_GETFIELD;
                case "findSetter" -> H_PUTFIELD;
                case "findStaticGetter" -> H_GETSTATIC;
                case "findStaticSetter" -> H_PUTSTATIC;
                default -> throw new Unsupported(call);
            };
            String desc = tag <= H_PUTSTATIC ? ((TypeName) a[2]).type.getDescriptor() : ((Signature) a[2]).desc;
            if (a[1] != null) return new Link(tag, owner, (String) a[1], desc);
        } else if (name.equals("lookupClass")) {
            throw new Unsupported(call);
        }
        throw new Unsupported(call);
    }

    private Object create(String type, String desc, Object[] a) throws Unsupported {
        if (THROWABLES.contains(type)) return Marker.THROWABLE;
        if (a.length > 0 && a[0] != null && a[0].getClass().isArray()) take(2L * Array.getLength(a[0]));
        return switch (type + desc) {
            case "java/lang/String()V" -> "";
            case "java/lang/invoke/ConstantCallSite(Ljava/lang/invoke/MethodHandle;)V", "java/lang/invoke/MutableCallSite(Ljava/lang/invoke/MethodHandle;)V",
                    "java/lang/invoke/VolatileCallSite(Ljava/lang/invoke/MethodHandle;)V" -> (Link) a[0];
            case "java/lang/String(Ljava/lang/String;)V" -> a[0];
            case "java/lang/String([C)V" -> new String((char[]) a[0]);
            case "java/lang/String([CII)V" -> new String((char[]) a[0], (Integer) a[1], (Integer) a[2]);
            case "java/lang/String([B)V" -> new String((byte[]) a[0], StandardCharsets.UTF_8);
            case "java/lang/String([BLjava/nio/charset/Charset;)V", "java/lang/String([BLjava/lang/String;)V" -> new String((byte[]) a[0], charset(a[1]));
            case "java/lang/StringBuilder()V", "java/lang/StringBuilder(I)V", "java/lang/StringBuffer()V", "java/lang/StringBuffer(I)V" -> new StringBuilder();
            case "java/lang/StringBuilder(Ljava/lang/String;)V", "java/lang/StringBuffer(Ljava/lang/String;)V" -> {
                take(2L * ((String) a[0]).length());
                yield new StringBuilder((String) a[0]);
            }
            case "javax/crypto/spec/SecretKeySpec([BLjava/lang/String;)V" -> new SecretKeySpec((byte[]) a[0], algorithm(a[1]));
            case "javax/crypto/spec/IvParameterSpec([B)V" -> new IvParameterSpec((byte[]) a[0]);
            default -> throw new Unsupported("new " + type);
        };
    }

    private Object text(String s, String name, String desc, Object[] a, String call) throws Unsupported {
        switch (name) {
            case "toCharArray", "getBytes", "concat", "substring", "replace", "toString", "intern" -> take(8L * s.length() + 16);
            default -> {}
        }
        return switch (name + desc.substring(0, desc.indexOf(')') + 1)) {
            case "length()" -> s.length();
            case "isEmpty()" -> s.isEmpty() ? 1 : 0;
            case "hashCode()" -> s.hashCode();
            case "charAt(I)" -> (int) s.charAt((Integer) a[0]);
            case "toCharArray()" -> s.toCharArray();
            case "intern()", "toString()" -> s;
            case "getBytes()" -> s.getBytes(StandardCharsets.UTF_8);
            case "getBytes(Ljava/lang/String;)", "getBytes(Ljava/nio/charset/Charset;)" -> s.getBytes(charset(a[0]));
            case "substring(I)" -> s.substring((Integer) a[0]);
            case "substring(II)" -> s.substring((Integer) a[0], (Integer) a[1]);
            case "indexOf(I)" -> s.indexOf((Integer) a[0]);
            case "indexOf(Ljava/lang/String;)" -> s.indexOf((String) a[0]);
            case "equals(Ljava/lang/Object;)" -> s.equals(a[0]) ? 1 : 0;
            case "concat(Ljava/lang/String;)" -> {
                take(2L * ((String) a[0]).length());
                yield s.concat((String) a[0]);
            }
            case "replace(CC)" -> s.replace((char) (int) (Integer) a[0], (char) (int) (Integer) a[1]);
            default -> throw new Unsupported(call);
        };
    }

    private Object builder(StringBuilder b, String name, String desc, Object[] a, String call) throws Unsupported {
        if (name.equals("append") && a.length == 1) {
            String add = show(Type.getArgumentTypes(desc)[0], a[0]);
            take(2L * add.length());
            return b.append(add);
        }
        return switch (name + desc.substring(0, desc.indexOf(')') + 1)) {
            case "toString()" -> {
                take(2L * b.length());
                yield b.toString();
            }
            case "length()" -> b.length();
            case "charAt(I)" -> (int) b.charAt((Integer) a[0]);
            case "reverse()" -> {
                take(b.length() / 8L);
                yield b.reverse();
            }
            case "insert(IC)" -> {
                take(2 + b.length() / 8L);
                yield b.insert((int) (Integer) a[0], (char) (int) (Integer) a[1]);
            }
            case "setCharAt(IC)" -> {
                b.setCharAt((Integer) a[0], (char) (int) (Integer) a[1]);
                yield null;
            }
            default -> throw new Unsupported(call);
        };
    }
}
