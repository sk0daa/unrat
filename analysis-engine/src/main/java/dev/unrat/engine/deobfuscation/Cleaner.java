package dev.unrat.engine.deobfuscation;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.signature.SignatureReader;
import org.objectweb.asm.signature.SignatureVisitor;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;

/** Simplifies one class: decodes hidden text and removes code that only confuses decompilers. */
final class Cleaner implements Opcodes {
    /** What was undone in one class. */
    static final class Counts {
        int strings;
        int calls;
        int removed;
        int numbers;
        int branches;
        int traps;
        int flags;

        /** Methods that were left alone because the result was not sound. */
        int kept;

        Counts copy() {
            Counts x = new Counts();
            x.set(this);
            return x;
        }

        void set(Counts x) {
            strings = x.strings;
            calls = x.calls;
            removed = x.removed;
            numbers = x.numbers;
            branches = x.branches;
            traps = x.traps;
            flags = x.flags;
            kept = x.kept;
        }

        boolean any() {
            return strings + calls + removed + numbers + branches + traps + flags > 0;
        }
    }

    private static final Handle CONCAT = new Handle(H_INVOKESTATIC, "java/lang/invoke/StringConcatFactory", "makeConcatWithConstants",
            "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;", false);
    private static final int MAX_WINDOW = 40_000;

    private final ClassNode c;
    private final Evaluator evaluator;
    /** Static methods that look like text or number decoders. */
    private final Predicate<MethodInsnNode> decoder;
    /** Static fields that nothing ever assigns, so they always hold zero. */
    private final Predicate<FieldInsnNode> neverSet;
    private final Predicate<String> interfaces;
    private final boolean scrambled;
    final Counts counts = new Counts();
    /** Bootstrap methods of this class whose calls were replaced. */
    private final Set<String> linkers = new HashSet<>();

    Cleaner(ClassNode c, Evaluator evaluator, Predicate<MethodInsnNode> decoder, Predicate<FieldInsnNode> neverSet, Predicate<String> interfaces, boolean scrambled) {
        this.interfaces = interfaces;
        this.c = c;
        this.evaluator = evaluator;
        this.decoder = decoder;
        this.neverSet = neverSet;
        this.scrambled = scrambled;
    }

    void run() {
        flags();
        for (MethodNode m : List.copyOf(c.methods)) {
            if (m.instructions.size() == 0) continue;
            boolean old = false;
            for (AbstractInsnNode i : m.instructions) old |= i.getOpcode() == JSR || i.getOpcode() == RET;
            if (old) continue;
            MethodNode copy = new MethodNode(ASM9, m.access, m.name, m.desc, m.signature, m.exceptions.toArray(new String[0]));
            m.accept(copy);
            Body body = new Body(copy);
            Counts sofar = counts.copy();
            body.run();
            if (!body.changed) continue;
            if (sound(copy)) c.methods.set(c.methods.indexOf(m), copy);
            else {
                // Something unusual went wrong. The original is worth more than a broken copy.
                counts.set(sofar);
                counts.kept++;
            }
        }
        leftovers();
    }

    /** Whether every instruction finds what it needs, as the JVM would check it before running a method. */
    private boolean sound(MethodNode m) {
        int stack = m.maxStack;
        m.maxStack += 64;
        try {
            new Analyzer<>(new BasicInterpreter()).analyze(c.name, m);
            return true;
        } catch (AnalyzerException | RuntimeException ex) {
            return false;
        } finally {
            m.maxStack = stack;
        }
    }

    /** Removes bootstrap methods that no call uses any more, with the table they kept their results in. */
    private void leftovers() {
        if (linkers.isEmpty()) return;
        for (MethodNode m : c.methods) {
            for (AbstractInsnNode i : m.instructions) {
                if (i instanceof InvokeDynamicInsnNode d) linkers.remove(d.bsm.getName() + d.bsm.getDesc());
                else if (i instanceof MethodInsnNode x && x.owner.equals(c.name)) linkers.remove(x.name + x.desc);
            }
        }
        int before = c.methods.size();
        c.methods.removeIf(m -> linkers.contains(m.name + m.desc));
        counts.removed += before - c.methods.size();
        if (before == c.methods.size()) return;
        for (FieldNode f : List.copyOf(c.fields)) {
            if (!f.desc.equals("[Ljava/lang/invoke/MethodHandle;") || (f.access & ACC_STATIC) == 0) continue;
            FieldInsnNode only = null;
            MethodNode in = null;
            int uses = 0;
            for (MethodNode m : c.methods) {
                for (AbstractInsnNode i : m.instructions) {
                    if (!(i instanceof FieldInsnNode x) || !x.owner.equals(c.name) || !x.name.equals(f.name) || !x.desc.equals(f.desc)) continue;
                    uses++;
                    only = x;
                    in = m;
                }
            }
            if (uses != 1 || only.getOpcode() != PUTSTATIC) continue;
            AbstractInsnNode array = real(only.getPrevious());
            AbstractInsnNode size = array == null ? null : real(array.getPrevious());
            if (array == null || array.getOpcode() != ANEWARRAY || number(size) == null) continue;
            for (AbstractInsnNode i : List.of(only, array, size)) in.instructions.remove(i);
            c.fields.remove(f);
            counts.removed++;
            if (in.name.equals("<clinit>") && real(in.instructions.getFirst(), true).getOpcode() == RETURN) c.methods.remove(in);
        }
    }

    private static AbstractInsnNode real(AbstractInsnNode i) {
        return real(i, false);
    }

    /** The nearest actual instruction at or before the given one, or at or after it. */
    private static AbstractInsnNode real(AbstractInsnNode i, boolean forwards) {
        while (i != null && i.getOpcode() < 0) i = forwards ? i.getNext() : i.getPrevious();
        return i;
    }

    // Declarations

    private void flags() {
        if ((c.access & ACC_SYNTHETIC) != 0 && !c.name.contains("$") && !c.name.endsWith("-info")) {
            c.access &= ~ACC_SYNTHETIC;
            counts.flags++;
        }
        c.signature = signature(c.signature, false);
        boolean inner = c.name.contains("$") || c.outerClass != null || c.innerClasses.stream().anyMatch(i -> i.name.equals(c.name));
        Set<String> lambdas = lambdas();
        for (FieldNode f : c.fields) {
            f.signature = signature(f.signature, true);
            // Compilers mark the enclosing instance, captured variables and the list of enum values.
            boolean generated = (f.access & ACC_FINAL) != 0 && (inner || (c.access & ACC_ENUM) != 0);
            if ((f.access & ACC_SYNTHETIC) != 0 && !f.name.contains("$") && !generated) {
                f.access &= ~ACC_SYNTHETIC;
                counts.flags++;
            }
        }
        for (MethodNode m : c.methods) {
            m.signature = signature(m.signature, false);
            if ((m.access & ACC_SYNTHETIC) != 0 && !m.name.contains("$") && !m.name.startsWith("<") && !lambdas.contains(m.name + m.desc) && !realBridge(m)) {
                m.access &= ~(ACC_SYNTHETIC | ACC_BRIDGE);
                counts.flags++;
            }
            if (m.localVariables != null) {
                for (LocalVariableNode v : m.localVariables) {
                    if (!v.name.equals("this") && Names.illegible(v.name)) {
                        if (v.name.chars().anyMatch(x -> x > 0x2FF)) counts.flags++;
                        v.name = "var" + v.index;
                    }
                    v.signature = signature(v.signature, true);
                }
            }
            if (m.parameters != null && m.parameters.stream().anyMatch(p -> p.name != null && Names.illegible(p.name))) m.parameters = null;
        }
    }

    /** Methods that hold the body of a lambda expression, which are rightly marked as generated. */
    private Set<String> lambdas() {
        Set<String> out = new HashSet<>();
        for (MethodNode m : c.methods) {
            for (AbstractInsnNode i : m.instructions) {
                if (!(i instanceof InvokeDynamicInsnNode d)) continue;
                for (Object a : d.bsmArgs) if (a instanceof Handle h && h.getOwner().equals(c.name)) out.add(h.getName() + h.getDesc());
            }
        }
        return out;
    }

    private boolean realBridge(MethodNode m) {
        if ((m.access & ACC_BRIDGE) == 0) return false;
        int arguments = Type.getArgumentTypes(m.desc).length;
        int size = 0;
        boolean forwards = false;
        for (AbstractInsnNode i : m.instructions) {
            if (i.getOpcode() >= 0) size++;
            // Remapping tools can give the two methods different names, so only the shape is compared.
            forwards |= i instanceof MethodInsnNode call && Type.getArgumentTypes(call.desc).length == arguments
                    && (call.owner.equals(c.name) || call.getOpcode() == INVOKESPECIAL);
        }
        return forwards && size <= 3 + 2 * arguments + 2;
    }

    private String signature(String s, boolean type) {
        if (s == null) return null;
        try {
            SignatureReader r = new SignatureReader(s);
            SignatureVisitor nothing = new SignatureVisitor(ASM9) {};
            if (type) r.acceptType(nothing);
            else r.accept(nothing);
            return s;
        } catch (RuntimeException ex) {
            counts.flags++;
            return null;
        }
    }

    // Constants

    static Object number(AbstractInsnNode i) {
        if (i == null) return null;
        int op = i.getOpcode();
        if (op >= ICONST_M1 && op <= ICONST_5) return op - ICONST_0;
        if (op == LCONST_0 || op == LCONST_1) return (long) (op - LCONST_0);
        if (op >= FCONST_0 && op <= FCONST_2) return (float) (op - FCONST_0);
        if (op == DCONST_0 || op == DCONST_1) return (double) (op - DCONST_0);
        if (op == BIPUSH || op == SIPUSH) return ((IntInsnNode) i).operand;
        return i instanceof LdcInsnNode l && l.cst instanceof Number n ? n : null;
    }

    static AbstractInsnNode constant(Object v) {
        if (v instanceof Integer i) {
            if (i >= -1 && i <= 5) return new InsnNode(ICONST_0 + i);
            if (i == (byte) (int) i) return new IntInsnNode(BIPUSH, i);
            if (i == (short) (int) i) return new IntInsnNode(SIPUSH, i);
        }
        return new LdcInsnNode(v);
    }

    /** Slots taken from and left on the stack, or null when the instruction may not be part of an expression. */
    private static int[] effect(AbstractInsnNode i) {
        int op = i.getOpcode();
        if (i instanceof LdcInsnNode l) return new int[] {0, l.cst instanceof Long || l.cst instanceof Double ? 2 : 1};
        if (i instanceof MethodInsnNode m) {
            int sizes = Type.getArgumentsAndReturnSizes(m.desc);
            return new int[] {(sizes >> 2) - (op == INVOKESTATIC ? 1 : 0), sizes & 3};
        }
        if (i instanceof InvokeDynamicInsnNode d) {
            int sizes = Type.getArgumentsAndReturnSizes(d.desc);
            return new int[] {(sizes >> 2) - 1, sizes & 3};
        }
        if (op == GETSTATIC) return new int[] {0, Type.getType(((FieldInsnNode) i).desc).getSize()};
        if (number(i) != null) return new int[] {0, op == LCONST_0 || op == LCONST_1 || op == DCONST_0 || op == DCONST_1 ? 2 : 1};
        return switch (op) {
            case ACONST_NULL, NEW -> new int[] {0, 1};
            case NOP -> new int[] {0, 0};
            case NEWARRAY, ANEWARRAY, ARRAYLENGTH, CHECKCAST, INEG, FNEG, I2F, F2I, I2B, I2C, I2S -> new int[] {1, 1};
            case I2L, I2D, F2L, F2D -> new int[] {1, 2};
            case L2I, L2F, D2I, D2F -> new int[] {2, 1};
            case LNEG, DNEG, L2D, D2L -> new int[] {2, 2};
            case POP -> new int[] {1, 0};
            case POP2 -> new int[] {2, 0};
            case DUP -> new int[] {1, 2};
            case DUP_X1 -> new int[] {2, 3};
            case DUP_X2 -> new int[] {3, 4};
            case DUP2 -> new int[] {2, 4};
            case SWAP -> new int[] {2, 2};
            case IALOAD, FALOAD, AALOAD, BALOAD, CALOAD, SALOAD, IADD, ISUB, IMUL, IDIV, IREM, IAND, IOR, IXOR, ISHL, ISHR, IUSHR, FADD, FSUB, FMUL, FDIV,
                    FREM, FCMPL, FCMPG -> new int[] {2, 1};
            case LALOAD, DALOAD -> new int[] {2, 2};
            case LADD, LSUB, LMUL, LDIV, LREM, LAND, LOR, LXOR, DADD, DSUB, DMUL, DDIV, DREM -> new int[] {4, 2};
            case LSHL, LSHR, LUSHR -> new int[] {3, 2};
            case LCMP, DCMPL, DCMPG -> new int[] {4, 1};
            case IASTORE, FASTORE, AASTORE, BASTORE, CASTORE, SASTORE -> new int[] {3, 0};
            case LASTORE, DASTORE -> new int[] {4, 0};
            default -> null;
        };
    }

    // Method bodies

    private final class Body {
        final MethodNode m;
        final Set<AbstractInsnNode> targets = Collections.newSetFromMap(new IdentityHashMap<>());
        /** Zeros read from fields that are never set, which are safe to follow through local variables. */
        final Set<AbstractInsnNode> opaque = Collections.newSetFromMap(new IdentityHashMap<>());
        final Map<AbstractInsnNode, Integer> failed = new IdentityHashMap<>();
        /** Texts that no decoding loop was found for. */
        final Set<AbstractInsnNode> loopless = Collections.newSetFromMap(new IdentityHashMap<>());
        final Set<AbstractInsnNode> decoded = Collections.newSetFromMap(new IdentityHashMap<>());
        int walked;
        boolean changed;
        boolean moved;

        Body(MethodNode m) {
            this.m = m;
        }

        void run() {
            hiddenCalls();
            boolean again = true;
            for (int round = 0; round < 60; round++) {
                targets();
                boolean changed = scrambled && straighten();
                if (changed) targets();
                changed |= fold();
                changed |= scrambled && loops();
                changed |= scrambled && dispatchers();
                changed |= scrambled && unread();
                targets();
                changed |= expressions();
                changed |= locals();
                changed |= unreachable();
                changed |= traps();
                this.changed |= changed;
                // Code that was joined since may have made a loop readable.
                if (!changed && (!again || loopless.isEmpty())) break;
                if (!changed) loopless.clear();
                again = changed;
            }
            variables();
        }

        /** Restores calls and joined text where the archive's own linker decodes first what a call refers to. */
        void hiddenCalls() {
            for (AbstractInsnNode i : m.instructions) {
                if (!(i instanceof InvokeDynamicInsnNode d) || d.bsm.getOwner().startsWith("java/") || d.bsm.getTag() != H_INVOKESTATIC) continue;
                try {
                    Object target = evaluator.bootstrap(c.name, m.name, d);
                    if (target instanceof Evaluator.Link link) {
                        String linker = d.bsm.getName() + d.bsm.getDesc();
                        if (direct(d, link)) {
                            changed = true;
                            counts.calls++;
                            if (d.bsm.getOwner().equals(c.name)) linkers.add(linker);
                        }
                        continue;
                    }
                    Evaluator.Concat text = (Evaluator.Concat) target;
                    Object[] args = new Object[text.constants().length + 1];
                    args[0] = text.recipe();
                    System.arraycopy(text.constants(), 0, args, 1, args.length - 1);
                    if (!fits(text, d.desc) || !d.desc.endsWith(")Ljava/lang/String;")) continue;
                    d.name = "makeConcatWithConstants";
                    changed = true;
                    d.bsm = CONCAT;
                    d.bsmArgs = args;
                    counts.strings++;
                } catch (Evaluator.Unsupported ex) {
                    // Stays as it was.
                }
            }
        }

        /** Puts a plain call or field access in place of a dynamic call that is linked to it. */
        private boolean direct(InvokeDynamicInsnNode d, Evaluator.Link to) {
            boolean field = to.tag() <= H_PUTSTATIC;
            List<Type> takes = new ArrayList<>();
            if (to.tag() != H_INVOKESTATIC && to.tag() != H_GETSTATIC && to.tag() != H_PUTSTATIC && to.tag() != H_NEWINVOKESPECIAL) takes.add(Type.getObjectType(to.owner()));
            if (!field) takes.addAll(Arrays.asList(Type.getArgumentTypes(to.desc())));
            else if (to.tag() == H_PUTFIELD || to.tag() == H_PUTSTATIC) takes.add(Type.getType(to.desc()));
            Type gives = to.tag() == H_NEWINVOKESPECIAL ? Type.getObjectType(to.owner())
                    : !field ? Type.getReturnType(to.desc()) : to.tag() == H_GETFIELD || to.tag() == H_GETSTATIC ? Type.getType(to.desc()) : Type.VOID_TYPE;
            Type[] given = Type.getArgumentTypes(d.desc);
            Type wanted = Type.getReturnType(d.desc);
            if (given.length != takes.size()) return false;
            for (int i = 0; i < given.length; i++) if (!alike(given[i], takes.get(i))) return false;
            if (wanted.getSort() != Type.VOID && !alike(gives, wanted)) return false;

            InsnList with = new InsnList();
            switch (to.tag()) {
                case H_GETFIELD -> with.add(new FieldInsnNode(GETFIELD, to.owner(), to.name(), to.desc()));
                case H_PUTFIELD -> with.add(new FieldInsnNode(PUTFIELD, to.owner(), to.name(), to.desc()));
                case H_GETSTATIC -> with.add(new FieldInsnNode(GETSTATIC, to.owner(), to.name(), to.desc()));
                case H_PUTSTATIC -> with.add(new FieldInsnNode(PUTSTATIC, to.owner(), to.name(), to.desc()));
                case H_INVOKESTATIC -> with.add(new MethodInsnNode(INVOKESTATIC, to.owner(), to.name(), to.desc(), interfaces.test(to.owner())));
                case H_INVOKESPECIAL -> with.add(new MethodInsnNode(INVOKESPECIAL, to.owner(), to.name(), to.desc(), interfaces.test(to.owner())));
                case H_INVOKEVIRTUAL, H_INVOKEINTERFACE -> {
                    boolean itf = to.tag() == H_INVOKEINTERFACE || interfaces.test(to.owner());
                    with.add(new MethodInsnNode(itf ? INVOKEINTERFACE : INVOKEVIRTUAL, to.owner(), to.name(), to.desc(), itf));
                }
                case H_NEWINVOKESPECIAL -> {
                    InsnList create = new InsnList();
                    create.add(new TypeInsnNode(NEW, to.owner()));
                    create.add(new InsnNode(DUP));
                    AbstractInsnNode first = arguments(d);
                    if (first != null) {
                        m.instructions.insertBefore(first, create);
                    } else {
                        // The arguments are already there, so they are set aside first.
                        int slot = m.maxLocals;
                        InsnList load = new InsnList();
                        for (Type t : given) {
                            load.add(new VarInsnNode(t.getOpcode(ILOAD), slot));
                            slot += t.getSize();
                        }
                        for (int i = given.length - 1; i >= 0; i--) {
                            slot -= given[i].getSize();
                            with.add(new VarInsnNode(given[i].getOpcode(ISTORE), slot));
                        }
                        m.maxLocals += Arrays.stream(given).mapToInt(Type::getSize).sum();
                        with.add(create);
                        with.add(load);
                    }
                    with.add(new MethodInsnNode(INVOKESPECIAL, to.owner(), "<init>", to.desc(), false));
                }
                default -> {
                    return false;
                }
            }
            if (wanted.getSort() == Type.VOID && gives.getSort() != Type.VOID) with.add(new InsnNode(gives.getSize() == 2 ? POP2 : POP));
            else if (wanted.getSort() >= Type.ARRAY && !wanted.equals(gives) && !wanted.getInternalName().equals("java/lang/Object")) with.add(new TypeInsnNode(CHECKCAST, wanted.getInternalName()));
            m.instructions.insert(d, with);
            m.instructions.remove(d);
            return true;
        }

        private boolean alike(Type a, Type b) {
            return a.equals(b) || a.getSort() >= Type.ARRAY && b.getSort() >= Type.ARRAY;
        }

        /** Where the straight-line code that puts the arguments of a call on the stack begins, or null. */
        private AbstractInsnNode arguments(InvokeDynamicInsnNode d) {
            AbstractInsnNode first = d;
            int need = (Type.getArgumentsAndReturnSizes(d.desc) >> 2) - 1;
            for (int n = 0; need > 0; n++) {
                first = n > 2000 ? null : previous(first);
                if (first == null) return null;
                int op = first.getOpcode();
                int[] e = first instanceof VarInsnNode v && op <= ALOAD ? new int[] {0, op == LLOAD || op == DLOAD ? 2 : 1}
                        : op == GETFIELD ? new int[] {1, Type.getType(((FieldInsnNode) first).desc).getSize()} : effect(first);
                if (e == null || e[1] > need) return null;
                need += e[0] - e[1];
            }
            return first;
        }

        /** Moves code that is only reached through one jump to where that jump is. */
        boolean straighten() {
            Map<LabelNode, Integer> uses = new IdentityHashMap<>();
            Set<AbstractInsnNode> fixed = Collections.newSetFromMap(new IdentityHashMap<>());
            for (AbstractInsnNode i : m.instructions) {
                if (i instanceof JumpInsnNode j) uses.merge(j.label, 1, Integer::sum);
                else if (i instanceof TableSwitchInsnNode t) {
                    fixed.add(t.dflt);
                    fixed.addAll(t.labels);
                } else if (i instanceof LookupSwitchInsnNode l) {
                    fixed.add(l.dflt);
                    fixed.addAll(l.labels);
                }
            }
            // Code in or next to exception handling keeps its place, because handlers cover ranges.
            Map<AbstractInsnNode, Integer> region = new IdentityHashMap<>();
            if (!m.tryCatchBlocks.isEmpty()) {
                Set<AbstractInsnNode> borders = Collections.newSetFromMap(new IdentityHashMap<>());
                for (TryCatchBlockNode t : m.tryCatchBlocks) {
                    borders.add(t.start);
                    borders.add(t.end);
                    borders.add(t.handler);
                }
                fixed.addAll(borders);
                int number = 0;
                for (AbstractInsnNode i : m.instructions) {
                    if (borders.contains(i)) number++;
                    region.put(i, number);
                }
            }
            boolean changed = false;
            for (AbstractInsnNode i : m.instructions.toArray()) {
                if (!(i instanceof JumpInsnNode j) || j.getOpcode() != GOTO || j.getNext() == null && j.getPrevious() == null) continue;
                LabelNode label = j.label;
                AbstractInsnNode after = real(label, true);
                if (after == real(j.getNext(), true) && between(j, label)) {
                    m.instructions.remove(j);
                    changed = true;
                    continue;
                }
                if (uses.get(label) != 1 || fixed.contains(label) || !java.util.Objects.equals(region.get(j), region.get(label))) continue;
                AbstractInsnNode before = real(label.getPrevious());
                if (before == null || !ends(before)) continue;
                boolean shared = false;
                for (AbstractInsnNode x = label.getPrevious(); x != before; x = x.getPrevious()) shared |= uses.containsKey(x) || fixed.contains(x);
                if (shared) continue;
                AbstractInsnNode last = label;
                boolean movable = true;
                while (last != null && !ends(last)) {
                    // Other jumps may enter further down. The labels move along, so that is fine.
                    movable &= last != j && !fixed.contains(last);
                    last = last.getNext();
                }
                if (last == null || last == j || !movable) continue;
                AbstractInsnNode at = j;
                for (AbstractInsnNode x = label, next; ; x = next) {
                    next = x.getNext();
                    m.instructions.remove(x);
                    m.instructions.insert(at, x);
                    at = x;
                    if (x == last) break;
                }
                m.instructions.remove(j);
                moved = true;
                changed = true;
            }
            return changed;
        }

        /** Moved code no longer matches the ranges that variable names were recorded for. Parameters apply everywhere. */
        private void variables() {
            if (!moved || m.localVariables == null) return;
            int parameters = (Type.getArgumentsAndReturnSizes(m.desc) >> 2) - ((m.access & ACC_STATIC) != 0 ? 1 : 0);
            Set<Integer> seen = new HashSet<>();
            m.localVariables.removeIf(v -> v.index >= parameters || !seen.add(v.index));
            LabelNode start = new LabelNode();
            LabelNode end = new LabelNode();
            m.instructions.insert(start);
            m.instructions.add(end);
            for (LocalVariableNode v : m.localVariables) {
                v.start = start;
                v.end = end;
            }
        }

        private boolean between(AbstractInsnNode from, LabelNode label) {
            for (AbstractInsnNode i = from.getNext(); i != null && i.getOpcode() < 0; i = i.getNext()) if (i == label) return true;
            return false;
        }

        private boolean ends(AbstractInsnNode i) {
            int op = i.getOpcode();
            return op == GOTO || op == TABLESWITCH || op == LOOKUPSWITCH || op == ATHROW || op >= IRETURN && op <= RETURN;
        }

        /** Replaces loops that decode a text in the middle of other code with that text. */
        boolean loops() {
            boolean changed = false;
            for (AbstractInsnNode i : m.instructions.toArray()) {
                if (!(i instanceof LdcInsnNode l) || !(l.cst instanceof String) || loopless.contains(l) || decoded.contains(l)) continue;
                // The position in the text is often put on the stack first.
                AbstractInsnNode start = l;
                Evaluator.Decoded d = null;
                for (int back = 0; back < 5 && d == null && start != null; back++) {
                    int op = start.getOpcode();
                    if (back > 0 && number(start) == null && op != NEW && op != DUP && op != SWAP) break;
                    try {
                        d = evaluator.decode(c.name, m.name, start);
                    } catch (Evaluator.Unsupported ex) {
                        start = previous(start);
                    }
                }
                if (d == null) loopless.add(l);
                else {
                    if (d.after() == null || d.text().getBytes(StandardCharsets.UTF_8).length >= 60_000) continue;
                    LabelNode on = new LabelNode();
                    m.instructions.insertBefore(d.after(), on);
                    LdcInsnNode text = new LdcInsnNode(d.text());
                    decoded.add(text);
                    m.instructions.insertBefore(start, text);
                    m.instructions.set(start, new JumpInsnNode(GOTO, on));
                    counts.strings++;
                    changed = true;
                }
            }
            return changed;
        }

        /**
         * Leads jumps straight to where they end up when they go through a switch on a variable that was
         * just given a fixed value. Obfuscators cut methods up like that to hide the order of the code.
         */
        boolean dispatchers() {
            boolean changed = false;
            for (AbstractInsnNode i : m.instructions.toArray()) {
                if (i.getOpcode() != ISTORE || i.getNext() == null) continue;
                AbstractInsnNode p = previous(i);
                if (!(number(p) instanceof Integer value)) continue;
                int slot = ((VarInsnNode) i).var;
                AbstractInsnNode at = i.getNext();
                LabelNode to = follow(at, slot, value);
                // Code that leaves the variable alone may come first.
                for (int n = 0; to == null && n < 300 && at != null; n++) {
                    boolean stop = targets.contains(at) || at instanceof JumpInsnNode || at.getOpcode() >= 0 && ends(at)
                            || at instanceof VarInsnNode v && v.getOpcode() >= ISTORE && v.var == slot || at instanceof IincInsnNode x && x.var == slot;
                    at = stop ? null : at.getNext();
                    if (at != null) to = follow(at, slot, value);
                }
                if (to == null || at == null) continue;
                AbstractInsnNode next = real(at, true);
                if (next instanceof JumpInsnNode j && j.getOpcode() == GOTO && j.label == to) continue;
                m.instructions.insertBefore(at, new JumpInsnNode(GOTO, to));
                counts.branches++;
                changed = true;
            }
            return changed;
        }

        /** Where the code goes from here through a switch on the variable, or null if anything else happens on the way. */
        private LabelNode follow(AbstractInsnNode at, int slot, int value) {
            ArrayDeque<Integer> stack = new ArrayDeque<>();
            for (int n = 0; at != null && n < 200; n++) {
                int op = at.getOpcode();
                if (op < 0) {
                    at = at.getNext();
                    continue;
                }
                if (at instanceof JumpInsnNode j && op == GOTO) {
                    at = j.label;
                    continue;
                }
                if (op == ILOAD && ((VarInsnNode) at).var == slot) stack.push(value);
                else if (number(at) instanceof Integer x) stack.push(x);
                else if (op == DUP && !stack.isEmpty()) stack.push(stack.peek());
                else if (op == INEG && !stack.isEmpty()) stack.push(-stack.pop());
                else if (op >= IADD && op <= LXOR && stack.size() > 1) {
                    int b = stack.pop();
                    int a = stack.pop();
                    if ((op == IDIV || op == IREM) && b == 0 || !(Numbers.binary(op, a, b) instanceof Integer r)) return null;
                    stack.push(r);
                } else if (at instanceof LookupSwitchInsnNode l && stack.size() == 1) {
                    int k = l.keys.indexOf(stack.pop());
                    return k < 0 ? l.dflt : l.labels.get(k);
                } else if (at instanceof TableSwitchInsnNode t && stack.size() == 1) {
                    int v = stack.pop();
                    return v < t.min || v > t.max ? t.dflt : t.labels.get(v - t.min);
                } else return null;
                at = at.getNext();
            }
            return null;
        }

        /** Removes fixed values that are put in a variable nobody reads. */
        boolean unread() {
            Set<Integer> read = new HashSet<>();
            for (AbstractInsnNode i : m.instructions) {
                if (i instanceof VarInsnNode v && v.getOpcode() <= ALOAD || i.getOpcode() == RET) read.add(((VarInsnNode) i).var);
            }
            boolean changed = false;
            for (AbstractInsnNode i : m.instructions.toArray()) {
                if (i instanceof IincInsnNode x && !read.contains(x.var)) {
                    m.instructions.remove(i);
                    changed = true;
                }
                if (i.getOpcode() != ISTORE || read.contains(((VarInsnNode) i).var)) continue;
                AbstractInsnNode p = previous(i);
                if (!(number(p) instanceof Integer)) continue;
                replace(i, null, p);
                changed = true;
            }
            return changed;
        }

        private boolean fits(Evaluator.Concat text, String desc) {
            return text.recipe().chars().filter(x -> x == 1).count() == Type.getArgumentTypes(desc).length
                    && text.recipe().chars().filter(x -> x == 2).count() == text.constants().length
                    && Arrays.stream(text.constants()).allMatch(x -> x instanceof String || x instanceof Number);
        }

        void targets() {
            targets.clear();
            for (AbstractInsnNode i : m.instructions) {
                if (i instanceof JumpInsnNode j) targets.add(j.label);
                else if (i instanceof TableSwitchInsnNode t) {
                    targets.add(t.dflt);
                    targets.addAll(t.labels);
                } else if (i instanceof LookupSwitchInsnNode l) {
                    targets.add(l.dflt);
                    targets.addAll(l.labels);
                }
            }
            for (TryCatchBlockNode t : m.tryCatchBlocks) targets.add(t.handler);
        }

        /** Previous instruction, or null when other code can jump in between. */
        AbstractInsnNode previous(AbstractInsnNode i) {
            for (AbstractInsnNode p = i.getPrevious(); p != null; p = p.getPrevious()) {
                if (p.getOpcode() >= 0) return p;
                if (targets.contains(p)) return null;
            }
            return null;
        }

        void replace(AbstractInsnNode at, AbstractInsnNode with, AbstractInsnNode... remove) {
            if (with == null) m.instructions.remove(at);
            else m.instructions.set(at, with);
            for (AbstractInsnNode r : remove) m.instructions.remove(r);
        }

        boolean fold() {
            boolean changed = false;
            for (AbstractInsnNode i = m.instructions.getFirst(), next; i != null; i = next) {
                next = i.getNext();
                int op = i.getOpcode();
                if (op < 0) continue;
                if (op == NOP) {
                    m.instructions.remove(i);
                    continue;
                }
                if (op == GETSTATIC && neverSet.test((FieldInsnNode) i)) {
                    AbstractInsnNode zero = new InsnNode(ICONST_0);
                    opaque.add(zero);
                    replace(i, zero);
                    counts.branches++;
                    changed = true;
                    continue;
                }
                AbstractInsnNode p = previous(i);
                if (p == null) continue;
                Object b = number(p);
                if (i instanceof JumpInsnNode j && op >= IFEQ && op <= IFLE && b instanceof Integer v) {
                    replace(i, Numbers.test(op, v, 0) ? new JumpInsnNode(GOTO, j.label) : null, p);
                    counts.branches++;
                    changed = true;
                } else if (i instanceof JumpInsnNode j && (op == IFNULL || op == IFNONNULL) && (p.getOpcode() == ACONST_NULL || p instanceof LdcInsnNode)) {
                    replace(i, (p.getOpcode() == ACONST_NULL) == (op == IFNULL) ? new JumpInsnNode(GOTO, j.label) : null, p);
                    counts.branches++;
                    changed = true;
                } else if (b instanceof Integer v && (i instanceof TableSwitchInsnNode || i instanceof LookupSwitchInsnNode)) {
                    LabelNode to;
                    if (i instanceof TableSwitchInsnNode t) to = v < t.min || v > t.max ? t.dflt : t.labels.get(v - t.min);
                    else {
                        LookupSwitchInsnNode l = (LookupSwitchInsnNode) i;
                        int k = l.keys.indexOf(v);
                        to = k < 0 ? l.dflt : l.labels.get(k);
                    }
                    replace(i, new JumpInsnNode(GOTO, to), p);
                    counts.branches++;
                    changed = true;
                } else if (op == POP && (b instanceof Integer || b instanceof Float || p.getOpcode() == ACONST_NULL || p.getOpcode() == DUP)
                        || op == POP2 && (b instanceof Long || b instanceof Double) || op == SWAP && p.getOpcode() == SWAP) {
                    replace(i, null, p);
                    changed = true;
                } else if (b != null && (op >= INEG && op <= DNEG || op >= I2L && op <= I2S)) {
                    Object v = op >= I2L ? Numbers.convert(op, b)
                            : b instanceof Integer x ? (Object) (-x) : b instanceof Long x ? (Object) (-x) : b instanceof Float x ? (Object) (-x) : (Object) (-(Double) b);
                    replace(i, constant(v), p);
                    counts.numbers++;
                    changed = true;
                } else if (i instanceof MethodInsnNode call && call.owner.equals("java/lang/String") && call.name.equals("length") && p instanceof LdcInsnNode l
                        && l.cst instanceof String s && (scrambled || s.isBlank())) {
                    replace(i, constant(s.length()), p);
                    counts.numbers++;
                    changed = true;
                } else if (scrambled && op == POP2 && b instanceof Integer && number(previous(p)) instanceof Integer) {
                    replace(i, null, previous(p), p);
                    changed = true;
                } else if (scrambled && op == DUP && (b instanceof Integer || b instanceof Float)) {
                    replace(i, p.clone(null));
                    changed = true;
                } else if (b != null) {
                    AbstractInsnNode q = previous(p);
                    Object a = number(q);
                    if (a == null) continue;
                    if (scrambled && (op == SWAP || op == DUP_X1) && !(a instanceof Long || a instanceof Double || b instanceof Long || b instanceof Double)) {
                        m.instructions.insertBefore(q, p.clone(null));
                        if (op == SWAP) m.instructions.remove(p);
                        m.instructions.remove(i);
                        changed = true;
                        continue;
                    }
                    if (scrambled && op >= DUP_X2 && op <= DUP2_X2 && a instanceof Integer && b instanceof Integer && copies(op, q, p)) {
                        m.instructions.remove(i);
                        changed = true;
                        continue;
                    }
                    if (i instanceof JumpInsnNode j && op >= IF_ICMPEQ && op <= IF_ICMPLE) {
                        replace(i, Numbers.test(op, (Integer) a, (Integer) b) ? new JumpInsnNode(GOTO, j.label) : null, p, q);
                        counts.branches++;
                        changed = true;
                        continue;
                    }
                    boolean shift = op == LSHL || op == LSHR || op == LUSHR;
                    if ((op == IDIV || op == IREM) && b.equals(0) || (op == LDIV || op == LREM) && b.equals(0L) || shift && !(b instanceof Integer)) continue;
                    Object v = Numbers.binary(op, a, shift ? (Object) (long) (Integer) b : b);
                    if (v == null) continue;
                    replace(i, constant(v), p, q);
                    counts.numbers++;
                    changed = true;
                }
            }
            return changed;
        }

        /** Writes out what an instruction that copies stack entries does to fixed numbers {@code q} and {@code p}. */
        private boolean copies(int op, AbstractInsnNode q, AbstractInsnNode p) {
            if (op == DUP2) {
                m.instructions.insertBefore(q, q.clone(null));
                m.instructions.insertBefore(q, p.clone(null));
                return true;
            }
            AbstractInsnNode o = previous(q);
            if (!(number(o) instanceof Integer)) return false;
            AbstractInsnNode first = o;
            if (op == DUP2_X2) {
                first = previous(o);
                if (!(number(first) instanceof Integer)) return false;
            }
            if (op != DUP_X2) m.instructions.insertBefore(first, q.clone(null));
            m.instructions.insertBefore(first, p.clone(null));
            return true;
        }

        /** Replaces self-contained expressions that only produce a hidden constant. */
        boolean expressions() {
            boolean changed = false;
            for (AbstractInsnNode i = m.instructions.getFirst(), next; i != null; i = next) {
                next = i.getNext();
                if (!candidate(i)) continue;
                AbstractInsnNode first = i;
                boolean hidden = hidden(i);
                int length = 0;
                int[] e = effect(i);
                // A constructor leaves nothing itself. The copy made by DUP is the result.
                int need = i instanceof MethodInsnNode call && call.name.equals("<init>") ? 1 + e[0] : e[0];
                while (need > 0 && ++length < MAX_WINDOW && ++walked < 4_000_000) {
                    first = previous(first);
                    e = first == null ? null : effect(first);
                    if (e == null || e[1] > need) break;
                    need += e[0] - e[1];
                    hidden |= hidden(first);
                }
                if (need != 0 || !hidden || Integer.valueOf(length).equals(failed.get(i))) continue;
                Object v;
                try {
                    v = evaluator.expression(c.name, m.name, first, i);
                } catch (Evaluator.Unsupported ex) {
                    failed.put(i, length);
                    continue;
                }
                boolean text = v instanceof String s && s.getBytes(StandardCharsets.UTF_8).length < 60_000;
                if (!text && !(v instanceof Integer && numeric(i)) && !(v instanceof Long && numeric(i))) {
                    failed.put(i, length);
                    continue;
                }
                for (AbstractInsnNode r = first, after; r != i; r = after) {
                    after = r.getNext();
                    if (r.getOpcode() >= 0) m.instructions.remove(r);
                }
                replace(i, constant(v));
                if (text) counts.strings++;
                else counts.numbers++;
                changed = true;
            }
            return changed;
        }

        private boolean numeric(AbstractInsnNode i) {
            return i.getOpcode() == IALOAD || i.getOpcode() == LALOAD || i instanceof MethodInsnNode call && call.desc.matches(".*\\)[IJ]");
        }

        private boolean candidate(AbstractInsnNode i) {
            int op = i.getOpcode();
            if (i instanceof MethodInsnNode call) {
                if (call.desc.endsWith(")Ljava/lang/String;") || call.owner.equals("java/lang/String") && call.name.equals("<init>")) return true;
                return op == INVOKESTATIC && numeric(i) && decoder.test(call);
            }
            return op == AALOAD || op == IALOAD || op == LALOAD;
        }

        /** True for the things that make a constant expression worth decoding. Plain code is left as written. */
        private boolean hidden(AbstractInsnNode i) {
            if (i instanceof FieldInsnNode f) return scrambled && f.getOpcode() == GETSTATIC && f.desc.matches("\\[(Ljava/lang/String;|I|J)");
            if (!(i instanceof MethodInsnNode call)) return false;
            if (call.owner.startsWith("java/util/Base64") || call.owner.equals("javax/crypto/Cipher")) return true;
            if (call.owner.equals("java/lang/String")) return call.name.equals("<init>") && call.desc.startsWith("([") || call.name.equals("valueOf") && call.desc.startsWith("([C)");
            if (call.owner.equals("java/lang/StringBuilder")) return call.name.equals("reverse") || call.desc.startsWith("(C)");
            return call.getOpcode() == INVOKESTATIC && decoder.test(call);
        }

        /** Follows never-changing zeros through a local variable that is assigned once. */
        boolean locals() {
            if (opaque.isEmpty()) return false;
            boolean changed = false;
            int[] stores = new int[m.maxLocals + 2];
            for (AbstractInsnNode i : m.instructions) {
                if (i instanceof VarInsnNode v && v.getOpcode() >= ISTORE && v.getOpcode() <= ASTORE) {
                    stores[v.var]++;
                    if (v.getOpcode() == LSTORE || v.getOpcode() == DSTORE) stores[v.var + 1]++;
                } else if (i instanceof IincInsnNode v) stores[v.var]++;
            }
            int parameters = (Type.getArgumentsAndReturnSizes(m.desc) >> 2) - ((m.access & ACC_STATIC) != 0 ? 1 : 0);
            for (AbstractInsnNode i : m.instructions.toArray()) {
                if (!(i instanceof VarInsnNode v) || v.getOpcode() != ISTORE || v.var < parameters || stores[v.var] != 1) continue;
                AbstractInsnNode p = previous(i);
                if (p == null || !opaque.contains(p)) continue;
                for (AbstractInsnNode use : m.instructions.toArray()) {
                    if (!(use instanceof VarInsnNode l) || l.getOpcode() != ILOAD || l.var != v.var) continue;
                    AbstractInsnNode zero = new InsnNode(ICONST_0);
                    opaque.add(zero);
                    replace(use, zero);
                }
                replace(i, null, p);
                changed = true;
            }
            return changed;
        }

        boolean unreachable() {
            AbstractInsnNode[] code = m.instructions.toArray();
            Map<AbstractInsnNode, Integer> index = new IdentityHashMap<>();
            for (int i = 0; i < code.length; i++) index.put(code[i], i);
            boolean[] live = new boolean[code.length];
            ArrayDeque<Integer> todo = new ArrayDeque<>(List.of(0));
            Set<TryCatchBlockNode> waiting = Collections.newSetFromMap(new IdentityHashMap<>());
            waiting.addAll(m.tryCatchBlocks);
            while (!todo.isEmpty()) {
                while (!todo.isEmpty()) {
                    int at = todo.poll();
                    while (at < code.length && !live[at]) {
                        live[at] = true;
                        AbstractInsnNode i = code[at];
                        int op = i.getOpcode();
                        if (i instanceof JumpInsnNode j) todo.add(index.get(j.label));
                        else if (i instanceof TableSwitchInsnNode t) {
                            todo.add(index.get(t.dflt));
                            for (LabelNode l : t.labels) todo.add(index.get(l));
                        } else if (i instanceof LookupSwitchInsnNode t) {
                            todo.add(index.get(t.dflt));
                            for (LabelNode l : t.labels) todo.add(index.get(l));
                        }
                        if (op == GOTO || op == TABLESWITCH || op == LOOKUPSWITCH || op == ATHROW || op >= IRETURN && op <= RETURN) break;
                        at++;
                    }
                }
                waiting.removeIf(t -> {
                    if (!covers(t, code, live, index)) return false;
                    todo.add(index.get(t.handler));
                    return true;
                });
            }
            boolean changed = m.tryCatchBlocks.removeAll(waiting);
            boolean junk = false;
            for (int i = 0; i < code.length; i++) {
                if (live[i] || code[i] instanceof LabelNode) continue;
                int op = code[i].getOpcode();
                // Compilers that compute frames leave NOP and ATHROW in place of dead code.
                junk |= op > NOP && op != ATHROW;
                m.instructions.remove(code[i]);
                changed |= op >= 0;
            }
            if (junk) counts.branches++;
            return changed;
        }

        private boolean covers(TryCatchBlockNode t, AbstractInsnNode[] code, boolean[] live, Map<AbstractInsnNode, Integer> index) {
            for (int i = index.get(t.start); i < index.get(t.end); i++) if (live[i] && code[i].getOpcode() >= 0) return true;
            return false;
        }

        /** Handlers that only throw the same exception again do nothing, apart from confusing decompilers. */
        boolean traps() {
            int before = m.tryCatchBlocks.size();
            m.tryCatchBlocks.removeIf(t -> {
                AbstractInsnNode i = t.handler;
                while (i != null && i.getOpcode() < 0) i = i.getNext();
                return i != null && i.getOpcode() == ATHROW;
            });
            counts.traps += before - m.tryCatchBlocks.size();
            return before != m.tryCatchBlocks.size();
        }
    }
}
