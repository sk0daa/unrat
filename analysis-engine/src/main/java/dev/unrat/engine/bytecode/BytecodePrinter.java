package dev.unrat.engine.bytecode;

import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.models.ClassInfo;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Label;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InnerClassNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

/** Renders a class as an annotated JVM instruction listing keyed by real bytecode offsets. */
public final class BytecodePrinter {
    /** Maps a method and bytecode offset to its 1-based line in {@code text}. */
    public record Anchor(String method, String desc, int offset, int line) {}

    public record Listing(String text, List<Anchor> anchors) {}

    private static final String[] OPCODES = opcodes();

    private final StringBuilder out = new StringBuilder();
    private final List<Anchor> anchors = new ArrayList<>();
    private int line = 1;

    private BytecodePrinter() {}

    public static Listing print(byte[] bytes, ClassInfo info) {
        BytecodePrinter printer = new BytecodePrinter();
        try {
            printer.listing(bytes);
        } catch (RuntimeException | StackOverflowError ex) {
            printer.out.setLength(0);
            printer.anchors.clear();
            printer.line = 1;
            printer.fallback(info, ex);
        }
        return new Listing(printer.out.toString(), printer.anchors);
    }

    private void ln(String s) {
        out.append(s).append('\n');
        line++;
    }

    private void listing(byte[] bytes) {
        ClassNode node = new ClassNode();
        Map<MethodNode, Map<Integer, Integer>> offsets = new IdentityHashMap<>();
        ClassScanner.OffsetReader reader = new ClassScanner.OffsetReader(bytes);
        reader.accept(new ClassNodeWithOffsets(node, reader, offsets), ClassReader.SKIP_FRAMES);

        ln("// JVM bytecode listing. Offsets on the left are real bytecode offsets.");
        ln("// class file version " + ClassScanner.major(bytes) + "." + ((bytes[4] & 0xFF) << 8 | bytes[5] & 0xFF)
                + javaName(ClassScanner.major(bytes)));
        ln("// size " + bytes.length + " bytes" + (node.sourceFile == null ? "" : ", declared source " + quote(node.sourceFile)));
        for (AnnotationNode a : all(node.visibleAnnotations, node.invisibleAnnotations)) ln("@" + dots(a.desc));
        StringBuilder head = new StringBuilder(flags(node.access & ~Opcodes.ACC_SUPER, 'C'));
        head.append((node.access & Opcodes.ACC_INTERFACE) != 0 ? "interface " : "class ").append(node.name.replace('/', '.'));
        if (node.superName != null) head.append(" extends ").append(node.superName.replace('/', '.'));
        if (!node.interfaces.isEmpty()) head.append(" implements ").append(String.join(", ", node.interfaces).replace('/', '.'));
        ln(ArchiveReader.printable(head.toString()) + " {");
        for (InnerClassNode i : node.innerClasses) ln("  // inner class " + ArchiveReader.printable(i.name));
        if (!node.fields.isEmpty()) ln("");
        for (FieldNode f : node.fields) {
            ln("  " + flags(f.access, 'F') + dots(f.desc) + " " + ArchiveReader.printable(f.name)
                    + (f.value == null ? "" : " = " + constant(f.value)) + ";");
        }
        for (MethodNode m : node.methods) method(m, offsets.getOrDefault(m, Map.of()));
        ln("}");
    }

    private void method(MethodNode m, Map<Integer, Integer> offsets) {
        ln("");
        for (AnnotationNode a : all(m.visibleAnnotations, m.invisibleAnnotations)) ln("  @" + dots(a.desc));
        anchors.add(new Anchor(m.name, m.desc, -1, line));
        ln("  " + flags(m.access, 'M') + ArchiveReader.printable(m.name) + ArchiveReader.printable(m.desc)
                + (m.exceptions.isEmpty() ? "" : " throws " + String.join(", ", m.exceptions).replace('/', '.')) + " {");
        if (m.instructions.size() > 0) ln("    // max stack " + m.maxStack + ", max locals " + m.maxLocals);
        Map<Label, Integer> labels = new IdentityHashMap<>();
        for (AbstractInsnNode n : m.instructions) {
            if (n instanceof JumpInsnNode j) name(labels, j.label);
            if (n instanceof TableSwitchInsnNode t) { t.labels.forEach(l -> name(labels, l)); name(labels, t.dflt); }
            if (n instanceof LookupSwitchInsnNode t) { t.labels.forEach(l -> name(labels, l)); name(labels, t.dflt); }
        }
        for (TryCatchBlockNode t : m.tryCatchBlocks) { name(labels, t.start); name(labels, t.end); name(labels, t.handler); }
        int index = 0;
        for (AbstractInsnNode n : m.instructions) {
            if (n instanceof LabelNode l) {
                if (labels.containsKey(l.getLabel())) ln("   L" + labels.get(l.getLabel()) + ":");
            } else if (n instanceof LineNumberNode l) {
                ln("    // line " + l.line);
            } else if (n.getOpcode() >= 0) {
                int offset = offsets.getOrDefault(index++, -1);
                anchors.add(new Anchor(m.name, m.desc, offset, line));
                ln(String.format("    %5s  %-16s%s", offset < 0 ? "" : offset + "", OPCODES[n.getOpcode()], operands(n, labels)).stripTrailing());
            }
        }
        for (TryCatchBlockNode t : m.tryCatchBlocks) {
            ln("    // try L" + labels.get(t.start.getLabel()) + "..L" + labels.get(t.end.getLabel()) + " -> L"
                    + labels.get(t.handler.getLabel()) + " catch " + (t.type == null ? "any" : t.type.replace('/', '.')));
        }
        ln("  }");
    }

    private static void name(Map<Label, Integer> labels, LabelNode l) {
        labels.putIfAbsent(l.getLabel(), labels.size());
    }

    private static String operands(AbstractInsnNode n, Map<Label, Integer> labels) {
        String s = switch (n) {
            case VarInsnNode v -> "" + v.var;
            case IntInsnNode i -> "" + i.operand;
            case IincInsnNode i -> i.var + " by " + i.incr;
            case TypeInsnNode t -> t.desc;
            case FieldInsnNode f -> f.owner + "." + f.name + " : " + f.desc;
            case MethodInsnNode m -> m.owner + "." + m.name + m.desc;
            case LdcInsnNode l -> constant(l.cst);
            case JumpInsnNode j -> "L" + labels.get(j.label.getLabel());
            case MultiANewArrayInsnNode m -> m.desc + " dims " + m.dims;
            case InvokeDynamicInsnNode d -> {
                StringBuilder b = new StringBuilder(d.name).append(d.desc).append("  bootstrap ").append(handle(d.bsm));
                for (Object a : d.bsmArgs) b.append(", ").append(constant(a));
                yield b.toString();
            }
            case TableSwitchInsnNode t -> {
                StringBuilder b = new StringBuilder("{");
                for (int i = 0; i < t.labels.size(); i++) b.append(' ').append(t.min + i).append(":L").append(labels.get(t.labels.get(i).getLabel()));
                yield b.append(" default:L").append(labels.get(t.dflt.getLabel())).append(" }").toString();
            }
            case LookupSwitchInsnNode t -> {
                StringBuilder b = new StringBuilder("{");
                for (int i = 0; i < t.labels.size(); i++) b.append(' ').append(t.keys.get(i)).append(":L").append(labels.get(t.labels.get(i).getLabel()));
                yield b.append(" default:L").append(labels.get(t.dflt.getLabel())).append(" }").toString();
            }
            default -> "";
        };
        return ArchiveReader.printable(s);
    }

    private static String handle(Handle h) {
        return h.getOwner() + "." + h.getName() + h.getDesc();
    }

    private static String constant(Object value) {
        return switch (value) {
            case String s -> quote(s);
            case Handle h -> handle(h);
            case Type t -> t.getDescriptor();
            case Long l -> l + "L";
            case Float f -> f + "f";
            default -> String.valueOf(value);
        };
    }

    private static String quote(String s) {
        String cut = s.length() > 4096 ? s.substring(0, 4096) + "... (" + s.length() + " characters)" : s;
        return "\"" + ArchiveReader.printable(cut.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")) + "\"";
    }

    private void fallback(ClassInfo info, Throwable cause) {
        ln("// This class could not be disassembled (" + cause.getClass().getSimpleName() + ").");
        ln("// The entries below were recovered directly from its constant pool.");
        ln("class " + ArchiveReader.printable(info.name.replace('/', '.')) + " {");
        for (ClassInfo.MethodInfo m : info.methods) {
            for (ClassInfo.Text t : m.strings) ln("  string  " + quote(t.value()));
            for (ClassInfo.Call c : m.calls) ln("  method  " + ArchiveReader.printable(c.owner() + "." + c.name() + c.desc()));
        }
        for (String r : info.references) ln("  class   " + ArchiveReader.printable(r));
        ln("}");
    }

    private static List<AnnotationNode> all(List<AnnotationNode> a, List<AnnotationNode> b) {
        List<AnnotationNode> r = new ArrayList<>();
        if (a != null) r.addAll(a);
        if (b != null) r.addAll(b);
        return r;
    }

    private static String dots(String desc) {
        return ArchiveReader.printable(Type.getType(desc).getClassName());
    }

    public static String flags(int access, char target) {
        StringBuilder b = new StringBuilder();
        String[] names = {"public", "private", "protected", "static", "final",
                target == 'M' ? "synchronized" : "", target == 'F' ? "volatile" : target == 'M' ? "bridge" : "",
                target == 'F' ? "transient" : target == 'M' ? "varargs" : "", target == 'M' ? "native" : "", "",
                "abstract", target == 'M' ? "strictfp" : "", "synthetic", target == 'C' ? "annotation" : "", target == 'C' ? "enum" : ""};
        for (int i = 0; i < names.length; i++) if ((access >> i & 1) != 0 && !names[i].isEmpty()) b.append(names[i]).append(' ');
        return b.toString();
    }

    private static String javaName(int major) {
        return major >= 49 ? " (Java " + (major - 44) + ")" : major >= 45 ? " (Java 1." + (major - 44) + ")" : "";
    }

    private static String[] opcodes() {
        String[] names = new String[256];
        java.util.Arrays.fill(names, "unknown");
        boolean started = false;
        for (java.lang.reflect.Field f : Opcodes.class.getFields()) {
            if (f.getName().equals("NOP")) started = true;
            if (!started || f.getType() != int.class) continue;
            try {
                int value = f.getInt(null);
                if (value >= 0 && value < 256) names[value] = f.getName().toLowerCase(java.util.Locale.ROOT);
            } catch (IllegalAccessException ignored) {
                // Opcodes only declares public constants.
            }
        }
        return names;
    }
}
