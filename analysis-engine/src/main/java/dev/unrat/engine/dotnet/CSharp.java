package dev.unrat.engine.dotnet;

import static dev.unrat.engine.dotnet.ClrFile.*;

import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.decompiler.SourceDecompiler.Source;
import dev.unrat.engine.decompiler.SourceDecompiler.Token;
import dev.unrat.engine.dotnet.Flow.Step;
import dev.unrat.engine.dotnet.Signature.Type;
import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Writes C# that says what the instructions of a type do. Jumps that do not fit a C# statement stay visible as goto,
 * so nothing is hidden, but the result is for reading and not for compiling.
 */
final class CSharp {
    /** Symbols are marked in the text while it is put together, and taken out again at the end. */
    private static final char OPEN = '\uE000';
    private static final char MIDDLE = '\uE001';
    private static final char CLOSE = '\uE002';

    private static final int ATOM = 0;
    private static final int UNARY = 1;
    private static final int BINARY = 2;

    /** {@code fixed} is true when the value cannot change before it is used. */
    private record Value(String text, int level, String desc, Long number, boolean fixed, boolean function) {
        static Value of(String text, String desc) {
            return new Value(text, ATOM, desc, null, false, false);
        }

        String inner() {
            return level == ATOM ? text : "(" + text + ")";
        }

        boolean bool() {
            return "Z".equals(desc);
        }
    }

    private static final class At {
        final int offset;
        final Step step;

        At(int offset, Step step) {
            this.offset = offset;
            this.step = step;
        }
    }

    private final ClrModule module;
    private final ClrFile file;
    private final List<Token> symbols = new ArrayList<>();
    private final StringBuilder out = new StringBuilder();

    // What belongs to the method that is being written.
    private ClrModule.Member own;
    private List<String> arguments;
    private List<Type> argumentTypes;
    private List<Type> locals;
    private ArrayDeque<Value> stack;
    private List<At> steps;
    private int temporaries;
    private int at;

    CSharp(ClrModule module) {
        this.module = module;
        file = module.file;
    }

    static String quote(String s) {
        return "\"" + clean(ArchiveReader.printable(s).replace("\\u", "\u0001").replace("\\", "\\\\").replace("\u0001", "\\u").replace("\"", "\\\"")) + "\"";
    }

    private String mark(String text, String kind, boolean declared, String owner, String name, String desc) {
        symbols.add(new Token(0, 0, kind, declared, owner, name, desc));
        return "" + OPEN + (symbols.size() - 1) + MIDDLE + text + CLOSE;
    }

    /** A type by its full name, shown short. */
    private String type(String name, boolean declared) {
        return mark(name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('$')) + 1), "c", declared, name, null, null);
    }

    private String shown(Type t) {
        String owner = t.desc().replace("[", "");
        if (!owner.startsWith("L") || owner.startsWith("LSystem/")) return t.shown();
        String name = owner.substring(1, owner.length() - 1);
        String plain = Signature.named(name).shown();
        int i = t.shown().indexOf(plain);
        return i < 0 ? t.shown() : t.shown().substring(0, i) + type(name, false) + t.shown().substring(i + plain.length());
    }

    Source write(String id, int type) {
        String name = file.type(TYPE_DEF << 24 | type);
        int slash = name.lastIndexOf('/');
        out.append("// Recovered from .NET instructions. Names of local variables and comments are not stored in the program.\n");
        if (slash > 0) out.append("namespace ").append(name.substring(0, slash).replace('/', '.')).append("\n{\n");
        type(type, slash > 0 ? 1 : 0, 0);
        if (slash > 0) out.append("}\n");
        return finish(id);
    }

    private void line(int indent, String s) {
        out.append("    ".repeat(Math.min(indent, 40))).append(s).append('\n');
    }

    private void type(int t, int indent, int depth) {
        String name = file.type(TYPE_DEF << 24 | t);
        int flags = file.get(TYPE_DEF, t, 0);
        int parent = file.coded(TYPE_DEF, t, 3);
        String base = (parent & 0xFFFFFF) == 0 ? "" : file.type(parent);
        boolean isEnum = base.equals("System/Enum");
        String kind = (flags & 0x20) != 0 ? "interface " : isEnum ? "enum " : base.equals("System/ValueType") ? "struct "
                : base.equals("System/MulticastDelegate") ? "delegate class " : "class ";
        int visibility = flags & 7;
        String head = (visibility == 1 || visibility == 2 ? "public " : visibility == 3 ? "private " : visibility == 4 ? "protected " : "internal ")
                + ((flags & 0x180) == 0x180 ? "static " : (flags & 0x80) != 0 && (flags & 0x20) == 0 ? "abstract " : (flags & 0x100) != 0 && kind.equals("class ") ? "sealed " : "");
        List<String> bases = new ArrayList<>();
        if (!base.isEmpty() && !isEnum && !base.equals("System/Object") && !base.equals("System/ValueType") && !base.equals("System/MulticastDelegate")) bases.add(type(base, false));
        for (int i : module.interfaces(t)) bases.add(type(file.type(i), false));
        line(indent, head + kind + type(name, true) + (bases.isEmpty() ? "" : " : " + String.join(", ", bases)));
        line(indent, "{");
        int[] fields = file.range(TYPE_DEF, t, 4, FIELD);
        for (int f = fields[0]; f < fields[1]; f++) {
            ClrModule.Member m = module.member(FIELD << 24 | f);
            int a = file.get(FIELD, f, 0);
            String value = module.constant(FIELD << 24 | f);
            String title = mark(m.name(), "f", true, m.owner(), m.name(), m.desc());
            if (isEnum) {
                if ((a & 0x40) != 0) line(indent + 1, title + (value == null ? "" : " = " + clean(value)) + ",");
                continue;
            }
            line(indent + 1, access(a) + ((a & 0x40) != 0 ? "const " : (a & 0x10) != 0 ? "static " : "") + ((a & 0x20) != 0 ? "readonly " : "")
                    + (m.field() == null ? "object" : shown(m.field())) + " " + title + (value == null ? "" : " = " + clean(value)) + ";");
        }
        int[] methods = file.range(TYPE_DEF, t, 5, METHOD);
        boolean first = fields[0] >= fields[1];
        for (int row = methods[0]; row < methods[1]; row++) {
            if (!first) out.append('\n');
            first = false;
            method(row, indent + 1, name, (flags & 0x20) != 0);
        }
        if (depth < 16) {
            for (int inner : module.inside(t)) {
                if (inner == t) continue;
                if (!first) out.append('\n');
                first = false;
                type(inner, indent + 1, depth + 1);
            }
        }
        line(indent, "}");
    }

    private static String access(int flags) {
        return switch (flags & 7) {
            case 6 -> "public ";
            case 5 -> "protected internal ";
            case 4 -> "protected ";
            case 3, 2 -> "internal ";
            default -> "private ";
        };
    }

    private void method(int row, int indent, String type, boolean inInterface) {
        own = module.member(METHOD << 24 | row);
        int flags = file.get(METHOD, row, 2);
        String[] outside = module.outside(row);
        if (own.method() == null) {
            line(indent, "// A method could not be read because its description is damaged.");
            return;
        }
        Map<Integer, String> names = new HashMap<>();
        int[] range = file.range(METHOD, row, 5, PARAM);
        for (int p = range[0]; p < range[1]; p++) names.put(file.get(PARAM, p, 1), file.text(PARAM, p, 2));
        arguments = new ArrayList<>();
        argumentTypes = new ArrayList<>();
        if (own.method().instance()) {
            arguments.add("this");
            argumentTypes.add(Signature.named(type));
        }
        List<String> declared = new ArrayList<>();
        for (int i = 0; i < own.method().parameters().size(); i++) {
            Type p = own.method().parameters().get(i);
            String n = names.getOrDefault(i + 1, "");
            if (n.isEmpty()) n = "arg" + i;
            arguments.add(n);
            argumentTypes.add(p);
            declared.add(shown(p) + " " + n);
        }
        if (outside != null) line(indent, "[DllImport(" + quote(outside[0]) + (own.name().equals(file.text(METHOD, row, 3)) ? "" : ", EntryPoint = " + quote(own.name())) + ")]");
        boolean constructor = own.name().equals("<init>") || own.name().equals("<clinit>");
        String shownName = constructor ? type.substring(Math.max(type.lastIndexOf('/'), type.lastIndexOf('$')) + 1) : own.name();
        String head = (inInterface || own.name().equals("<clinit>") ? "" : access(flags)) + ((flags & 0x10) != 0 ? "static " : "") + (outside != null ? "extern " : "")
                + ((flags & 0x400) != 0 && !inInterface ? "abstract " : (flags & 0x40) != 0 && !inInterface ? (flags & 0x100) != 0 ? "virtual " : "override " : "")
                + (constructor ? "" : shown(own.method().result()) + " ") + mark(shownName, "m", true, own.owner(), own.name(), own.desc()) + "(" + String.join(", ", declared) + ")";
        Il.Body body;
        try {
            body = Il.read(file, row);
        } catch (IOException | IndexOutOfBoundsException ex) {
            line(indent, head);
            line(indent, "{");
            line(indent + 1, "// The instructions could not be read. They may be encrypted until the program runs.");
            line(indent, "}");
            return;
        }
        if (body == null) {
            line(indent, head + ";");
            return;
        }
        line(indent, head);
        line(indent, "{");
        int before = out.length();
        int marks = symbols.size();
        try {
            for (int i = 0; i < body.locals().size(); i++) line(indent + 1, shown(body.locals().get(i)) + " " + local(i) + ";");
            List<Step> code = statements(body);
            if (own.method().result().none() && !code.isEmpty() && "return;".equals(code.getLast().text)) code.removeLast();
            print(code, indent + 1);
        } catch (RuntimeException | StackOverflowError ex) {
            out.setLength(before);
            symbols.subList(marks, symbols.size()).clear();
            line(indent + 1, "// This method could not be written as C#. The instruction view shows what it does.");
        }
        line(indent, "}");
    }

    private static String local(int i) {
        return "v" + i;
    }

    private void print(List<Step> list, int indent) {
        for (Step s : list) {
            if (s.mark) {
                line(Math.max(0, indent - 1), label(s.target) + ":");
            } else if (s.jumps()) {
                line(indent, (s.condition == null ? "" : "if (" + s.condition + ") ") + "goto " + label(s.target) + ";");
            } else if (s.body != null) {
                boolean chain = s.text.equals("else") && s.body.size() < 3 && !s.body.isEmpty() && s.body.getFirst().body != null && s.body.getFirst().text.startsWith("if (")
                        && (s.body.size() == 1 || "else".equals(s.body.get(1).text));
                if (chain) {
                    line(indent, "else " + s.body.getFirst().text);
                    line(indent, "{");
                    print(s.body.getFirst().body, indent + 1);
                    line(indent, "}");
                    print(s.body.subList(1, s.body.size()), indent);
                    continue;
                }
                line(indent, s.text);
                line(indent, "{");
                print(s.body, indent + 1);
                line(indent, "}");
            } else {
                line(indent, s.text);
            }
        }
    }

    private static String label(int offset) {
        return String.format("IL_%04x", offset);
    }

    private void emit(Step s) {
        steps.add(new At(at, s));
    }

    private void emit(String s) {
        settle();
        emit(Step.line(s + ";"));
    }

    /** Values that wait on the stack are kept in variables when something happens before they are used. */
    private void settle() {
        if (stack.isEmpty() || stack.stream().allMatch(Value::fixed)) return;
        List<Value> all = new ArrayList<>(stack);
        stack.clear();
        for (int i = all.size() - 1; i >= 0; i--) stack.push(all.get(i).fixed() ? all.get(i) : keep(all.get(i)));
    }

    private Value keep(Value v) {
        if (v.function) return v;
        String name = "t" + ++temporaries;
        emit(Step.line("var " + name + " = " + v.text + ";"));
        return new Value(name, ATOM, v.desc, null, true, false);
    }

    /** Where paths meet, values on the stack go by names that depend on their position only. */
    private void meet() {
        List<Value> all = new ArrayList<>(stack);
        stack.clear();
        for (int i = all.size() - 1; i >= 0; i--) {
            String name = "stack" + (all.size() - 1 - i);
            if (!all.get(i).text.equals(name)) emit(Step.line(name + " = " + all.get(i).text + ";"));
            stack.push(new Value(name, ATOM, all.get(i).desc, null, true, false));
        }
    }

    private Value pop() {
        return stack.isEmpty() ? new Value("/* missing value */", ATOM, null, null, true, false) : stack.pop();
    }

    private void push(String text, int level, String desc) {
        stack.push(new Value(text, level, desc, null, false, false));
    }

    private void number(long n, String desc) {
        stack.push(new Value(String.valueOf(n), n < 0 ? UNARY : ATOM, desc, n, true, false));
    }

    /** Writes numbers as true or false where one of those is meant. */
    private static String as(Value v, String desc) {
        if ("Z".equals(desc) && v.number != null) return v.number == 0 ? "false" : "true";
        if ("C".equals(desc) && v.number != null && v.number > 31 && v.number < 127) return "'" + (v.number == '\'' || v.number == '\\' ? "\\" : "") + (char) (long) v.number + "'";
        return v.text;
    }

    private List<Step> statements(Il.Body body) {
        stack = new ArrayDeque<>();
        steps = new ArrayList<>();
        locals = body.locals();
        temporaries = 0;
        TreeMap<Integer, Integer> targets = new TreeMap<>();
        for (Il.Instruction i : body.code()) {
            if (i.value() instanceof int[] all) for (int t : all) targets.put(t, -1);
            else if (Il.jumps(i.name())) targets.put(i.number(), -1);
        }
        Map<Integer, Il.Handler> starts = new HashMap<>();
        for (Il.Handler h : body.handlers()) starts.put(h.start(), h);
        boolean open = true;
        for (Il.Instruction i : body.code()) {
            at = i.offset();
            Il.Handler h = starts.get(at);
            if (h != null) {
                stack.clear();
                if (h.kind() < 2) stack.push(new Value("e", ATOM, "L" + (h.kind() == 0 ? file.type(h.type()) : "System/Exception") + ";", null, true, false));
                open = true;
            }
            if (targets.containsKey(at)) {
                if (open) {
                    if (h == null) meet();
                } else {
                    stack.clear();
                    for (int n = 0; n < targets.get(at); n++) stack.push(new Value("stack" + n, ATOM, null, null, true, false));
                }
                emit(Step.mark(at));
            } else if (!open) {
                stack.clear();
            }
            open = instruction(i, targets);
        }
        // The end of a part protected by "try" can lie behind the last instruction.
        return Flow.tidy(nest(0, Integer.MAX_VALUE, body.handlers(), new int[] {0}));
    }

    private List<Step> nest(int from, int to, List<Il.Handler> handlers, int[] next) {
        List<Step> list = new ArrayList<>();
        while (next[0] < steps.size() && steps.get(next[0]).offset < to) {
            int here = steps.get(next[0]).offset;
            Il.Handler outer = handlers.stream().filter(h -> h.from() >= from && h.from() <= here && h.to() <= to && h.to() > here).max(Comparator.comparingInt(Il.Handler::to)).orElse(null);
            if (outer == null) {
                list.add(steps.get(next[0]++).step);
                continue;
            }
            // Handlers of one part follow each other. What lies inside them can again be protected.
            List<Il.Handler> rest = handlers.stream().filter(h -> !(h.from() == outer.from() && h.to() == outer.to())).toList();
            // Jumps that lead to the first line lead to the whole part.
            while (next[0] < steps.size() && steps.get(next[0]).offset == here && steps.get(next[0]).step.mark) list.add(steps.get(next[0]++).step);
            list.add(Step.block("try", nest(outer.from(), outer.to(), rest, next)));
            handlers.stream().filter(h -> h.from() == outer.from() && h.to() == outer.to()).sorted(Comparator.comparingInt(Il.Handler::start)).forEach(h -> {
                while (next[0] < steps.size() && steps.get(next[0]).offset < h.start()) list.add(steps.get(next[0]++).step);
                String title = switch (h.kind()) {
                    case 0 -> "catch (" + type(file.type(h.type()), false) + " e)";
                    case 1 -> "catch (Exception e) // with a condition, which is written in front";
                    case 2 -> "finally";
                    default -> "catch // only when something went wrong";
                };
                list.add(Step.block(title, nest(h.start(), h.end(), rest, next)));
            });
            handlers = rest;
        }
        return list;
    }

    private void binary(String sign) {
        Value b = pop();
        Value a = pop();
        push(a.inner() + " " + sign + " " + b.inner(), BINARY, a.desc != null && !"Z".equals(a.desc) ? a.desc : b.desc);
    }

    private String compare(String sign) {
        Value b = pop();
        Value a = pop();
        if (b.number != null && a.bool() && (sign.equals("==") || sign.equals("!="))) {
            return b.number == 0 == sign.equals("==") ? Flow.not(a.text) : a.text;
        }
        // Comparing references "greater than null" is how compilers write "is not null".
        if (sign.equals(">") && b.text.equals("null")) sign = "!=";
        return a.inner() + " " + sign + " " + (b.number != null ? as(b, a.desc) : b.inner());
    }

    private String truth(Value v, boolean wanted) {
        if (v.bool() || v.level == BINARY && v.desc != null && v.desc.equals("Z")) return wanted ? v.text : Flow.not(v.text);
        boolean number = v.desc != null && (v.desc.length() == 1 || v.desc.matches("LSystem/(U?Int(16|32|64|Ptr)|Byte);"));
        return v.inner() + (wanted ? " != " : " == ") + (number ? "0" : "null");
    }

    private boolean jump(int to, String condition, TreeMap<Integer, Integer> targets) {
        if (!stack.isEmpty()) {
            meet();
            targets.put(to, stack.size());
        } else {
            targets.put(to, 0);
        }
        emit(Step.jump(to, condition));
        return condition != null;
    }

    private static final Map<String, String> SIGNS = Map.ofEntries(Map.entry("add", "+"), Map.entry("sub", "-"), Map.entry("mul", "*"), Map.entry("div", "/"), Map.entry("rem", "%"),
            Map.entry("and", "&"), Map.entry("or", "|"), Map.entry("xor", "^"), Map.entry("shl", "<<"), Map.entry("shr", ">>"));

    private static final Map<String, String> COMPARE = Map.of("beq", "==", "bne", "!=", "bge", ">=", "bgt", ">", "ble", "<=", "blt", "<");

    private static final Map<String, String[]> NUMBERS = Map.ofEntries(Map.entry("i1", new String[] {"sbyte", "B"}), Map.entry("u1", new String[] {"byte", "LSystem/Byte;"}),
            Map.entry("i2", new String[] {"short", "S"}), Map.entry("u2", new String[] {"ushort", "LSystem/UInt16;"}), Map.entry("i4", new String[] {"int", "I"}),
            Map.entry("u4", new String[] {"uint", "LSystem/UInt32;"}), Map.entry("i8", new String[] {"long", "J"}), Map.entry("u8", new String[] {"ulong", "LSystem/UInt64;"}),
            Map.entry("r4", new String[] {"float", "F"}), Map.entry("r8", new String[] {"double", "D"}), Map.entry("i", new String[] {"IntPtr", "LSystem/IntPtr;"}),
            Map.entry("u", new String[] {"UIntPtr", "LSystem/UIntPtr;"}), Map.entry("r", new String[] {"double", "D"}), Map.entry("ref", new String[] {"object", null}));

    /** Returns whether the next instruction can follow this one. */
    private boolean instruction(Il.Instruction i, TreeMap<Integer, Integer> targets) {
        String name = i.name();
        String[] parts = name.split("\\.");
        String word = parts[0];
        switch (word) {
            case "nop", "break", "unaligned", "volatile", "tail", "constrained", "no", "readonly" -> {}
            case "ldarg" -> {
                int n = index(i, parts);
                String text = n < arguments.size() ? arguments.get(n) : "arg" + n;
                stack.push(new Value(text, ATOM, n < argumentTypes.size() ? argumentTypes.get(n).desc() : null, null, text.equals("this"), false));
            }
            case "ldarga" -> push(i.number() < arguments.size() ? arguments.get(i.number()) : "arg" + i.number(), ATOM, i.number() < argumentTypes.size() ? argumentTypes.get(i.number()).desc() : null);
            case "starg" -> {
                Value v = pop();
                emit((i.number() < arguments.size() ? arguments.get(i.number()) : "arg" + i.number()) + " = " + v.text);
            }
            case "ldloc" -> {
                int n = index(i, parts);
                push(local(n), ATOM, n < locals.size() ? locals.get(n).desc() : null);
            }
            case "ldloca" -> push(local(i.number()), ATOM, i.number() < locals.size() ? locals.get(i.number()).desc() : null);
            case "stloc" -> {
                int n = index(i, parts);
                Value v = pop();
                emit(local(n) + " = " + as(v, n < locals.size() ? locals.get(n).desc() : null));
            }
            case "ldnull" -> stack.push(new Value("null", ATOM, null, null, true, false));
            case "ldc" -> {
                if (i.value() instanceof Float f) stack.push(new Value(f + "f", f < 0 ? UNARY : ATOM, "F", null, true, false));
                else if (i.value() instanceof Double d) stack.push(new Value(String.valueOf(d), d < 0 ? UNARY : ATOM, "D", null, true, false));
                else if (i.value() instanceof Number n) number(n.longValue(), name.equals("ldc.i8") ? "J" : "I");
                else number(parts[2].equals("m1") ? -1 : Integer.parseInt(parts[2]), "I");
            }
            case "ldstr" -> stack.push(new Value(quote(file.userText(i.number() & 0xFFFFFF)), ATOM, "LSystem/String;", null, true, false));
            case "dup" -> {
                Value v = pop();
                if (!v.fixed) v = keep(v);
                stack.push(v);
                stack.push(v);
            }
            case "pop" -> {
                Value v = pop();
                if (v.text.endsWith(")") && !v.fixed) emit(v.text);
            }
            case "call", "callvirt", "newobj", "calli" -> call(i);
            case "ret" -> {
                boolean none = own.method().result().none();
                if (none) emit(Step.line("return;"));
                else emit(Step.line("return " + as(pop(), own.method().result().desc()) + ";"));
                return false;
            }
            case "br" -> {
                return jump(i.number(), null, targets);
            }
            case "leave" -> {
                stack.clear();
                return jump(i.number(), null, targets);
            }
            case "brtrue", "brfalse" -> {
                return jump(i.number(), truth(pop(), word.equals("brtrue")), targets);
            }
            case "beq", "bne", "bge", "bgt", "ble", "blt" -> {
                return jump(i.number(), compare(name.startsWith("bne") ? "!=" : COMPARE.get(word)), targets);
            }
            case "ceq" -> push(compare("=="), BINARY, "Z");
            case "cgt" -> push(compare(">"), BINARY, "Z");
            case "clt" -> push(compare("<"), BINARY, "Z");
            case "switch" -> {
                Value v = pop();
                if (!v.fixed) v = keep(v);
                int[] all = (int[]) i.value();
                for (int n = 0; n < all.length; n++) jump(all[n], v.inner() + " == " + n, targets);
            }
            case "add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr" -> binary(SIGNS.get(word));
            case "neg" -> push("-" + pop().inner(), UNARY, "I");
            case "not" -> push("~" + pop().inner(), UNARY, "I");
            case "conv" -> {
                String[] to = NUMBERS.get(parts[1].equals("ovf") ? parts[2] : parts[1]);
                Value v = pop();
                if (v.number != null && (to[1].equals("J") || to[1].equals("I"))) number(v.number, to[1]);
                else push("(" + to[0] + ")" + v.inner(), UNARY, to[1]);
            }
            case "castclass", "unbox" -> {
                Value v = pop();
                String t = file.type(i.number());
                push("(" + type(t, false) + ")" + v.inner(), UNARY, "L" + t + ";");
            }
            case "isinst" -> {
                Value v = pop();
                String t = file.type(i.number());
                push(v.inner() + " as " + type(t, false), BINARY, "L" + t + ";");
            }
            case "box", "refanyval", "mkrefany", "refanytype", "ckfinite" -> {}
            case "ldfld", "ldflda" -> {
                Value v = pop();
                ClrModule.Member m = module.member(i.number());
                push(v.inner() + "." + mark(m.name(), "f", false, m.owner(), m.name(), m.desc()), ATOM, m.desc());
            }
            case "ldsfld", "ldsflda" -> {
                ClrModule.Member m = module.member(i.number());
                push(type(m.owner(), false) + "." + mark(m.name(), "f", false, m.owner(), m.name(), m.desc()), ATOM, m.desc());
            }
            case "stfld" -> {
                Value v = pop();
                Value on = pop();
                ClrModule.Member m = module.member(i.number());
                emit(on.inner() + "." + mark(m.name(), "f", false, m.owner(), m.name(), m.desc()) + " = " + as(v, m.desc()));
            }
            case "stsfld" -> {
                Value v = pop();
                ClrModule.Member m = module.member(i.number());
                emit(type(m.owner(), false) + "." + mark(m.name(), "f", false, m.owner(), m.name(), m.desc()) + " = " + as(v, m.desc()));
            }
            case "newarr" -> {
                Value v = pop();
                String t = file.type(i.number());
                push("new " + (t.startsWith("System/") ? simple(t) : type(t, false)) + "[" + v.text + "]", ATOM, "[L" + t + ";");
            }
            case "ldlen" -> push(pop().inner() + ".Length", ATOM, "I");
            case "ldelem", "ldelema" -> {
                Value n = pop();
                Value a = pop();
                push(a.inner() + "[" + n.text + "]", ATOM, a.desc != null && a.desc.startsWith("[") ? a.desc.substring(1) : null);
            }
            case "stelem" -> {
                Value v = pop();
                Value n = pop();
                Value a = pop();
                emit(a.inner() + "[" + n.text + "] = " + as(v, a.desc != null && a.desc.startsWith("[") ? a.desc.substring(1) : null));
            }
            case "ldind", "ldobj" -> {
                Value v = pop();
                stack.push(new Value(v.text, v.level, v.desc, null, false, false));
            }
            case "stind", "stobj" -> {
                Value v = pop();
                Value to = pop();
                emit(to.inner() + " = " + v.text);
            }
            case "initobj" -> emit(pop().inner() + " = default");
            case "ldtoken" -> {
                int table = i.number() >>> 24;
                String text = table == TYPE_DEF || table == TYPE_REF || table == TYPE_SPEC ? "typeof(" + type(file.type(i.number()), false) + ")"
                        : "/* data of */ " + module.member(i.number()).name();
                stack.push(new Value(text, ATOM, null, null, true, false));
            }
            case "ldftn", "ldvirtftn" -> {
                if (word.equals("ldvirtftn")) pop();
                ClrModule.Member m = module.member(i.number());
                stack.push(new Value(mark(m.name(), "m", false, m.owner(), m.name(), m.desc()), ATOM, m.method() != null && !m.method().instance() ? m.owner() : null, null, true, true));
            }
            case "throw" -> {
                emit(Step.line("throw " + pop().text + ";"));
                return false;
            }
            case "rethrow" -> {
                emit(Step.line("throw;"));
                return false;
            }
            case "endfinally", "endfilter", "jmp" -> {
                if (word.equals("jmp")) emit("// continues in " + module.member(i.number()).name());
                stack.clear();
                return false;
            }
            case "sizeof" -> push("sizeof(" + type(file.type(i.number()), false) + ")", ATOM, "I");
            case "localloc" -> push("stackalloc byte[" + pop().text + "]", ATOM, null);
            case "arglist" -> push("__arglist", ATOM, null);
            case "cpblk", "initblk" -> {
                Value n = pop();
                Value v = pop();
                Value to = pop();
                emit((word.equals("cpblk") ? "CopyMemory(" : "FillMemory(") + to.text + ", " + v.text + ", " + n.text + ")");
            }
            case "cpobj" -> {
                Value v = pop();
                Value to = pop();
                emit(to.inner() + " = " + v.text);
            }
            default -> throw new IllegalStateException(name);
        }
        return true;
    }

    private static int index(Il.Instruction i, String[] parts) {
        return i.value() != null ? i.number() : Integer.parseInt(parts[1]);
    }

    private static String simple(String t) {
        return switch (t) {
            case "System/String" -> "string";
            case "System/Object" -> "object";
            case "System/Byte" -> "byte";
            case "System/Int32" -> "int";
            case "System/Char" -> "char";
            default -> t.substring(t.lastIndexOf('/') + 1);
        };
    }

    private void call(Il.Instruction i) {
        ClrModule.Member m = module.member(i.number());
        if (m.method() == null) throw new IllegalStateException();
        boolean made = i.name().equals("newobj");
        String pointer = i.name().equals("calli") ? pop().inner() : null;
        List<Type> types = m.method().parameters();
        List<Value> values = new ArrayList<>();
        for (int n = types.size() - 1; n >= 0; n--) values.add(pop());
        Collections.reverse(values);
        List<String> args = new ArrayList<>();
        for (int n = 0; n < values.size(); n++) {
            String prefix = types.get(n).shown().startsWith("ref ") ? "ref " : "";
            args.add(prefix + as(values.get(n), types.get(n).desc()));
        }
        String result = m.method().result().desc();
        if (made) {
            // A delegate is made from an object and one of its methods.
            if (values.size() == 2 && values.get(1).function) {
                Value on = values.get(0);
                String target = on.text.equals("null") && values.get(1).desc != null ? type(values.get(1).desc, false) : on.inner();
                push("new " + type(m.owner(), false) + "(" + target + "." + values.get(1).text + ")", ATOM, "L" + m.owner() + ";");
            } else {
                push("new " + type(m.owner(), false) + "(" + String.join(", ", args) + ")", ATOM, "L" + m.owner() + ";");
            }
            return;
        }
        Value on = m.method().instance() && pointer == null ? pop() : null;
        String text;
        int level = ATOM;
        String name = m.name();
        String member = on == null ? type(m.owner(), false) + "." : on.text.equals("this") && i.name().equals("call") && !m.owner().equals(own.owner()) ? "base." : on.inner() + ".";
        if (pointer != null) {
            text = pointer + "(" + String.join(", ", args) + ")";
        } else if (name.equals("<init>")) {
            // Calling the constructor of the parent class with no arguments is what happens anyway.
            if (on != null && on.text.equals("this")) {
                if (args.isEmpty() && !m.owner().equals(own.owner())) return;
                text = (m.owner().equals(own.owner()) ? "this" : "base") + "(" + String.join(", ", args) + ")";
            } else {
                emit((on == null ? "" : on.inner()) + " = new " + type(m.owner(), false) + "(" + String.join(", ", args) + ")");
                return;
            }
        } else if (name.startsWith("get_") && args.isEmpty()) {
            text = member + mark(name.substring(4), "m", false, m.owner(), name, m.desc());
        } else if (name.equals("get_Item") || name.equals("get_Chars")) {
            text = (on == null ? member : on.inner()) + "[" + String.join(", ", args) + "]";
        } else if (name.startsWith("set_") && args.size() == 1) {
            emit(member + mark(name.substring(4), "m", false, m.owner(), name, m.desc()) + " = " + args.get(0));
            return;
        } else if ((name.startsWith("add_") || name.startsWith("remove_")) && args.size() == 1) {
            emit(member + mark(name.substring(name.indexOf('_') + 1), "m", false, m.owner(), name, m.desc()) + (name.startsWith("add_") ? " += " : " -= ") + args.get(0));
            return;
        } else if ((name.equals("op_Equality") || name.equals("op_Inequality")) && args.size() == 2) {
            text = values.get(0).inner() + (name.equals("op_Equality") ? " == " : " != ") + values.get(1).inner();
            level = BINARY;
        } else if (name.equals("op_Implicit") && args.size() == 1) {
            text = args.get(0);
            level = values.get(0).level;
        } else if (name.equals("Concat") && m.owner().equals("System/String") && args.size() > 1 && !types.get(0).desc().startsWith("[")) {
            text = String.join(" + ", values.stream().map(Value::inner).toList());
            level = BINARY;
        } else {
            text = member + mark(name, "m", false, m.library() == null ? m.owner() : m.library(), name, m.desc())
                    + (m.arguments().isEmpty() ? "" : "<" + String.join(", ", m.arguments()) + ">") + "(" + String.join(", ", args) + ")";
        }
        if (m.method().result().none()) emit(text);
        else push(text, level, result);
    }

    /** Takes the marks out of the text and notes where they were. */
    private Source finish(String id) {
        StringBuilder text = new StringBuilder(out.length());
        List<Token> tokens = new ArrayList<>();
        ArrayDeque<int[]> open = new ArrayDeque<>();
        for (int i = 0; i < out.length(); i++) {
            char c = out.charAt(i);
            if (c == OPEN) {
                int end = out.indexOf(String.valueOf(MIDDLE), i);
                open.push(new int[] {Integer.parseInt(out.substring(i + 1, end)), text.length()});
                i = end;
            } else if (c == CLOSE) {
                int[] o = open.pop();
                Token t = symbols.get(o[0]);
                tokens.add(new Token(o[1], text.length() - o[1], t.type(), t.declaration(), t.owner(), t.name(), t.desc()));
            } else {
                text.append(c);
            }
        }
        return new Source(id, text.toString(), tokens, null, null);
    }
}
