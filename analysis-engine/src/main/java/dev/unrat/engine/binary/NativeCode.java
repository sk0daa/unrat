package dev.unrat.engine.binary;

import com.github.icedland.iced.x86.Code;
import com.github.icedland.iced.x86.FlowControl;
import com.github.icedland.iced.x86.Instruction;
import com.github.icedland.iced.x86.OpKind;
import com.github.icedland.iced.x86.dec.ByteArrayCodeReader;
import com.github.icedland.iced.x86.dec.Decoder;
import com.github.icedland.iced.x86.fmt.StringOutput;
import com.github.icedland.iced.x86.fmt.intel.IntelFormatter;
import dev.unrat.engine.archive.Le;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Text;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/** Reads x86 machine code far enough to say which function calls what and uses which text. */
public final class NativeCode {
    private static final long MOST_CODE = 96L << 20;
    private static final int MOST_FUNCTIONS = 20_000;

    private final PeFile pe;
    private final Map<Long, PeFile.Import> slots = new HashMap<>();
    private final Map<Long, PeFile.Import> stubs = new HashMap<>();
    private final Map<Long, String> names = new HashMap<>();
    private final Map<Long, Text> texts = new HashMap<>();
    /** Start and end of every function that was found. */
    private final TreeMap<Long, Long> functions = new TreeMap<>();
    /** True when there was too much code to read all of it. */
    public boolean partial;

    public NativeCode(PeFile pe, List<Text> found) {
        this.pe = pe;
        for (PeFile.Import i : pe.imports) slots.put(i.slot(), i);
        for (PeFile.Export e : pe.exports) names.putIfAbsent(e.address(), e.name());
        names.putIfAbsent(pe.entry, "start");
        for (Text t : found) {
            long rva = pe.address(t.offset());
            if (rva >= 0) texts.put(rva, t);
        }
    }

    public static boolean supports(PeFile pe) {
        return pe.machine == 0x14c || pe.machine == 0x8664;
    }

    private Decoder decoder(byte[] code, long rva) {
        Decoder d = new Decoder(pe.wide ? 64 : 32, new ByteArrayCodeReader(code));
        d.setIP(pe.base + rva);
        return d;
    }

    /** The functions that call into Windows or use a text. */
    public List<MethodInfo> scan() throws IOException {
        List<PeFile.Section> code = pe.sections.stream().filter(s -> s.executable() && s.size() > 0).toList();
        TreeSet<Long> starts = new TreeSet<>(names.keySet());
        if (pe.functions != null) {
            byte[] table = pe.at(pe.functions.offset(), (int) Math.min(pe.functions.size(), 64 << 20));
            for (int i = 0; i + 12 <= table.length; i += 12) {
                long from = Le.u32(table, i);
                if (from != 0 && pe.section(from) != null) starts.add(from);
            }
        }
        Map<Long, List<Object>> uses = new TreeMap<>();
        for (PeFile.Section s : code) stubs(s);
        long budget = MOST_CODE;
        for (PeFile.Section s : code) {
            for (long at = 0; at < s.size() && budget > 0; ) {
                int part = (int) Math.min(8 << 20, Math.min(budget, s.size() - at));
                byte[] bytes = pe.source.read(s.offset() + at, part);
                int used = sweep(bytes, s.address() + at, starts, uses);
                budget -= used;
                at += used;
            }
            if (budget <= 0) partial = true;
        }
        Map<Long, MethodInfo> methods = new TreeMap<>();
        for (var e : uses.entrySet()) {
            Long start = starts.floor(e.getKey());
            PeFile.Section s = pe.section(e.getKey());
            if (start == null || pe.section(start) != s) start = s.address();
            MethodInfo m = methods.get(start);
            if (m == null) {
                if (methods.size() >= MOST_FUNCTIONS) {
                    partial = true;
                    continue;
                }
                methods.put(start, m = new MethodInfo(name(start), "", 0));
                Long next = starts.higher(start);
                functions.put(start, next == null || next > s.address() + s.size() ? s.address() + s.size() : next);
            }
            int place = (int) pe.place(e.getKey());
            for (Object use : e.getValue()) {
                if (use instanceof PeFile.Import i) m.calls.add(new Call(i.library(), i.name(), "", place, -1, false));
                else if (use instanceof Text t) m.strings.add(new Text(t.value(), place, -1));
            }
        }
        methods.values().removeIf(m -> m.calls.isEmpty() && m.strings.isEmpty());
        return List.copyOf(methods.values());
    }

    /** Finds the small jumps through which compilers call into libraries. */
    private void stubs(PeFile.Section s) throws IOException {
        int part = 8 << 20;
        for (long at = 0; at < Math.min(s.size(), MOST_CODE); at += part) {
            byte[] b = pe.source.read(s.offset() + at, (int) Math.min(part + 8, s.size() - at));
            for (int i = 0; i + 6 <= b.length; i++) {
                if (b[i] != (byte) 0xFF || b[i + 1] != 0x25) continue;
                long rva = s.address() + at + i;
                long target = pe.wide ? rva + 6 + Le.i32(b, i + 2) : Le.u32(b, i + 2) - pe.base;
                PeFile.Import to = slots.get(target);
                if (to != null) stubs.put(rva, to);
            }
        }
    }

    public String name(long rva) {
        String known = names.get(rva);
        return known != null ? known : "sub_" + Long.toHexString(pe.base + rva);
    }

    /** Goes through code from start to end and returns how many bytes were read. */
    private int sweep(byte[] bytes, long rva, TreeSet<Long> starts, Map<Long, List<Object>> uses) {
        Decoder d = decoder(bytes, rva);
        Instruction x = new Instruction();
        long previous = -1;
        long end = d.getIP() + bytes.length;
        while (d.getIP() < end) {
            d.decode(x);
            long at = x.getIP() - pe.base;
            if (x.getCode() == Code.INVALID) continue;
            PeFile.Import direct = slot(x);
            int flow = x.getFlowControl();
            if (direct != null && flow == FlowControl.INDIRECT_CALL) use(uses, at, direct);
            else if (direct != null && flow == FlowControl.INDIRECT_BRANCH) {
                // Compilers also end a function with such a jump. A stub stands alone.
                if (previous >= 0 && !starts.contains(at)) use(uses, at, direct);
            } else if (direct != null) {
                // The address is kept to be called later.
                use(uses, at, direct);
            } else if (flow == FlowControl.CALL) {
                long target = x.getNearBranchTarget() - pe.base;
                if (pe.section(target) != null && pe.section(target).executable()) {
                    starts.add(target);
                    PeFile.Import stub = stubs.get(target);
                    if (stub != null) use(uses, at, stub);
                }
            }
            Text t = text(x);
            if (t != null) use(uses, at, t);
            previous = flow == FlowControl.RETURN || flow == FlowControl.INTERRUPT || flow == FlowControl.UNCONDITIONAL_BRANCH ? -1 : at;
        }
        return bytes.length;
    }

    private static void use(Map<Long, List<Object>> uses, long at, Object what) {
        uses.computeIfAbsent(at, k -> new ArrayList<>(1)).add(what);
    }

    private PeFile.Import slot(Instruction x) {
        for (int i = 0; i < x.getOpCount(); i++) {
            if (x.getOpKind(i) != OpKind.MEMORY) continue;
            if (x.isIPRelativeMemoryOperand()) return slots.get(x.getMemoryDisplacement64() - pe.base);
            if (!pe.wide && x.getMemoryBase() == 0 && x.getMemoryIndex() == 0) return slots.get(x.getMemoryDisplacement64() - pe.base);
        }
        return null;
    }

    private Text text(Instruction x) {
        if (x.isIPRelativeMemoryOperand()) return texts.get(x.getMemoryDisplacement64() - pe.base);
        if (pe.wide) return null;
        for (int i = 0; i < x.getOpCount(); i++) {
            if (x.getOpKind(i) == OpKind.IMMEDIATE32) return texts.get((x.getImmediate32() & 0xFFFFFFFFL) - pe.base);
        }
        return null;
    }

    /** Writes the instructions of a function. {@code line} receives the place in the file and the text of each. */
    public void print(MethodInfo m, int most, java.util.function.BiConsumer<Integer, String> line) throws IOException {
        Long start = functions.keySet().stream().filter(f -> name(f).equals(m.name)).findFirst().orElse(null);
        if (start == null) return;
        byte[] code = pe.at(start, (int) Math.min(functions.get(start) - start, 1 << 16));
        Decoder d = decoder(code, start);
        IntelFormatter f = new IntelFormatter();
        StringOutput out = new StringOutput();
        Instruction x = new Instruction();
        long end = d.getIP() + code.length;
        for (int n = 0; d.getIP() < end; n++) {
            if (n >= most) {
                line.accept(-1, "    // More instructions follow. Only the first " + most + " are shown.");
                return;
            }
            d.decode(x);
            f.format(x, out);
            String s = out.toStringAndReset();
            String note = "";
            PeFile.Import i = slot(x);
            long target = x.getFlowControl() == FlowControl.CALL ? x.getNearBranchTarget() - pe.base : -1;
            if (i == null && target >= 0) i = stubs.get(target);
            if (i != null) note = i.library() + " " + i.name();
            else if (target >= 0) note = name(target);
            Text t = text(x);
            if (t != null) note = dev.unrat.engine.findings.Redactor.redact(dev.unrat.engine.archive.ArchiveReader.printable(t.value()));
            if (note.length() > 160) note = note.substring(0, 160) + "...";
            line.accept((int) pe.place(x.getIP() - pe.base), String.format("    %x  %-46s%s", x.getIP(), s, note.isEmpty() ? "" : "  // " + note).stripTrailing());
        }
    }
}
