package dev.unrat.engine.dotnet;

import static dev.unrat.engine.dotnet.ClrFile.*;

import dev.unrat.engine.bytecode.BytecodePrinter.Anchor;
import dev.unrat.engine.bytecode.BytecodePrinter.Listing;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** Lists the exact instructions of a .NET type. */
final class IlPrinter {
    private final ClrModule module;
    private final ClrFile file;
    private final StringBuilder out = new StringBuilder();
    private final List<Anchor> anchors = new ArrayList<>();
    private int line = 1;

    IlPrinter(ClrModule module) {
        this.module = module;
        file = module.file;
    }

    private void ln(String s) {
        out.append(s).append('\n');
        line++;
    }

    Listing print(int type) {
        ln("// .NET instruction listing. Offsets on the left are real offsets inside each method.");
        ln("// type " + file.type(TYPE_DEF << 24 | type).replace('/', '.'));
        int[] fields = file.range(TYPE_DEF, type, 4, FIELD);
        for (int f = fields[0]; f < fields[1]; f++) {
            ClrModule.Member m = module.member(FIELD << 24 | f);
            ln("  " + (m.field() == null ? "?" : m.field().shown()) + " " + m.name() + ";");
        }
        int[] methods = file.range(TYPE_DEF, type, 5, METHOD);
        for (int row = methods[0]; row < methods[1]; row++) {
            ClrModule.Member m = module.member(METHOD << 24 | row);
            ln("");
            anchors.add(new Anchor(m.name(), m.desc(), -1, line));
            ln("  " + (m.method() == null ? "?" : m.method().result().shown()) + " " + m.name() + "("
                    + (m.method() == null ? "" : String.join(", ", m.method().parameters().stream().map(Signature.Type::shown).toList())) + ")");
            if (m.library() != null) ln("    // calls " + m.name() + " in " + m.library());
            try {
                Il.Body body = Il.read(file, row);
                if (body == null) {
                    if (m.library() == null) ln("    // no code");
                    continue;
                }
                for (int i = 0; i < body.locals().size(); i++) ln("    // local " + i + ": " + body.locals().get(i).shown());
                for (Il.Handler h : body.handlers()) {
                    ln(String.format("    // %s from %04x to %04x handled from %04x to %04x", h.kind() == 0 ? "catch " + file.type(h.type()).replace('/', '.') : h.kind() == 2 ? "finally" : h.kind() == 1 ? "filter" : "fault",
                            h.from(), h.to(), h.start(), h.end()));
                }
                for (Il.Instruction i : body.code()) {
                    anchors.add(new Anchor(m.name(), m.desc(), i.offset(), line));
                    ln(String.format("    %04x  %-14s %s", i.offset(), i.name(), value(i)).stripTrailing());
                }
            } catch (IOException | IndexOutOfBoundsException ex) {
                ln("    // The instructions could not be read. They may be encrypted until the program runs.");
            }
        }
        return new Listing(out.toString(), anchors);
    }

    private String value(Il.Instruction i) {
        if (i.value() == null) return "";
        if (i.name().equals("ldstr")) return CSharp.quote(file.userText(i.number() & 0xFFFFFF));
        if (i.value() instanceof int[] targets) {
            List<String> out = new ArrayList<>();
            for (int t : targets) out.add(String.format("%04x", t));
            return "(" + String.join(", ", out) + ")";
        }
        if (Il.jumps(i.name())) return String.format("%04x", i.number());
        if (!Il.token(i.name())) return i.value().toString();
        int table = i.number() >>> 24;
        if (table == TYPE_DEF || table == TYPE_REF || table == TYPE_SPEC) return file.type(i.number()).replace('/', '.');
        ClrModule.Member m = module.member(i.number());
        String owner = m.library() != null ? "[" + m.library() + "] " : m.owner().replace('/', '.') + "::";
        return m.method() == null ? owner + m.name() + " : " + (m.field() == null ? "?" : m.field().shown())
                : m.method().result().shown() + " " + owner + m.name() + "(" + String.join(", ", m.method().parameters().stream().map(Signature.Type::shown).toList()) + ")";
    }
}
