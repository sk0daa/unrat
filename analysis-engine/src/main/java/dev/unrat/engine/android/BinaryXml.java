package dev.unrat.engine.android;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.archive.Le;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;

/** Decodes the compiled XML that Android packages contain. */
public final class BinaryXml {
    private BinaryXml() {}

    /** {@code raw} is the typed value: a resource id for references, 0 or -1 for booleans. */
    public record Attribute(String name, String value, int type, int raw) {
        boolean reference() {
            return type == 1;
        }
    }

    public static final class Element {
        public final String name;
        public final List<Attribute> attributes = new ArrayList<>();
        public final List<Element> children = new ArrayList<>();
        String text;

        Element(String name) {
            this.name = name;
        }

        public Attribute attribute(String key) {
            for (Attribute a : attributes) if (a.name.equals(key) || a.name.equals("android:" + key)) return a;
            return null;
        }

        public String get(String key) {
            Attribute a = attribute(key);
            return a == null ? null : a.value;
        }

        public boolean is(String key, boolean otherwise) {
            String v = get(key);
            return v == null ? otherwise : v.equals("true");
        }

        public List<Element> all(String child) {
            return children.stream().filter(c -> c.name.equals(child)).toList();
        }
    }

    /** Names that packers blank out. Android itself goes by the number. */
    private static final Map<Integer, String> KNOWN = Map.ofEntries(
            Map.entry(0x01010001, "label"), Map.entry(0x01010002, "icon"), Map.entry(0x01010003, "name"), Map.entry(0x01010006, "permission"),
            Map.entry(0x01010009, "protectionLevel"), Map.entry(0x0101000e, "enabled"), Map.entry(0x0101000f, "debuggable"), Map.entry(0x01010010, "exported"),
            Map.entry(0x01010011, "process"), Map.entry(0x01010018, "authorities"), Map.entry(0x0101001c, "priority"), Map.entry(0x01010024, "value"),
            Map.entry(0x01010025, "resource"), Map.entry(0x01010202, "targetActivity"), Map.entry(0x0101020c, "minSdkVersion"), Map.entry(0x0101021b, "versionCode"),
            Map.entry(0x0101021c, "versionName"), Map.entry(0x01010270, "targetSdkVersion"), Map.entry(0x01010271, "maxSdkVersion"), Map.entry(0x01010280, "allowBackup"),
            Map.entry(0x01010281, "glEsVersion"), Map.entry(0x0101028e, "required"), Map.entry(0x010104ea, "extractNativeLibs"), Map.entry(0x010104ec, "usesCleartextTraffic"),
            Map.entry(0x01010527, "networkSecurityConfig"));

    private static final int LIMIT = 200_000;

    public static boolean looksLike(byte[] b) {
        return b.length >= 8 && b[0] == 3 && b[1] == 0 && b[2] == 8 && b[3] == 0;
    }

    public static Element parse(byte[] b) throws ArchiveException {
        try {
            return read(b);
        } catch (IndexOutOfBoundsException ex) {
            throw new ArchiveException("The compiled XML is damaged");
        }
    }

    private static Element read(byte[] b) throws ArchiveException {
        StringPool pool = null;
        int[] ids = {};
        Deque<Element> open = new ArrayDeque<>();
        Element root = null;
        int total = 0;
        int at = Le.u16(b, 2);
        while (at + 8 <= b.length) {
            int type = Le.u16(b, at);
            int header = Le.u16(b, at + 2);
            int size = Le.i32(b, at + 4);
            if (size < 8 || size > b.length - at) break;
            switch (type) {
                case 0x0001 -> {
                    if (pool == null) pool = new StringPool(b, at);
                }
                case 0x0180 -> {
                    ids = new int[(size - header) / 4];
                    for (int i = 0; i < ids.length; i++) ids[i] = Le.i32(b, at + header + i * 4);
                }
                case 0x0102 -> {
                    if (pool == null) throw new ArchiveException("The compiled XML has no string table");
                    if (++total > LIMIT) throw new ArchiveException("The compiled XML has too many elements", true);
                    int body = at + header;
                    Element e = new Element(text(pool.get(Le.i32(b, body + 4)), "unnamed"));
                    int first = body + Le.u16(b, body + 8);
                    int step = Math.max(20, Le.u16(b, body + 10));
                    int count = Le.u16(b, body + 12);
                    for (int i = 0; i < count; i++) {
                        int a = first + i * step;
                        int name = Le.i32(b, a + 4);
                        String known = name >= 0 && name < ids.length ? KNOWN.get(ids[name]) : null;
                        String own = text(pool.get(name), "attribute" + i);
                        boolean android = Le.i32(b, a) >= 0 || name >= 0 && name < ids.length && ids[name] >>> 24 == 1;
                        int kind = b[a + 15] & 0xFF;
                        int data = Le.i32(b, a + 16);
                        String raw = pool.get(Le.i32(b, a + 8));
                        e.attributes.add(new Attribute((android ? "android:" : "") + (known != null ? known : own),
                                value(kind, data, kind == 3 ? pool.get(data) : raw), kind, data));
                    }
                    if (open.isEmpty()) root = root == null ? e : root;
                    else open.peek().children.add(e);
                    open.push(e);
                }
                case 0x0103 -> {
                    if (!open.isEmpty()) open.pop();
                }
                case 0x0104 -> {
                    if (!open.isEmpty() && pool != null) open.peek().text = pool.get(Le.i32(b, at + header));
                }
                default -> {}
            }
            at += size;
        }
        if (root == null) throw new ArchiveException("The compiled XML holds no elements");
        return root;
    }

    private static String text(String s, String otherwise) {
        return s == null || s.isEmpty() ? otherwise : ArchiveReader.printable(s);
    }

    private static String value(int type, int data, String text) {
        return switch (type) {
            case 1 -> String.format("@0x%08x", data);
            case 2 -> String.format("?0x%08x", data);
            case 3 -> text == null ? "" : ArchiveReader.printable(text);
            case 4 -> String.valueOf(Float.intBitsToFloat(data));
            case 0x11 -> String.format("0x%x", data);
            case 0x12 -> data != 0 ? "true" : "false";
            case 0x1c, 0x1d, 0x1e, 0x1f -> String.format("#%08x", data);
            default -> type >= 0x10 && type <= 0x1f ? String.valueOf(data) : text != null ? ArchiveReader.printable(text) : String.format("0x%x", data);
        };
    }

    /** Writes the document as readable XML. Resource ids are replaced where the package names them. */
    public static String print(Element root, ResourceTable table) {
        StringBuilder out = new StringBuilder("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        print(out, root, table, 0);
        return out.toString();
    }

    private static void print(StringBuilder out, Element e, ResourceTable table, int depth) {
        if (depth > 200) return;
        String indent = "    ".repeat(Math.min(depth, 40));
        out.append(indent).append('<').append(e.name);
        for (Attribute a : e.attributes) {
            String v = a.value;
            if (a.reference() && table != null) {
                String name = table.name(a.raw);
                if (name != null) v = "@" + name;
            }
            out.append(e.attributes.size() > 1 ? "\n" + indent + "    " : " ").append(a.name).append("=\"").append(escape(v)).append('"');
        }
        if (e.children.isEmpty() && e.text == null) {
            out.append(" />\n");
            return;
        }
        out.append(">\n");
        if (e.text != null) out.append(indent).append("    ").append(escape(ArchiveReader.printable(e.text))).append('\n');
        for (Element c : e.children) print(out, c, table, depth + 1);
        out.append(indent).append("</").append(e.name).append(">\n");
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;");
    }
}
