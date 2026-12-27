package dev.unrat.engine.android;

import dev.unrat.engine.archive.ArchiveException;
import dev.unrat.engine.archive.Le;
import java.util.ArrayList;
import java.util.List;

/** Looks up texts and names in resources.arsc. */
public final class ResourceTable {
    private record Type(int pkg, int id, int start, int count, int entries, int flags, boolean standard, StringPool types, StringPool keys) {}

    private final byte[] b;
    private StringPool values;
    private final List<Type> types = new ArrayList<>();

    public ResourceTable(byte[] data) throws ArchiveException {
        b = data;
        try {
            if (Le.u16(b, 0) != 2) throw new ArchiveException("Not a resource table");
            int at = Le.u16(b, 2);
            while (at + 8 <= b.length) {
                int type = Le.u16(b, at);
                int size = Le.i32(b, at + 4);
                if (size < 8 || size > b.length - at) break;
                if (type == 1 && values == null) values = new StringPool(b, at);
                if (type == 0x0200) readPackage(at, size);
                at += size;
            }
        } catch (IndexOutOfBoundsException ex) {
            throw new ArchiveException("The resource table is damaged");
        }
        if (values == null) throw new ArchiveException("The resource table holds no texts");
    }

    private void readPackage(int start, int size) throws ArchiveException {
        int id = Le.i32(b, start + 8);
        StringPool names = new StringPool(b, start + Le.i32(b, start + 268));
        StringPool keys = new StringPool(b, start + Le.i32(b, start + 276));
        int at = start + Le.u16(b, start + 2);
        while (at + 8 <= start + size) {
            int type = Le.u16(b, at);
            int length = Le.i32(b, at + 4);
            if (length < 8 || length > start + size - at) break;
            if (type == 0x0201 && types.size() < 20_000) {
                int config = at + 20;
                boolean standard = true;
                int configSize = Math.min(Le.i32(b, config), 64);
                for (int i = 4; i < configSize; i++) standard &= b[config + i] == 0;
                types.add(new Type(id, b[at + 8] & 0xFF, at, Le.i32(b, at + 12), at + Le.i32(b, at + 16), b[at + 9] & 0xFF, standard, names, keys));
            }
            at += length;
        }
    }

    private int entry(Type t, int index) {
        int table = t.start + Le.u16(b, t.start + 2);
        if ((t.flags & 1) != 0) {
            for (int i = 0; i < t.count; i++) {
                if (Le.u16(b, table + i * 4) == index) return t.entries + Le.u16(b, table + i * 4 + 2) * 4;
            }
            return -1;
        }
        if (index >= t.count) return -1;
        if ((t.flags & 2) != 0) {
            int offset = Le.u16(b, table + index * 2);
            return offset == 0xFFFF ? -1 : t.entries + offset * 4;
        }
        int offset = Le.i32(b, table + index * 4);
        return offset == -1 ? -1 : t.entries + offset;
    }

    /** The text behind a resource id in the default language, or null. */
    public String text(int id) {
        return text(id, 0);
    }

    private String text(int id, int depth) {
        String other = null;
        try {
            for (Type t : types) {
                if (t.pkg != id >>> 24 || t.id != (id >> 16 & 0xFF)) continue;
                int at = entry(t, id & 0xFFFF);
                if (at < 0) continue;
                int flags = Le.u16(b, at + 2);
                int kind;
                int data;
                if ((flags & 8) != 0) {
                    kind = flags >> 8;
                    data = Le.i32(b, at + 4);
                } else if ((flags & 1) != 0) {
                    continue;
                } else {
                    kind = b[at + 11] & 0xFF;
                    data = Le.i32(b, at + 12);
                }
                String s = kind == 3 ? values.get(data) : kind == 1 && depth < 8 && data != id ? text(data, depth + 1) : kind >= 0x10 && kind <= 0x11 ? String.valueOf(data) : null;
                if (s == null) continue;
                if (t.standard) return s;
                if (other == null) other = s;
            }
        } catch (IndexOutOfBoundsException ex) {
            // A damaged table names nothing.
        }
        return other;
    }

    /** "string/app_name" for a resource id, or null. */
    public String name(int id) {
        try {
            for (Type t : types) {
                if (t.pkg != id >>> 24 || t.id != (id >> 16 & 0xFF)) continue;
                int at = entry(t, id & 0xFFFF);
                if (at < 0) continue;
                boolean compact = (Le.u16(b, at + 2) & 8) != 0;
                String key = t.keys.get(compact ? Le.u16(b, at) : Le.i32(b, at + 4));
                String type = t.types.get(t.id - 1);
                return key == null || type == null ? null : type + "/" + key;
            }
        } catch (IndexOutOfBoundsException ex) {
            // A damaged table names nothing.
        }
        return null;
    }
}
