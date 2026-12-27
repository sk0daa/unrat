package dev.unrat.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/** Builds small, harmless files in the formats of Android, Windows and Unity. Nothing here can do anything when run. */
public final class Binaries {
    private Binaries() {}

    private static ByteBuffer buffer(int size) {
        return ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static byte[] cut(ByteBuffer b) {
        byte[] out = new byte[b.position()];
        b.flip().get(out);
        return out;
    }

    private static void align(ByteBuffer b) {
        while (b.position() % 4 != 0) b.put((byte) 0);
    }

    /** Compiled Android XML. Lines are "&lt;name key=value key=value" to open an element and "/" to close it. */
    public static byte[] manifest(String... lines) {
        List<String> strings = new ArrayList<>();
        for (String l : lines) for (String part : l.replaceFirst("^<", "").split("[ =]")) if (!part.isEmpty() && !strings.contains(part)) strings.add(part);
        ByteBuffer b = buffer(1 << 16);
        b.putInt(0x00080003).putInt(0);
        ByteBuffer text = buffer(1 << 15);
        int[] at = new int[strings.size()];
        for (int i = 0; i < at.length; i++) {
            at[i] = text.position();
            text.putShort((short) strings.get(i).length()).put(strings.get(i).getBytes(StandardCharsets.UTF_16LE)).putShort((short) 0);
        }
        align(text);
        byte[] texts = cut(text);
        b.putInt(0x001C0001).putInt(28 + at.length * 4 + texts.length).putInt(at.length).putInt(0).putInt(0).putInt(28 + at.length * 4).putInt(0);
        for (int i : at) b.putInt(i);
        b.put(texts);
        List<String> open = new ArrayList<>();
        for (String l : lines) {
            if (l.equals("/")) {
                b.putInt(0x00100103).putInt(24).putInt(1).putInt(-1).putInt(-1).putInt(strings.indexOf(open.removeLast()));
                continue;
            }
            String[] parts = l.substring(1).split(" ");
            open.add(parts[0]);
            b.putInt(0x00100102).putInt(36 + 20 * (parts.length - 1)).putInt(1).putInt(-1).putInt(-1).putInt(strings.indexOf(parts[0]))
                    .putShort((short) 20).putShort((short) 20).putShort((short) (parts.length - 1)).putShort((short) 0).putShort((short) 0).putShort((short) 0);
            for (int i = 1; i < parts.length; i++) {
                String[] kv = parts[i].split("=");
                int value = strings.indexOf(kv[1]);
                boolean flag = kv[1].equals("true") || kv[1].equals("false");
                b.putInt(-1).putInt(strings.indexOf(kv[0])).putInt(value).putShort((short) 8).put((byte) 0).put((byte) (flag ? 0x12 : 3)).putInt(flag ? kv[1].equals("true") ? -1 : 0 : value);
            }
        }
        int size = b.position();
        b.putInt(4, size);
        return cut(b);
    }

    /** Android code with one class "x/Sender", whose only method would send a text message to nobody. */
    public static byte[] dex() {
        String manager = "Landroid/telephony/SmsManager;", object = "Ljava/lang/Object;", string = "Ljava/lang/String;", intent = "Landroid/app/PendingIntent;", own = "Lx/Sender;";
        List<String> strings = List.copyOf(new TreeSet<>(List.of(manager, object, string, intent, own, "V", "L", "VLLLLL", "getDefault", "hello", "send", "sendTextMessage")));
        List<String> types = List.copyOf(new TreeSet<>(List.of(manager, object, string, intent, own, "V")));
        ByteBuffer b = buffer(4096);
        int ids = 0x70, typeIds = ids + strings.size() * 4, protos = typeIds + types.size() * 4, methods = protos + 3 * 12, classes = methods + 3 * 8, data = classes + 32;
        b.position(data);
        int list = b.position();
        b.putInt(5);
        for (String t : List.of(string, string, string, intent, intent)) b.putShort((short) types.indexOf(t));
        align(b);
        int code = b.position();
        int[] units = {0x0071, 0, 0, 0x000C, 0x0112, 0x0212, 0x031A, strings.indexOf("hello"), 0x0412, 0x0512, 0x0674, 2, 0, 0x000E};
        b.putShort((short) 6).putShort((short) 0).putShort((short) 6).putShort((short) 0).putInt(0).putInt(units.length);
        for (int u : units) b.putShort((short) u);
        align(b);
        int classData = b.position();
        b.put((byte) 0).put((byte) 0).put((byte) 1).put((byte) 0).put((byte) 1).put((byte) 9);
        b.put((byte) (code & 0x7F | 0x80)).put((byte) (code >> 7));
        for (int i = 0; i < strings.size(); i++) {
            b.putInt(ids + i * 4, b.position());
            b.put((byte) strings.get(i).length()).put(strings.get(i).getBytes(StandardCharsets.UTF_8)).put((byte) 0);
        }
        int size = b.position();
        for (int i = 0; i < types.size(); i++) b.putInt(typeIds + i * 4, strings.indexOf(types.get(i)));
        int[][] proto = {{strings.indexOf("L"), types.indexOf(manager), 0}, {strings.indexOf("V"), types.indexOf("V"), 0}, {strings.indexOf("VLLLLL"), types.indexOf("V"), list}};
        for (int i = 0; i < 3; i++) for (int k = 0; k < 3; k++) b.putInt(protos + i * 12 + k * 4, proto[i][k]);
        Object[][] method = {{manager, 0, "getDefault"}, {own, 1, "send"}, {manager, 2, "sendTextMessage"}};
        for (int i = 0; i < 3; i++) {
            b.putShort(methods + i * 8, (short) types.indexOf((String) method[i][0])).putShort(methods + i * 8 + 2, (short) (int) method[i][1]).putInt(methods + i * 8 + 4, strings.indexOf((String) method[i][2]));
        }
        int[] def = {types.indexOf(own), 1, types.indexOf(object), 0, -1, 0, classData, 0};
        for (int i = 0; i < 8; i++) b.putInt(classes + i * 4, def[i]);
        b.position(0);
        b.put("dex\n035\0".getBytes(StandardCharsets.US_ASCII));
        int[] header = {size, 0x70, 0x12345678, 0, 0, 0, strings.size(), ids, types.size(), typeIds, 3, protos, 0, 0, 3, methods, 1, classes, size - data, data};
        b.position(32);
        for (int h : header) b.putInt(h);
        b.position(size);
        return cut(b);
    }

    /** A 64-bit Windows program that uses the given functions of kernel32.dll one after another. It holds the given texts. */
    public static byte[] pe(List<String> functions, String... texts) {
        ByteBuffer b = buffer(0x4000);
        int base = 0x1000, raw = 0x400;
        int table = 0x100, slots = 0x200, names = 0x400;
        b.position(raw + names);
        int[] at = new int[functions.size()];
        for (int i = 0; i < at.length; i++) {
            at[i] = b.position() - raw + base;
            b.putShort((short) 0).put(functions.get(i).getBytes(StandardCharsets.US_ASCII)).put((byte) 0);
        }
        int library = b.position() - raw + base;
        b.put("KERNEL32.dll\0".getBytes(StandardCharsets.US_ASCII));
        for (String t : texts) b.put((t + "\0").getBytes(StandardCharsets.US_ASCII));
        int end = (b.position() + 0x1FF) & ~0x1FF;
        for (int i = 0; i < at.length; i++) b.putLong(raw + slots + i * 8, at[i]);
        b.putInt(raw + table, base + slots).putInt(raw + table + 12, library).putInt(raw + table + 16, base + slots);
        b.position(raw);
        for (int i = 0; i < at.length; i++) b.putShort((short) 0x15FF).putInt(slots + i * 8 - (b.position() - raw) - 4);
        b.put((byte) 0xC3);
        b.position(0);
        b.put((byte) 'M').put((byte) 'Z').putInt(0x3C, 0x80);
        b.position(0x80);
        b.putInt(0x4550).putShort((short) 0x8664).putShort((short) 1).putInt(0).putInt(0).putInt(0).putShort((short) 0xF0).putShort((short) 0x22);
        int optional = b.position();
        b.putShort(optional, (short) 0x20B).putInt(optional + 16, base).putInt(optional + 20, base).putLong(optional + 24, 0x140000000L).putInt(optional + 32, 0x1000).putInt(optional + 36, 0x200)
                .putInt(optional + 56, 0x5000).putInt(optional + 60, raw).putShort(optional + 68, (short) 2).putInt(optional + 108, 16).putInt(optional + 112 + 8, base + table).putInt(optional + 112 + 12, 40);
        b.position(optional + 0xF0);
        b.put(".text\0\0\0".getBytes(StandardCharsets.US_ASCII)).putInt(end - raw).putInt(base).putInt(end - raw).putInt(raw).putInt(0).putInt(0).putInt(0).putInt(0x60000020);
        b.position(end);
        return cut(b);
    }

    /** The names that Unity stores for a game with one class of its own, "Game.Player", and one of .NET. */
    public static byte[] metadata(int version) {
        boolean counted = version >= 38;
        ByteBuffer names = buffer(1024);
        Map<String, Integer> at = new TreeMap<>();
        for (String s : List.of("", "Assembly-CSharp.dll", "mscorlib.dll", "Game", "Player", "Jump", "height", "speed", "System.Diagnostics", "Process", "Start")) {
            at.put(s, names.position());
            names.put(s.getBytes(StandardCharsets.UTF_8)).put((byte) 0);
        }
        byte[][] parts = new byte[31][0];
        int[] counts = new int[31];
        parts[2] = cut(names);
        String[] texts = {"hello", "https://example.invalid/score"};
        ByteBuffer index = buffer(64);
        for (int i = 0, from = 0; i < 2; from += texts[i++].length()) {
            if (!counted) index.putInt(texts[i].length());
            index.putInt(from);
        }
        if (counted) index.putInt(String.join("", texts).length());
        parts[0] = cut(index);
        parts[1] = String.join("", texts).getBytes(StandardCharsets.UTF_8);
        ByteBuffer method = buffer(256), type = buffer(256), image = buffer(256);
        for (int i = 0; i < 2; i++) {
            method.putInt(at.get(i == 0 ? "Jump" : "Start"));
            if (counted) method.putShort((short) i); else method.putInt(i);
            method.putInt(0);
            if (counted) method.putInt(0);
            method.putInt(i == 0 ? 0 : -1);
            if (counted) method.putShort((short) -1); else method.putInt(-1);
            method.putInt(0x06000001 + i).putShort((short) 6).putShort((short) 0).putShort((short) -1).putShort((short) (1 - i));
            type.putInt(at.get(i == 0 ? "Player" : "Process")).putInt(at.get(i == 0 ? "Game" : "System.Diagnostics")).putInt(0).putInt(-1).putInt(-1);
            if (counted) type.putShort((short) -1); else type.putInt(0).putInt(-1);
            type.putInt(1).putInt(i == 0 ? 0 : -1).putInt(i).putInt(-1).putInt(-1).putInt(-1).putInt(-1).putInt(-1).putInt(-1);
            for (int n : new int[] {1, 0, 1 - i, 0, 0, 0, 0, 0}) type.putShort((short) n);
            type.putInt(0).putInt(0x02000001 + i);
            image.putInt(at.get(i == 0 ? "Assembly-CSharp.dll" : "mscorlib.dll")).putInt(i);
            if (counted) image.putShort((short) i).putInt(1).putShort((short) -1); else image.putInt(i).putInt(1).putInt(-1);
            image.putInt(0).putInt(-1).putInt(1).putInt(0).putInt(0);
        }
        parts[5] = cut(method);
        parts[10] = cut(buffer(12).putInt(at.get("height")).putInt(0x08000001).putInt(0));
        parts[11] = cut(buffer(12).putInt(at.get("speed")).putInt(0).putInt(0x04000001));
        parts[19] = cut(type);
        parts[20] = cut(image);
        for (int i : new int[] {0, 5, 19, 20}) counts[i] = 2;
        counts[0] = 3;
        counts[1] = 2;
        counts[10] = counts[11] = 1;
        ByteBuffer b = buffer(4096);
        b.putInt(0xFAB11BAF).putInt(version);
        int step = counted ? 12 : 8;
        int start = 8 + 31 * step;
        for (int i = 0; i < 31; i++) {
            b.putInt(8 + i * step, start).putInt(12 + i * step, parts[i].length);
            if (counted) b.putInt(16 + i * step, counts[i]);
            b.position(start);
            b.put(parts[i]);
            align(b);
            start = b.position();
        }
        return cut(b);
    }

    /** The archive format of Electron programs. */
    public static byte[] asar(String path, String text) throws IOException {
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        byte[] json = ("{\"files\":{\"" + path + "\":{\"size\":" + body.length + ",\"offset\":\"0\"}}}").getBytes(StandardCharsets.UTF_8);
        int padded = (json.length + 3) & ~3;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(cut(buffer(16).putInt(4).putInt(padded + 8).putInt(padded + 4).putInt(json.length)));
        out.write(json);
        out.write(new byte[padded - json.length]);
        out.write(body);
        return out.toByteArray();
    }

    /** An app that asks for text messages, starts with the device and names a class that is not there. */
    public static Map<String, byte[]> app() {
        return new TreeMap<>(Map.of("classes.dex", dex(), "AndroidManifest.xml", manifest(
                "<manifest package=x.sample versionName=1.2", "<uses-permission name=android.permission.SEND_SMS", "/", "<uses-permission name=android.permission.INTERNET", "/",
                "<uses-feature name=android.hardware.vr.headtracking required=true", "/",
                "<application label=Sample name=x.Hidden debuggable=true",
                "<activity name=x.Sender exported=true", "<intent-filter", "<action name=android.intent.action.MAIN", "/", "<category name=android.intent.category.LAUNCHER", "/", "/", "/",
                "<receiver name=x.Sender exported=true", "<intent-filter", "<action name=android.intent.action.BOOT_COMPLETED", "/", "/", "/",
                "<service name=x.Sender permission=android.permission.BIND_ACCESSIBILITY_SERVICE", "/", "/", "/")));
    }
}
