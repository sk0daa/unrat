package dev.unrat.engine.archive;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Identifies content by leading bytes, independent of the file name. */
public final class FileKind {
    private FileKind() {}

    private static final Map<String, Set<String>> EXPECTED = Map.ofEntries(
            Map.entry("png", Set.of("png")), Map.entry("jpg", Set.of("jpeg")), Map.entry("jpeg", Set.of("jpeg")),
            Map.entry("gif", Set.of("gif")), Map.entry("ogg", Set.of("ogg")), Map.entry("wav", Set.of("riff")),
            Map.entry("zip", Set.of("zip")), Map.entry("jar", Set.of("zip")), Map.entry("class", Set.of("class")),
            Map.entry("dll", Set.of("pe")), Map.entry("exe", Set.of("pe")), Map.entry("so", Set.of("elf")),
            Map.entry("dylib", Set.of("macho")), Map.entry("jnilib", Set.of("macho")),
            Map.entry("ttf", Set.of("font")), Map.entry("otf", Set.of("font")), Map.entry("gz", Set.of("gzip")));

    private static final Set<String> TEXT = Set.of(
            "json", "toml", "txt", "properties", "xml", "mf", "lang", "cfg", "conf", "md", "accesswidener", "mcmeta",
            "yml", "yaml", "csv", "vsh", "fsh", "glsl", "json5", "ini", "info", "sf", "html", "css", "js", "svg",
            "mcfunction", "kotlin_module", "version", "classtweaker");

    public static String extension(String path) {
        String name = path.substring(path.lastIndexOf('/') + 1);
        int dot = name.lastIndexOf('.');
        return dot < 0 ? "" : name.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    /** Returns a short type name; "text" or "binary" when no signature matches. */
    public static String detect(byte[] h) {
        if (starts(h, 0x89, 'P', 'N', 'G')) return "png";
        if (starts(h, 0xFF, 0xD8, 0xFF)) return "jpeg";
        if (starts(h, 'G', 'I', 'F', '8')) return "gif";
        if (starts(h, 'O', 'g', 'g', 'S')) return "ogg";
        if (starts(h, 'R', 'I', 'F', 'F')) return "riff";
        if (ArchiveReader.looksLikeZip(h)) return "zip";
        if (starts(h, 0xCA, 0xFE, 0xBA, 0xBE)) {
            // Mach-O universal binaries share this magic; their next word is a small architecture count.
            return h.length >= 8 && h[4] == 0 && h[5] == 0 && h[6] == 0 && (h[7] & 0xFF) < 30 ? "macho" : "class";
        }
        if (starts(h, 0x7F, 'E', 'L', 'F')) return "elf";
        if (starts(h, 'M', 'Z') && h.length > 64) return "pe";
        if (starts(h, 0xCF, 0xFA, 0xED, 0xFE) || starts(h, 0xCE, 0xFA, 0xED, 0xFE)) return "macho";
        if (starts(h, 0x1F, 0x8B)) return "gzip";
        if (starts(h, 'R', 'a', 'r', '!')) return "rar";
        if (starts(h, '7', 'z', 0xBC, 0xAF)) return "7z";
        if (starts(h, 0xFD, '7', 'z', 'X', 'Z')) return "xz";
        if (starts(h, 0x28, 0xB5, 0x2F, 0xFD)) return "zstd";
        if (starts(h, 0, 1, 0, 0, 0) || starts(h, 'O', 'T', 'T', 'O')) return "font";
        return isText(h) ? "text" : "binary";
    }

    /** True when the content contradicts what the extension promises. */
    public static boolean mismatch(String extension, String kind) {
        Set<String> expected = EXPECTED.get(extension);
        if (expected != null) return !expected.contains(kind);
        if (TEXT.contains(extension)) return !kind.equals("text") && !kind.equals("binary");
        return false;
    }

    public static boolean isExecutable(String kind) {
        return kind.equals("pe") || kind.equals("elf") || kind.equals("macho");
    }

    public static boolean isArchive(String kind) {
        return Set.of("zip", "gzip", "rar", "7z", "xz", "zstd").contains(kind);
    }

    private static boolean isText(byte[] h) {
        if (h.length == 0) return true;
        int odd = 0;
        for (byte b : h) {
            int c = b & 0xFF;
            if (c == 0) return false;
            if (c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != '\f') odd++;
        }
        if (odd * 50 > h.length) return false;
        String s = new String(h, StandardCharsets.UTF_8);
        long broken = s.chars().filter(c -> c == 0xFFFD).count();
        return broken * 20 <= s.length() + 40L;
    }

    /** Shannon entropy in bits per byte. */
    public static double entropy(byte[] data) {
        if (data.length == 0) return 0;
        int[] counts = new int[256];
        for (byte b : data) counts[b & 0xFF]++;
        double sum = 0;
        for (int c : counts) {
            if (c > 0) {
                double p = c / (double) data.length;
                sum -= p * Math.log(p) / Math.log(2);
            }
        }
        return sum;
    }

    private static boolean starts(byte[] h, int... magic) {
        if (h.length < magic.length) return false;
        for (int i = 0; i < magic.length; i++) if ((h[i] & 0xFF) != magic[i]) return false;
        return true;
    }
}
