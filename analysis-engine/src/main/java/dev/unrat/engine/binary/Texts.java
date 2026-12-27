package dev.unrat.engine.binary;

import dev.unrat.engine.archive.ByteSource;
import dev.unrat.engine.models.ClassInfo.Text;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;

/** Finds readable texts in compiled files. */
public final class Texts {
    private static final int CHUNK = 4 << 20;
    private static final int OVERLAP = 8192;
    private static final int LONGEST = 4096;
    private static final int LIMIT = 40_000;

    /** Texts with their place in the file. Those that {@code matters} accepts are always kept. */
    public final List<Text> kept = new ArrayList<>();
    /** The number of further texts that were left out to save memory. */
    public int skipped;
    private final Set<String> seen = new HashSet<>();
    private final Predicate<String> matters;
    private int plain;

    private Texts(Predicate<String> matters) {
        this.matters = matters;
    }

    /** {@code wide} also looks for the two-byte texts that Windows programs use. */
    public static Texts find(ByteSource source, long from, long to, boolean wide, Predicate<String> matters) throws IOException {
        Texts t = new Texts(matters);
        for (long at = from; at < to; at += CHUNK) {
            int length = (int) Math.min(CHUNK + OVERLAP, to - at);
            byte[] b = source.read(at, length);
            int stop = (int) Math.min(CHUNK, to - at);
            t.single(b, at, stop);
            if (wide) t.wide(b, at, stop);
        }
        return t;
    }

    private static boolean printable(int c) {
        return c >= 0x20 && c < 0x7F || c == '\t';
    }

    private void single(byte[] b, long base, int stop) {
        int start = -1;
        for (int i = 0; i <= b.length; i++) {
            boolean ok = i < b.length && printable(b[i] & 0xFF);
            if (ok && start < 0) {
                if (i >= stop) return;
                start = i;
            } else if (start >= 0 && (!ok || i - start >= LONGEST)) {
                // A text that began in the part before was read there already.
                if (i - start >= 5 && (start > 0 || base == 0)) add(new String(b, start, i - start, StandardCharsets.US_ASCII), base + start);
                start = -1;
            }
        }
    }

    private void wide(byte[] b, long base, int stop) {
        for (int parity = 0; parity < 2; parity++) {
            int start = -1;
            for (int i = parity; i + 1 <= b.length; i += 2) {
                boolean ok = i + 1 < b.length && b[i + 1] == 0 && printable(b[i] & 0xFF);
                if (ok && start < 0) {
                    if (i >= stop) break;
                    start = i;
                } else if (start >= 0 && (!ok || i - start >= LONGEST * 2)) {
                    if (i - start >= 10) add(new String(b, start, i - start, StandardCharsets.UTF_16LE), base + start);
                    start = -1;
                }
            }
        }
    }

    private void add(String s, long at) {
        if (at > Integer.MAX_VALUE) return;
        boolean important = matters.test(s);
        if (!important && (s.length() < 6 || !wordy(s))) return;
        if (!important && plain >= LIMIT) {
            skipped++;
            return;
        }
        if (!seen.add(s)) return;
        if (!important) plain++;
        kept.add(new Text(s, (int) at, -1));
    }

    /** Leaves out machine code that happens to look like text. */
    private static boolean wordy(String s) {
        int letters = 0;
        int run = 0;
        int best = 0;
        for (int i = 0; i < s.length(); i++) {
            if (Character.isLetterOrDigit(s.charAt(i))) {
                letters++;
                best = Math.max(best, ++run);
            } else {
                run = 0;
            }
        }
        return best >= 4 && letters * 10 >= s.length() * 6;
    }
}
