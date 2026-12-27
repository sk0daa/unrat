package dev.unrat.engine.findings;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;

/** Finds many words in one pass over a text, without regard to case. Each group of words has a bit in the result. */
final class Words {
    private final int[] next;
    private final long[] groups;

    Words(List<String[]> words) {
        int most = 1;
        for (String[] g : words) for (String w : g) most += w.length();
        next = new int[most * 128];
        groups = new long[most];
        Arrays.fill(next, -1);
        int states = 1;
        for (int i = 0; i < words.size(); i++) {
            for (String w : words.get(i)) {
                int s = 0;
                for (int k = 0; k < w.length(); k++) {
                    int at = s * 128 + w.charAt(k);
                    if (next[at] < 0) next[at] = states++;
                    s = next[at];
                }
                groups[s] |= 1L << i;
            }
        }
        // Where to go on when a word breaks off (Aho and Corasick).
        int[] back = new int[states];
        Deque<Integer> queue = new ArrayDeque<>();
        for (int c = 0; c < 128; c++) {
            if (next[c] < 0) next[c] = 0;
            else queue.add(next[c]);
        }
        while (!queue.isEmpty()) {
            int s = queue.remove();
            groups[s] |= groups[back[s]];
            for (int c = 0; c < 128; c++) {
                int at = s * 128 + c;
                int other = next[back[s] * 128 + c];
                if (next[at] < 0) next[at] = other;
                else {
                    back[next[at]] = other;
                    queue.add(next[at]);
                }
            }
        }
    }

    long find(CharSequence text) {
        long found = 0;
        int s = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= 128) {
                s = 0;
                continue;
            }
            s = next[s * 128 + (c >= 'A' && c <= 'Z' ? c + 32 : c)];
            found |= groups[s];
        }
        return found;
    }
}
