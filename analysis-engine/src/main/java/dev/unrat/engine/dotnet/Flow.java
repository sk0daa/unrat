package dev.unrat.engine.dotnet;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Turns jumps into if, else and while where that says the same thing. Other jumps stay visible. */
final class Flow {
    private Flow() {}

    /** One line, a mark, a jump, or a block with a heading. */
    static final class Step {
        /** Text of a line, or the heading of a block. */
        String text;
        /** Set for marks and jumps. */
        int target = -1;
        boolean mark;
        String condition;
        List<Step> body;

        static Step line(String text) {
            Step s = new Step();
            s.text = text;
            return s;
        }

        static Step mark(int at) {
            Step s = new Step();
            s.mark = true;
            s.target = at;
            return s;
        }

        static Step jump(int to, String condition) {
            Step s = new Step();
            s.target = to;
            s.condition = condition;
            return s;
        }

        static Step block(String heading, List<Step> body) {
            Step s = new Step();
            s.text = heading;
            s.body = body;
            return s;
        }

        boolean jumps() {
            return target >= 0 && !mark;
        }
    }

    static List<Step> tidy(List<Step> steps) {
        List<Step> out = new ArrayList<>(steps);
        Map<Integer, Integer> uses = new HashMap<>();
        count(out, uses, 1);
        for (int round = 0; round < 60; round++) if (!pass(out, uses)) break;
        clean(out, uses);
        return out;
    }

    private static void count(List<Step> steps, Map<Integer, Integer> uses, int by) {
        for (Step s : steps) {
            if (s.jumps()) uses.merge(s.target, by, Integer::sum);
            if (s.body != null) count(s.body, uses, by);
        }
    }

    private static int find(List<Step> steps, int target, int from) {
        for (int i = from; i < steps.size(); i++) if (steps.get(i).mark && steps.get(i).target == target) return i;
        return -1;
    }

    /** True when nothing outside of a part jumps to a mark inside it. */
    private static boolean closed(List<Step> steps, int from, int to, Map<Integer, Integer> uses) {
        Map<Integer, Integer> inside = new HashMap<>();
        List<Step> part = steps.subList(from, to);
        count(part, inside, 1);
        for (Step s : part) if (s.mark && !uses.getOrDefault(s.target, 0).equals(inside.getOrDefault(s.target, 0))) return false;
        return true;
    }

    private static boolean pass(List<Step> steps, Map<Integer, Integer> uses) {
        boolean changed = false;
        // From the end, so that inner parts are done before the ones around them.
        for (int i = steps.size() - 1; i >= 0; i--) {
            if (i >= steps.size()) continue;
            Step s = steps.get(i);
            if (s.body != null) {
                changed |= pass(s.body, uses);
                continue;
            }
            if (!s.jumps()) continue;
            int end = find(steps, s.target, i + 1);
            if (s.condition != null && end > i + 1 && closed(steps, i + 1, end, uses)) {
                List<Step> body = new ArrayList<>(steps.subList(i + 1, end));
                List<Step> other = null;
                int stop = end;
                Step last = body.getLast();
                if (last.jumps() && last.condition == null) {
                    int after = find(steps, last.target, end + 1);
                    if (after > end + 1 && uses.getOrDefault(s.target, 0) == 1 && closed(steps, end + 1, after, uses)) {
                        other = new ArrayList<>(steps.subList(end + 1, after));
                        body.removeLast();
                        uses.merge(last.target, -1, Integer::sum);
                        stop = after;
                    }
                }
                uses.merge(s.target, -1, Integer::sum);
                List<Step> made = new ArrayList<>();
                made.add(Step.block("if (" + not(s.condition) + ")", body));
                if (other != null) made.add(Step.block("else", other));
                steps.subList(i, stop).clear();
                steps.addAll(i, made);
                changed = true;
            } else if (s.condition == null && end > i + 1) {
                // A loop jumps to its condition first, which jumps back to the start while it holds.
                Step start = steps.get(i + 1);
                int check = end + 1;
                while (check < steps.size() && steps.get(check).body == null && steps.get(check).text != null && check - end < 3) check++;
                if (!start.mark || check >= steps.size() || check != end + 1) continue;
                Step back = steps.get(check);
                if (!back.jumps() || back.condition == null || back.target != start.target) continue;
                if (uses.getOrDefault(start.target, 0) != 1) continue;
                List<Step> body = new ArrayList<>(steps.subList(i + 2, end));
                uses.merge(s.target, -1, Integer::sum);
                uses.merge(start.target, -1, Integer::sum);
                // The mark of the condition stays, because "continue" inside the body jumps there.
                body.add(steps.get(end));
                Step loop = Step.block("while (" + back.condition + ")", body);
                steps.subList(i, check + 1).clear();
                steps.add(i, loop);
                changed = true;
            }
        }
        return changed;
    }

    /** Removes marks nobody jumps to, and jumps to the next line. */
    private static void clean(List<Step> steps, Map<Integer, Integer> uses) {
        for (int i = 0; i < steps.size(); i++) {
            Step s = steps.get(i);
            if (s.body != null) {
                clean(s.body, uses);
                // Leaving a protected part for the line right behind it needs no words.
                if (!s.body.isEmpty() && i + 1 < steps.size()) {
                    Step last = s.body.getLast();
                    int next = i + 1;
                    while (next < steps.size() && steps.get(next).body != null && !steps.get(next).text.startsWith("try") && !steps.get(next).text.startsWith("if")
                            && !steps.get(next).text.startsWith("while")) next++;
                    if (last.jumps() && last.condition == null && next < steps.size() && steps.get(next).mark && steps.get(next).target == last.target) {
                        s.body.removeLast();
                        uses.merge(last.target, -1, Integer::sum);
                    }
                }
            } else if (s.jumps() && s.condition == null && i + 1 < steps.size() && steps.get(i + 1).mark && steps.get(i + 1).target == s.target) {
                uses.merge(s.target, -1, Integer::sum);
                steps.remove(i--);
            }
        }
        steps.removeIf(s -> s.mark && uses.getOrDefault(s.target, 0) <= 0);
        for (Step s : steps) if (s.body != null) s.body.removeIf(x -> x.mark && uses.getOrDefault(x.target, 0) <= 0);
    }

    static String not(String condition) {
        if (condition.startsWith("!(") && matched(condition, 1) == condition.length() - 1) return condition.substring(2, condition.length() - 1);
        if (condition.startsWith("!") && condition.indexOf(' ') < 0) return condition.substring(1);
        String[][] pairs = {{" == ", " != "}, {" != ", " == "}, {" >= ", " < "}, {" <= ", " > "}, {" < ", " >= "}, {" > ", " <= "}};
        int depth = 0;
        boolean quoted = false;
        boolean single = true;
        for (int i = 0; i < condition.length(); i++) {
            char c = condition.charAt(i);
            if (c == '"' && (i == 0 || condition.charAt(i - 1) != '\\')) quoted = !quoted;
            if (quoted) continue;
            if (c == '(' || c == '[') depth++;
            if (c == ')' || c == ']') depth--;
            if (depth != 0 || c != ' ') continue;
            single = false;
            for (String[] p : pairs) {
                if (condition.startsWith(p[0], i)) return condition.substring(0, i) + p[1] + condition.substring(i + p[0].length());
            }
            return "!(" + condition + ")";
        }
        return single ? "!" + condition : "!(" + condition + ")";
    }

    private static int matched(String s, int open) {
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            if (s.charAt(i) == '(') depth++;
            if (s.charAt(i) == ')' && --depth == 0) return i;
        }
        return -1;
    }
}
