package dev.unrat.engine.findings;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Masks secrets before text leaves the engine as a preview, log line, finding or report. */
public final class Redactor {
    private Redactor() {}

    private record Rule(Pattern pattern, String replacement) {}

    private static Rule rule(String regex, String replacement) {
        return new Rule(Pattern.compile(regex, Pattern.CASE_INSENSITIVE), replacement);
    }

    private static final List<Rule> RULES = List.of(
            rule("(discord(?:app)?\\.com/api/(?:v\\d+/)?webhooks/)(\\d{1,4})\\d*/[\\w-]{8,}", "$1$2***/[redacted]"),
            rule("(hooks\\.slack\\.com/services/)[\\w/]+", "$1[redacted]"),
            rule("(api\\.telegram\\.org/bot)\\d+:[\\w-]+", "$1[redacted]"),
            rule("\\b\\d{8,10}:AA[\\w-]{30,}", "[redacted bot token]"),
            rule("\\b[MNO][\\w-]{23,27}\\.[\\w-]{6}\\.[\\w-]{27,}", "[redacted token]"),
            rule("\\beyJ[\\w-]{8,}\\.[\\w-]{8,}\\.[\\w-]*", "[redacted JWT]"),
            rule("\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b", "[redacted access key]"),
            rule("\\bgh[pousr]_[A-Za-z0-9]{20,}", "[redacted token]"),
            rule("\\bsk-[\\w-]{20,}", "[redacted key]"),
            rule("(://)[^/\\s:@]+:[^/\\s@]+@", "$1[redacted]@"),
            rule("([?&](?:token|key|api_?key|secret|password|pass|auth|access_token|sig)=)[^&\\s\"']+", "$1[redacted]"),
            rule("((?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\"?\\s*[:=]\\s*\"?)[^\\s\"',;]{6,}", "$1[redacted]"),
            rule("(bearer\\s+)[\\w.~+/=-]{12,}", "$1[redacted]"));

    public static String redact(String text) {
        if (text == null || text.length() < 8) return text;
        // Secrets are short; a bounded window keeps regex work linear on huge constants.
        String s = text.length() > 65_536 ? text.substring(0, 65_536) : text;
        for (Rule r : RULES) {
            Matcher m = r.pattern.matcher(s);
            if (m.find()) s = m.replaceAll(r.replacement);
        }
        return s;
    }

    public static boolean isSensitive(String text) {
        return text != null && !redact(text).equals(text.length() > 65_536 ? text.substring(0, 65_536) : text);
    }
}
