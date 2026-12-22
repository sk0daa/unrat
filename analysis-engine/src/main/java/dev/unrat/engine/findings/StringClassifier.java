package dev.unrat.engine.findings;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Sorts constant strings into the categories shown by the strings explorer. */
public final class StringClassifier {
    private StringClassifier() {}

    public static final Pattern URL = Pattern.compile("(?i)\\b(?:https?|wss?|ftp|tcp|udp|jdbc:[a-z]+)://[^\\s\"'<>]+");
    private static final Pattern IP = Pattern.compile("(?<![\\d.])(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?![\\d.])");
    private static final Pattern DOMAIN = Pattern.compile("(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+"
            + "(?:com|net|org|io|gg|dev|xyz|me|co|ru|cc|tk|top|site|online|app|info|biz|pw|su|cn|de|uk|fr|eu|us|tv|to|sh|ws|club|cloud|link|live|pro|store|space|fun|lol|wtf|gay|moe)(?::\\d+)?(?:/\\S*)?$");
    private static final Pattern SERVICE = Pattern.compile("(?i)discord(?:app)?\\.com|discord\\.gg|telegram\\.org|t\\.me/|pastebin\\.com|hastebin|raw\\.githubusercontent\\.com|gist\\.github|transfer\\.sh|gofile\\.io|anonfiles|file\\.io|catbox\\.moe|dropbox|mediafire|ngrok|workers\\.dev|firebaseio|supabase|slack\\.com|ipify|ip-api|ipinfo|checkip|icanhazip");
    private static final Pattern PATH = Pattern.compile("^(?:[A-Za-z]:[\\\\/]|\\\\\\\\|~/|/(?:home|usr|etc|tmp|var|opt|bin|Users|Library|proc)/|%[A-Za-z]+%).*|.*\\\\[\\w. -]+\\\\.*|^[\\w.-]+(?:/[\\w. -]+)+\\.\\w{1,5}$");
    private static final Pattern CONFIG = Pattern.compile("^[a-z][a-z0-9_-]*(?:[.:][a-z0-9_-]+)+$");
    private static final Pattern BASE64 = Pattern.compile("^[A-Za-z0-9+/_-]{24,}={0,2}$");
    private static final Pattern HEX = Pattern.compile("^(?:[0-9a-fA-F]{2}){16,}$");

    public static String classify(String s) {
        String v = s.length() > 4096 ? s.substring(0, 4096) : s;
        Matcher url = URL.matcher(v);
        if (url.find()) return SERVICE.matcher(v).find() ? "service" : "url";
        if (SERVICE.matcher(v).find() && !v.contains(" ")) return "service";
        Matcher ip = IP.matcher(v);
        if (ip.find() && v.length() < 64 && !isVersion(v, ip.group())) return "ip";
        if (DOMAIN.matcher(v).matches()) return "domain";
        if (looksEncoded(v)) return "encoded";
        if (v.length() < 512 && !v.contains("\n") && PATH.matcher(v).matches()) return "path";
        if (CONFIG.matcher(v).matches()) return "config";
        return "text";
    }

    private static boolean isVersion(String whole, String ip) {
        String lower = whole.toLowerCase(Locale.ROOT);
        return lower.contains("version") || whole.equals(ip) && (ip.startsWith("0.") || ip.startsWith("1.") || ip.startsWith("2."));
    }

    public static boolean looksEncoded(String s) {
        if (HEX.matcher(s).matches()) return true;
        if (!BASE64.matcher(s).matches()) return false;
        boolean upper = false, lower = false, digit = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            upper |= c >= 'A' && c <= 'Z';
            lower |= c >= 'a' && c <= 'z';
            digit |= c >= '0' && c <= '9';
        }
        return upper && lower && (digit || s.endsWith("=")) && entropy(s) > 3.8;
    }

    static double entropy(String s) {
        return dev.unrat.engine.archive.FileKind.entropy(s.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Decodes a Base64 or hex literal for inspection as text. The result is only ever compared and
     * displayed; it is never executed. Returns null when it is not readable text.
     */
    public static String decodeForInspection(String s) {
        if (s.length() < 16 || s.length() > 16_384) return null;
        try {
            byte[] raw;
            if (HEX.matcher(s).matches()) raw = java.util.HexFormat.of().parseHex(s);
            else if (BASE64.matcher(s).matches()) {
                raw = s.indexOf('-') >= 0 || s.indexOf('_') >= 0 ? Base64.getUrlDecoder().decode(s) : Base64.getDecoder().decode(s);
            } else return null;
            for (byte b : raw) if (b < 0x20 && b != '\n' && b != '\r' && b != '\t') return null;
            return raw.length >= 6 ? new String(raw, StandardCharsets.US_ASCII) : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }
}
