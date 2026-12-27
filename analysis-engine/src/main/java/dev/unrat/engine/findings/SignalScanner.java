package dev.unrat.engine.findings;

import static dev.unrat.engine.findings.Signal.*;

import dev.unrat.engine.archive.ArchiveReader;
import dev.unrat.engine.binary.Program;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.models.ClassInfo.Call;
import dev.unrat.engine.models.ClassInfo.MethodInfo;
import dev.unrat.engine.models.ClassInfo.Text;
import dev.unrat.engine.session.Investigation;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Turns calls and constants into {@link Signal}s with precise locations. */
final class SignalScanner {
    private SignalScanner() {}

    record Hit(Signal signal, ClassInfo owner, MethodInfo method, int offset, int line, String kind, String text) {}

    /** The words are such that no text without one of them can match, which spares most texts the slow comparison. */
    private record StringRule(Signal signal, Pattern pattern, String[] words) {}

    private static StringRule s(Signal signal, String regex, String... words) {
        return new StringRule(signal, Pattern.compile(regex, Pattern.CASE_INSENSITIVE), words);
    }

    private static final String SEP = "[\\\\/]+";
    private static final List<StringRule> STRINGS = List.of(
            s(WEBHOOK, "discord(?:app)?\\.com/api/(?:v\\d+/)?webhooks", "webhooks"),
            s(BOT_API, "api\\.telegram\\.org", "telegram"),
            s(PASTE, "pastebin\\.com/raw|hastebin\\.com/raw|paste\\.ee/r/|rentry\\.co/.+/raw|transfer\\.sh|gofile\\.io|anonfiles\\.com|\\bfile\\.io/|\\b0x0\\.st", "pastebin", "hastebin", "paste.ee", "rentry", "transfer.sh", "gofile", "anonfiles", "file.io", "0x0.st"),
            s(IP_LOOKUP, "api\\.ipify\\.org|checkip\\.amazonaws\\.com|ipinfo\\.io|ip-api\\.com|icanhazip\\.com|ifconfig\\.me|myexternalip\\.com", "ipify", "checkip", "ipinfo", "ip-api", "icanhazip", "ifconfig", "myexternalip"),
            s(RAW_IP, "(?:https?|wss?|tcp)://(?!127\\.|0\\.0\\.0\\.0|10\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.)(?:\\d{1,3}\\.){3}\\d{1,3}\\b", "://"),
            s(BLOCKCHAIN, "\\beth_call\\b|polygon-rpc\\.com|bsc-dataseed", "eth_call", "polygon-rpc", "bsc-dataseed"),
            s(BROWSER_DATA, "\\bLogin Data\\b|cookies\\.sqlite|\\blogins\\.json|\\bkey[34]\\.db\\b|User Data" + SEP + "(?:Default|Local State)"
                    + "|Google" + SEP + "Chrome" + SEP + "User Data|Mozilla" + SEP + "Firefox" + SEP + "Profiles|BraveSoftware"
                    + "|Opera Software" + SEP + "Opera|Microsoft" + SEP + "Edge" + SEP + "User Data|YandexBrowser" + SEP + "User Data", "login data", "cookies.sqlite", "logins.json", "key3.db", "key4.db", "user data", "firefox", "bravesoftware", "opera software"),
            s(DISCORD_DATA, "discord(?:canary|ptb)?" + SEP + "Local Storage|Local Storage" + SEP + "leveldb|dQw4w9WgXcQ:", "local storage", "dqw4w9wgxcq"),
            s(LAUNCHER_DATA, "launcher_accounts(?:_microsoft_store)?\\.json|launcher_profiles\\.json|launcher_msa_credentials"
                    + "|\\.lunarclient" + SEP + ".*accounts\\.json|\\.feather" + SEP + "accounts|PrismLauncher" + SEP + "accounts"
                    + "|MultiMC" + SEP + "accounts|TlauncherProfiles\\.json", "launcher_", "accounts", "tlauncherprofiles"),
            s(WALLET_DATA, "Exodus" + SEP + "exodus\\.wallet|Electrum" + SEP + "wallets|Ethereum" + SEP + "keystore"
                    + "|atomic" + SEP + "Local Storage|nkbihfbeogaeaoehlefnkodbefgpgknn|\\bwallet\\.dat\\b", "exodus", "electrum", "ethereum", "local storage", "nkbihfbeogaeaoehlefnkodbefgpgknn", "wallet.dat"),
            s(MESSENGER_DATA, "Telegram Desktop" + SEP + "tdata|Steam" + SEP + "config" + SEP + "loginusers\\.vdf", "telegram desktop", "loginusers.vdf"),
            s(PERSISTENCE, "CurrentVersion" + SEP + "Run(?:Once)?\\b|Start Menu" + SEP + "Programs" + SEP + "Start-?up"
                    + "|schtasks(?:\\.exe)?\\b.*/create|\\bRegister-ScheduledTask\\b|Library/LaunchAgents|/etc/systemd/system"
                    + "|\\.config/autostart|\\bcrontab -", "currentversion", "start menu", "schtasks", "register-scheduledtask", "launchagents", "/etc/systemd", "autostart", "crontab"),
            s(DEFENCE_TAMPER, "Add-MpPreference|Set-MpPreference|DisableRealtimeMonitoring|DisableAntiSpyware|netsh advfirewall set|sc stop WinDefend", "mppreference", "disablerealtimemonitoring", "disableantispyware", "netsh", "windefend"),
            s(DESTROY, "vssadmin(?:\\.exe)?\\s+delete|wbadmin(?:\\.exe)?\\s+delete|bcdedit.*recoveryenabled|wmic\\s+shadowcopy\\s+delete", "vssadmin", "wbadmin", "bcdedit", "shadowcopy"),
            s(SMS, "content://sms|content://mms", "content://"),
            s(CONTACTS, "content://com\\.android\\.contacts|content://contacts/|content://call_log", "content://"),
            s(INSTALL, "application/vnd\\.android\\.package-archive|\\bpm install\\b", "package-archive", "pm install"),
            s(ROOT, "/system/x?bin/su\\b|^su$|\\bsu -c\\b", "su"),
            s(SHELL, "\\bpowershell(?:\\.exe)?\\b|-EncodedCommand|\\bcmd(?:\\.exe)?\\s*/c\\b|^cmd(?:\\.exe)?$|^/bin/(?:ba)?sh$"
                    + "|Invoke-WebRequest|Invoke-Expression|\\bcertutil\\b.*-urlcache|\\bbitsadmin\\b", "powershell", "encodedcommand", "cmd", "/bin/", "invoke-", "certutil", "bitsadmin"),
            s(ANTI_ANALYSIS, "\\bVBoxService|\\bvmtoolsd|VMwareTray|\\bwireshark\\b|\\bprocesshacker\\b|\\bx64dbg\\b|HTTP Toolkit", "vboxservice", "vmtoolsd", "vmwaretray", "wireshark", "processhacker", "x64dbg", "http toolkit"),
            s(OPEN_BROWSER, "url\\.dll,FileProtocolHandler|^xdg-open$|^open$|x-www-browser", "url.dll", "open", "browser"),
            s(CRYPTO_ADDRESS, "0x\\[(?:a-fA-F0-9|0-9a-fA-F|a-f0-9|0-9a-f)\\]\\{40\\}|\\^?\\(?(?:bc1|\\[13\\]).{0,12}\\[.{4,40}\\]\\{\\d+,\\d+\\}", "]{"),
            s(JAR_NAME, "^\\.jar$|\\*\\.jar$", ".jar"));

    private static final Words WORDS = new Words(STRINGS.stream().map(StringRule::words).toList());

    private static List<StringRule> likely(CharSequence text) {
        long found = WORDS.find(text);
        if (found == 0) return List.of();
        List<StringRule> out = new ArrayList<>(2);
        for (int i = 0; i < STRINGS.size(); i++) if ((found >>> i & 1) != 0) out.add(STRINGS.get(i));
        return out;
    }

    /** Whether a text says something that a rule looks for, or names a place on the internet. */
    static boolean matters(String s) {
        if (s.length() < 6) return s.equals("cmd") || s.equals(".jar");
        String window = s.length() > 4096 ? s.substring(0, 4096) : s;
        if (window.contains("://") && StringClassifier.URL.matcher(window).find()) return true;
        for (StringRule r : likely(window)) if (r.signal != OPEN_BROWSER && r.pattern.matcher(window).find()) return true;
        return false;
    }

    /** What a line of a script contains. */
    static List<Investigation.FileHit> script(String id, int line, String text) {
        List<Investigation.FileHit> out = new ArrayList<>();
        for (StringRule r : likely(text)) {
            if (r.signal == JAR_NAME || r.signal == OPEN_BROWSER || r.signal == CRYPTO_ADDRESS) continue;
            Matcher m = r.pattern.matcher(text);
            if (!m.find()) continue;
            // Long lines are cut to the part around the match.
            String part = text.substring(Math.max(0, m.start() - 60), Math.min(text.length(), m.end() + 120));
            out.add(new Investigation.FileHit(r.signal, id, line, quote(part.strip())));
        }
        return out;
    }

    static List<Hit> scan(ClassInfo c) {
        List<Hit> hits = new ArrayList<>();
        for (MethodInfo m : c.methods) {
            for (Call call : m.calls) {
                Signal signal = api(call);
                if (signal != null) {
                    hits.add(new Hit(signal, c, m, call.offset(), call.line(), "call",
                            call.owner().replace('/', '.') + "." + call.name() + (call.handle() ? " (method reference)" : "()")));
                    // These do two things at once.
                    if (call.name().startsWith("DownloadFile") || Program.plain(call.name()).equals("urldownloadtofile")) {
                        hits.add(new Hit(FILE_WRITE, c, m, call.offset(), call.line(), "call", call.owner().replace('/', '.') + "." + call.name() + "()"));
                    }
                }
            }
            boolean any = false;
            StringBuilder joined = new StringBuilder();
            for (Text t : m.strings) {
                any |= text(hits, c, m, t, t.value(), "");
                String decoded = StringClassifier.decodeForInspection(t.value());
                if (decoded != null) {
                    boolean known = text(hits, c, m, t, decoded, "Encoded constant decodes to ");
                    if (known || StringClassifier.URL.matcher(decoded).find()) {
                        hits.add(new Hit(ENCODED, c, m, t.offset(), t.line(), "string", "Encoded constant decodes to " + quote(decoded)));
                    }
                }
                if (t.value().length() < 200 && joined.length() < 4000) joined.append(t.value().replace("\u0001", ""));
            }
            // Constants split to evade simple matching ("disc" + "ord.com/api/webhooks").
            if (!any && m.strings.size() > 1 && !m.synthesized && !c.language.equals("native")) {
                for (StringRule r : likely(joined)) {
                    if (r.signal == JAR_NAME || r.signal == OPEN_BROWSER || r.signal == SHELL || r.signal == CRYPTO_ADDRESS) continue;
                    Matcher match = r.pattern.matcher(joined);
                    if (match.find()) {
                        Text first = m.strings.get(0);
                        hits.add(new Hit(r.signal, c, m, first.offset(), first.line(), "string",
                                "Adjacent constants join to " + quote(match.group())));
                    }
                }
            }
        }
        return hits;
    }

    private static boolean text(List<Hit> hits, ClassInfo c, MethodInfo m, Text t, String value, String prefix) {
        boolean any = false;
        String window = value.length() > 8192 ? value.substring(0, 8192) : value;
        for (StringRule r : likely(window)) {
            if (r.pattern.matcher(window).find()) {
                any = true;
                hits.add(new Hit(r.signal, c, m, t.offset(), t.line(), "string", prefix + quote(value)));
            }
        }
        return any;
    }

    static String quote(String value) {
        String s = Redactor.redact(value);
        if (s.length() > 240) s = s.substring(0, 240) + "...";
        return "\"" + ArchiveReader.printable(s) + "\"";
    }

    private static Signal api(Call c) {
        String o = c.owner();
        String n = c.name();
        if (c.owner().indexOf('.') > 0 || o.equals("native")) return system(Program.plain(n));
        if (o.startsWith("System/") || o.startsWith("Microsoft/") || o.startsWith("UnityEngine/")) return net(o, n, c.desc());
        if (o.startsWith("android/") || o.startsWith("dalvik/")) return android(o, n);
        if (o.startsWith("net/minecraft/")) return session(o, n) ? SESSION_TOKEN : null;
        return switch (o) {
            case "java/lang/Runtime" -> n.equals("exec") ? PROCESS : n.startsWith("load") ? NATIVE_LOAD : null;
            case "java/lang/ProcessBuilder" -> n.equals("start") ? PROCESS : null;
            case "java/lang/System" -> n.equals("load") || n.equals("loadLibrary") ? NATIVE_LOAD : null;
            case "java/net/URL" -> n.equals("openConnection") || n.equals("openStream") ? NETWORK : null;
            case "java/net/URLConnection", "java/net/HttpURLConnection", "javax/net/ssl/HttpsURLConnection" ->
                    n.equals("setDoOutput") || n.equals("getOutputStream") ? SEND
                            : n.equals("connect") || n.equals("getInputStream") ? NETWORK : null;
            case "java/net/http/HttpClient" -> n.startsWith("send") ? NETWORK : null;
            case "java/net/http/HttpRequest$Builder" -> n.equals("POST") || n.equals("PUT") ? SEND : null;
            case "java/net/Socket", "javax/net/ssl/SSLSocket" ->
                    n.equals("<init>") || n.equals("connect") ? NETWORK : n.equals("getOutputStream") ? SEND : null;
            case "java/net/DatagramSocket" -> n.equals("send") ? SEND : null;
            case "java/nio/channels/SocketChannel" -> n.equals("open") || n.equals("connect") ? NETWORK : null;
            case "okhttp3/OkHttpClient" -> n.equals("newCall") || n.equals("newWebSocket") ? NETWORK : null;
            case "okhttp3/Request$Builder" -> n.equals("post") ? SEND : null;
            case "org/apache/http/client/methods/HttpPost", "org/apache/hc/client5/http/classic/methods/HttpPost" ->
                    n.equals("<init>") ? SEND : null;
            case "org/apache/http/impl/client/CloseableHttpClient", "org/apache/http/client/HttpClient" ->
                    n.equals("execute") ? NETWORK : null;
            case "org/jsoup/Jsoup" -> n.equals("connect") ? NETWORK : null;
            case "java/io/FileOutputStream", "java/io/FileWriter" -> n.equals("<init>") ? FILE_WRITE : null;
            case "java/nio/channels/FileChannel" -> n.equals("transferFrom") ? FILE_WRITE : null;
            case "java/nio/file/Files" -> switch (n) {
                case "write", "writeString", "copy", "newOutputStream", "newBufferedWriter" -> FILE_WRITE;
                case "readAllBytes", "readString", "readAllLines", "newInputStream", "lines", "newBufferedReader" -> FILE_READ;
                case "walk", "walkFileTree", "list", "newDirectoryStream" -> FILE_WALK;
                default -> null;
            };
            case "java/io/FileInputStream", "java/io/FileReader" -> n.equals("<init>") ? FILE_READ : null;
            case "java/io/File" -> n.equals("listFiles") ? FILE_WALK : null;
            case "java/util/jar/JarOutputStream", "java/util/zip/ZipOutputStream" -> n.equals("<init>") ? JAR_WRITE : null;
            case "java/net/URLClassLoader" -> n.equals("<init>") || n.equals("newInstance") ? URL_LOADER : null;
            case "java/lang/ClassLoader" -> n.equals("defineClass") ? DEFINE_CLASS : null;
            case "java/lang/invoke/MethodHandles$Lookup" -> n.equals("defineClass") || n.startsWith("defineHidden") ? DEFINE_CLASS : null;
            case "sun/misc/Unsafe", "jdk/internal/misc/Unsafe" ->
                    n.equals("defineClass") || n.equals("defineAnonymousClass") ? DEFINE_CLASS : null;
            case "javax/script/ScriptEngine" -> n.equals("eval") ? SCRIPT_EVAL : null;
            case "java/awt/datatransfer/Clipboard" ->
                    n.equals("getContents") || n.equals("getData") ? CLIPBOARD_READ : n.equals("setContents") ? CLIPBOARD_WRITE : null;
            case "java/awt/Robot" -> n.equals("createScreenCapture") ? SCREENSHOT : null;
            case "javax/crypto/Cipher" -> n.equals("doFinal") ? DECRYPT : null;
            case "com/sun/jna/platform/win32/Crypt32Util" -> n.equals("cryptUnprotectData") ? DPAPI : null;
            case "com/sun/jna/platform/win32/Advapi32Util" -> n.startsWith("registrySet") || n.startsWith("registryCreate") ? REGISTRY : null;
            case "java/security/ProtectionDomain" -> n.equals("getCodeSource") ? SELF_LOCATE : null;
            // Subclasses of ClassLoader inherit defineClass under their own name.
            default -> n.equals("defineClass") && c.desc().contains("[B") && c.desc().endsWith("Ljava/lang/Class;") ? DEFINE_CLASS : null;
        };
    }

    private static Signal android(String o, String n) {
        return switch (o) {
            case "android/telephony/SmsManager", "android/telephony/gsm/SmsManager" -> n.startsWith("send") ? SMS : null;
            case "android/telephony/SmsMessage" -> n.equals("createFromPdu") || n.equals("getMessageBody") ? SMS : null;
            case "android/telephony/TelephonyManager" -> n.equals("getDeviceId") || n.equals("getImei") || n.equals("getLine1Number") || n.equals("getSubscriberId") ? DEVICE_ID : null;
            case "android/location/LocationManager" -> n.startsWith("requestLocationUpdates") || n.equals("getLastKnownLocation") ? LOCATION : null;
            case "android/content/pm/PackageInstaller$Session" -> n.equals("commit") ? INSTALL : null;
            case "android/media/projection/MediaProjection" -> n.equals("createVirtualDisplay") ? SCREENSHOT : null;
            case "android/media/AudioRecord" -> n.equals("startRecording") ? MICROPHONE : null;
            case "android/media/MediaRecorder" -> n.equals("start") ? MICROPHONE : null;
            case "android/content/ClipboardManager" -> n.equals("getPrimaryClip") || n.equals("getText") ? CLIPBOARD_READ : n.startsWith("setPrimaryClip") ? CLIPBOARD_WRITE : null;
            case "android/accessibilityservice/AccessibilityService" -> n.equals("performGlobalAction") || n.equals("getRootInActiveWindow") || n.equals("dispatchGesture") ? ACCESSIBILITY : null;
            case "android/app/admin/DevicePolicyManager" -> n.equals("lockNow") || n.equals("wipeData") || n.startsWith("resetPassword") ? DEVICE_ADMIN : null;
            case "dalvik/system/DexClassLoader", "dalvik/system/InMemoryDexClassLoader", "dalvik/system/PathClassLoader", "dalvik/system/DexFile" ->
                    n.equals("<init>") || n.startsWith("load") ? URL_LOADER : null;
            default -> n.equals("getRootInActiveWindow") ? ACCESSIBILITY : null;
        };
    }

    private static Signal net(String o, String n, String desc) {
        return switch (o) {
            case "System/Diagnostics/Process" -> n.equals("Start") ? PROCESS : null;
            case "System/Net/WebClient" -> n.startsWith("Upload") ? SEND : n.startsWith("Download") || n.startsWith("OpenRead") ? NETWORK : null;
            case "System/Net/Http/HttpClient" -> n.startsWith("Post") || n.startsWith("Put") ? SEND : n.startsWith("Get") || n.startsWith("Send") ? NETWORK : null;
            case "System/Net/WebRequest", "System/Net/HttpWebRequest" -> n.equals("GetRequestStream") ? SEND : n.startsWith("Create") || n.startsWith("GetResponse") ? NETWORK : null;
            case "System/Net/Sockets/TcpClient", "System/Net/WebSockets/ClientWebSocket" -> n.equals("<init>") || n.startsWith("Connect") ? NETWORK : null;
            case "System/Net/Sockets/Socket" -> n.startsWith("Connect") ? NETWORK : n.startsWith("Send") ? SEND : null;
            case "System/Net/Mail/SmtpClient" -> n.startsWith("Send") ? SEND : null;
            case "UnityEngine/Networking/UnityWebRequest" -> n.startsWith("Post") || n.startsWith("Put") ? SEND : n.equals("SendWebRequest") || n.startsWith("Get") && !n.startsWith("get_") ? NETWORK : null;
            case "System/IO/File" -> n.startsWith("Write") || n.startsWith("Copy") || n.startsWith("Create") || n.startsWith("Append") || n.equals("OpenWrite") ? FILE_WRITE
                    : n.startsWith("Read") || n.startsWith("OpenRead") ? FILE_READ : null;
            case "System/IO/Directory", "System/IO/DirectoryInfo" -> n.startsWith("GetFiles") || n.startsWith("Enumerate") ? FILE_WALK : null;
            case "System/Reflection/Assembly" -> n.equals("Load") && desc.startsWith("([") ? DEFINE_CLASS : n.equals("LoadFrom") || n.equals("LoadFile") || n.equals("UnsafeLoadFrom") ? URL_LOADER : null;
            case "System/AppDomain" -> n.equals("Load") && desc.startsWith("([") ? DEFINE_CLASS : null;
            case "System/CodeDom/Compiler/CodeDomProvider", "Microsoft/CSharp/CSharpCodeProvider" -> n.startsWith("CompileAssembly") ? SCRIPT_EVAL : null;
            case "System/Security/Cryptography/ProtectedData" -> n.equals("Unprotect") ? DPAPI : null;
            case "System/Security/Cryptography/ICryptoTransform", "System/Security/Cryptography/CryptoStream" -> n.equals("TransformFinalBlock") || n.equals("<init>") ? DECRYPT : null;
            case "System/Security/Cryptography/AesGcm" -> n.equals("Decrypt") ? DECRYPT : null;
            case "Microsoft/Win32/RegistryKey", "Microsoft/Win32/Registry" -> n.equals("SetValue") || n.equals("CreateSubKey") ? REGISTRY : null;
            case "System/Windows/Forms/Clipboard", "System/Windows/Clipboard" -> n.startsWith("Get") ? CLIPBOARD_READ : n.startsWith("Set") ? CLIPBOARD_WRITE : null;
            case "UnityEngine/GUIUtility" -> n.equals("get_systemCopyBuffer") ? CLIPBOARD_READ : n.equals("set_systemCopyBuffer") ? CLIPBOARD_WRITE : null;
            case "System/Drawing/Graphics" -> n.equals("CopyFromScreen") ? SCREENSHOT : null;
            default -> null;
        };
    }

    /** Functions of Windows, or of the system below an Android app, by their plain name in lower case. */
    static Signal system(String n) {
        return switch (n) {
            case "createprocess", "createprocessasuser", "createprocesswithtoken", "createprocesswithlogon", "shellexecute", "shellexecuteex", "winexec", "ntcreateuserprocess", "system", "execve", "popen" -> PROCESS;
            case "internetopenurl", "internetconnect", "winhttpconnect", "winhttpopenrequest", "urldownloadtofile", "connect", "wsaconnect", "getaddrinfo" -> NETWORK;
            case "httpsendrequest", "httpsendrequestex", "winhttpsendrequest", "winhttpwritedata", "send", "wsasend", "sendto" -> SEND;
            case "writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory", "ntunmapviewofsection", "zwunmapviewofsection", "virtualallocex" -> INJECT_WRITE;
            case "createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc", "ntqueueapcthread", "setthreadcontext", "wow64setthreadcontext" -> INJECT_RUN;
            case "setwindowshookex" -> KEYBOARD;
            case "cryptunprotectdata" -> DPAPI;
            case "regsetvalueex", "regsetkeyvalue", "regcreatekeyex" -> REGISTRY;
            case "getclipboarddata" -> CLIPBOARD_READ;
            case "setclipboarddata" -> CLIPBOARD_WRITE;
            default -> null;
        };
    }

    /** Access-token getters under Mojang, Yarn, intermediary and SRG names. */
    private static boolean session(String owner, String name) {
        return switch (owner) {
            case "net/minecraft/client/User" -> name.equals("getAccessToken") || name.equals("getSessionId") || name.equals("m_92547_");
            case "net/minecraft/client/session/Session", "net/minecraft/client/util/Session" ->
                    name.equals("getAccessToken") || name.equals("getSessionId");
            case "net/minecraft/class_320" -> name.equals("method_1674") || name.equals("method_1675");
            case "net/minecraft/util/Session" ->
                    name.equals("getToken") || name.equals("getSessionID") || name.equals("func_148254_d") || name.equals("func_111286_b");
            default -> false;
        };
    }
}
