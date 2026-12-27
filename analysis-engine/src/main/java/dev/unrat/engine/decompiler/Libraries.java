package dev.unrat.engine.decompiler;

import dev.unrat.engine.findings.Finding;
import dev.unrat.engine.models.ClassInfo;
import dev.unrat.engine.session.Investigation;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Tells an archive's own classes from libraries that are packed into it. A name proves nothing about
 * what a class does, so classes and nested archives with findings always count as the archive's own,
 * however low the rating: the rating itself is lowered for names that look like a library.
 */
public final class Libraries {
    private static final Map<String, String> KNOWN = new HashMap<>();

    static {
        for (String s : List.of("com/google/gson=Gson", "com/google/common=Guava", "com/google/protobuf=Protocol Buffers", "com/google/errorprone=Error Prone",
                "com/google/zxing=ZXing", "org/apache/commons=Apache Commons", "org/apache/http=Apache HttpClient", "org/apache/hc=Apache HttpClient", "org/apache/logging=Log4j",
                "org/slf4j=SLF4J", "ch/qos/logback=Logback", "io/netty=Netty", "okhttp3=OkHttp", "okio=Okio", "kotlin=Kotlin", "kotlinx=Kotlin libraries",
                "scala=Scala", "groovy=Groovy", "org/codehaus/groovy=Groovy", "javazoom=JLayer", "org/lwjgl=LWJGL", "imgui=Dear ImGui", "com/sun/jna=JNA", "org/objectweb/asm=ASM",
                "org/spongepowered/asm=Mixin", "com/llamalad7/mixinextras=MixinExtras", "org/json=JSON-java", "com/fasterxml/jackson=Jackson", "org/yaml/snakeyaml=SnakeYAML",
                "it/unimi/dsi=fastutil", "org/joml=JOML", "javassist=Javassist", "net/bytebuddy=Byte Buddy", "org/java_websocket=Java-WebSocket", "club/minnced=Discord libraries",
                "net/dv8tion/jda=JDA", "com/jagrosh/discordipc=DiscordIPC", "org/newsclub/net/unixsocket=junixsocket", "org/bouncycastle=Bouncy Castle", "org/sqlite=SQLite JDBC",
                "org/jetbrains/annotations=JetBrains Annotations", "org/intellij/lang/annotations=JetBrains Annotations", "org/jsoup=jsoup", "org/luaj=LuaJ", "org/reflections=Reflections",
                "org/checkerframework=Checker Framework", "javax/annotation=Annotations", "org/mozilla/javascript=Rhino", "org/graalvm=GraalVM", "com/oracle/truffle=GraalVM", "net/fabricmc=Fabric",
                "net/minecraftforge=Forge", "net/neoforged=NeoForge", "org/quiltmc=Quilt", "com/electronwill/nightconfig=Night Config", "com/moandjiezana/toml=toml4j",
                "androidx=Android libraries", "android/support=Android libraries", "com/google/android=Google libraries", "com/google/firebase=Firebase", "com/google/ar=Google libraries",
                "com/unity3d=Unity", "com/unity/androidnotifications=Unity", "com/epicgames=Unreal Engine", "org/godotengine=Godot", "com/oculus=Meta VR libraries", "com/facebook=Meta libraries", "org/khronos=OpenXR",
                "System=.NET", "Microsoft=.NET", "Mono=.NET", "Internal/Cryptography=.NET", "UnityEngine=Unity", "UnityEditor=Unity", "UnityEngineInternal=Unity", "Unity=Unity", "TMPro=Unity", "Newtonsoft/Json=Json.NET",
                "Oculus=Meta VR libraries", "Meta=Meta VR libraries", "Photon=Photon", "ExitGames=Photon", "Steamworks=Steam", "DG/Tweening=DOTween", "Valve/VR=SteamVR",
                "me/shedaniel/autoconfig=Cloth Config", "me/shedaniel/clothconfig2=Cloth Config", "com/terraformersmc/modmenu=Mod Menu")) {
            KNOWN.put(s.substring(0, s.indexOf('=')), s.substring(s.indexOf('=') + 1));
        }
    }

    /** Classes to keep, and the number of classes left out per library. */
    public record Split(List<ClassInfo> own, Map<String, Integer> left) {}

    private Libraries() {}

    public static Split split(Investigation inv, List<ClassInfo> units) {
        // Mods often pack their own parts as archives inside the archive.
        Map<String, Integer> roots = new HashMap<>();
        for (ClassInfo c : units) if ((c.archive.isEmpty() || separate(c)) && known(c.name) == null) roots.merge(root(c.name), 1, Integer::sum);
        String main = roots.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse("");
        Set<String> noted = new HashSet<>();
        for (Finding f : inv.findings) {
            if (f.classId() != null) noted.add(f.classId());
            f.evidence().forEach(e -> noted.add(e.targetId()));
        }
        Map<String, Integer> left = new TreeMap<>();
        List<ClassInfo> own = units.stream().filter(c -> {
            String library = known(c.name);
            if (library == null && !c.archive.isEmpty() && !separate(c) && (main.isEmpty() || !root(c.name).equals(main))) library = c.archive;
            if (library == null || noted.contains(c.archive)) return true;
            for (ClassInfo part : SourceDecompiler.parts(inv, c)) if (noted.contains(part.id)) return true;
            left.merge(library, 1, Integer::sum);
            return false;
        }).toList();
        // Someone who opens a library wants to see that library.
        return roots.isEmpty() ? new Split(units, Map.of()) : new Split(own, left);
    }

    /** Programs and apps in a folder each count as code of their own. */
    private static boolean separate(ClassInfo c) {
        return !c.language.equals("java");
    }

    private static String known(String name) {
        for (int slash = name.indexOf('/'); slash > 0; slash = name.indexOf('/', slash + 1)) {
            String library = KNOWN.get(name.substring(0, slash));
            if (library != null) return library;
        }
        return null;
    }

    /** The first two parts of the package, or nothing when it is too short to say whose it is. */
    private static String root(String name) {
        int first = name.indexOf('/');
        int second = name.indexOf('/', first + 1);
        return first < 0 || second < 0 ? "" : name.substring(0, second);
    }
}
