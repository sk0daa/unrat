package dev.unrat.engine.game;

import dev.unrat.engine.android.AndroidApp;
import dev.unrat.engine.binary.Program;
import dev.unrat.engine.session.Investigation;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What a game was made with, and which parts of its code can be read. */
public final class Game {
    public String engine;
    public String version;
    /** "Mono" when the C# code can be read, "IL2CPP" when it was compiled to machine code. */
    public String backend;
    public Integer metadata;
    public int classes;
    public int functions;
    public int texts;
    public int libraryTypes;
    /** Functions of the system that the game was built with. */
    public final Set<String> kept = new LinkedHashSet<>();
    public final List<String> assemblies = new ArrayList<>();
    /** What shows that the game is made for VR. */
    public final Set<String> headset = new LinkedHashSet<>();
    public final Set<String> loaders = new LinkedHashSet<>();
    /** What could not be inspected, and why. */
    public final Set<String> notes = new LinkedHashSet<>();

    private static final Pattern UNITY = Pattern.compile("\\b(?:5|6|20\\d\\d|6000)\\.\\d+\\.\\d+[abfp]\\d+\\b");

    private static final Map<String, String> VR = Map.ofEntries(Map.entry("libovrplugin.so", "Meta VR library"), Map.entry("ovrplugin.dll", "Meta VR library"), Map.entry("libvrapi.so", "Meta VR library"),
            Map.entry("libopenxr_loader.so", "OpenXR library"), Map.entry("openxr_loader.dll", "OpenXR library"), Map.entry("openvr_api.dll", "SteamVR library"), Map.entry("libpxr_api.so", "Pico VR library"),
            Map.entry("libovrplatformloader.so", "Meta store library"), Map.entry("unityopenxr.dll", "OpenXR library"), Map.entry("libunityopenxr.so", "OpenXR library"), Map.entry("xrsdkopenvr.dll", "SteamVR library"),
            Map.entry("oculusxrplugin.dll", "Meta VR library"), Map.entry("liboculusxrplugin.so", "Meta VR library"));

    private static final Map<Pattern, String> LOADERS = Map.ofEntries(l("(^|/)libmodloader\\.so$", "QuestLoader"), l("(^|/)lib(sl2|scotland2)\\.so$", "Scotland2"), l("(^|/)lib(frida[^/]*|gadget)\\.so$", "Frida"),
            l("(^|/)libdobby\\.so$", "Dobby"), l("(^|/)libsubstrate\\.so$", "Substrate"), l("melonloader|lemonloader", "MelonLoader"), l("(^|/)assets/(lspatch|npatch)/", "LSPatch"), l("(^|/)assets/xposed_init$", "Xposed"),
            l("(^|/)bepinex/", "BepInEx"), l("(^|/)doorstop_config\\.ini$", "Unity Doorstop"), l("(^|/)libbootstrap\\.so$", "MelonLoader"), l("(^|/)ue4ss(\\.dll|/)", "UE4SS"));

    private static Map.Entry<Pattern, String> l(String pattern, String name) {
        return Map.entry(Pattern.compile(pattern), name);
    }

    /** Returns null when nothing points to a game. */
    public static Game detect(Investigation inv) {
        Game g = new Game();
        for (Investigation.Resource r : inv.resources) {
            String path = r.id().toLowerCase(Locale.ROOT);
            String name = path.substring(path.lastIndexOf('/') + 1);
            String vr = VR.get(name);
            if (vr != null) g.headset.add(vr);
            LOADERS.forEach((p, s) -> {
                if (p.matcher(path).find()) g.loaders.add(s);
            });
            switch (name) {
                case "globalgamemanagers", "data.unity3d", "maindata" -> {
                    g.engine = "Unity";
                    if (g.version == null) g.version = unity(inv, r.id());
                }
                case "libunity.so", "unityplayer.dll" -> g.engine = "Unity";
                case "libil2cpp.so", "gameassembly.dll" -> {
                    g.engine = "Unity";
                    g.backend = "IL2CPP";
                }
                case "assembly-csharp.dll" -> {
                    if (g.backend == null) g.backend = "Mono";
                    g.engine = "Unity";
                }
                case "libue4.so", "libunreal.so", "ue4commandline.txt" -> g.engine = "Unreal Engine";
                case "libgodot_android.so", "project.binary" -> g.engine = "Godot";
                case "data.win", "game.droid" -> {
                    if (g.engine == null) g.engine = "GameMaker";
                }
                default -> {
                    if (g.engine == null && name.endsWith(".pck")) g.engine = "Godot";
                    if (g.engine == null && name.endsWith(".pak") && path.contains("content/paks/")) g.engine = "Unreal Engine";
                }
            }
        }
        for (Program p : inv.programs) {
            if (p.built.contains("Unity player") && g.engine == null) {
                g.engine = "Unity";
                if (inv.resources.stream().noneMatch(r -> r.extension().equals("dll"))) {
                    g.notes.add("This file only starts the game. The game's own code is in other files of its folder. Put the whole folder into a ZIP file and open that to inspect it");
                }
            }
        }
        for (AndroidApp a : inv.apps) {
            for (String f : a.features) if (f.startsWith("android.hardware.vr.")) g.headset.add("Asks for a VR headset");
            for (String m : a.meta.keySet()) {
                if (m.startsWith("com.oculus.")) g.headset.add("Set up for Meta Quest");
                if (m.startsWith("pvr.") || m.startsWith("com.pico")) g.headset.add("Set up for Pico");
                if (m.startsWith("com.samsung.android.vr")) g.headset.add("Set up for Gear VR");
            }
            for (String c : a.categories) {
                if (c.startsWith("com.oculus.intent.category")) g.headset.add("Set up for Meta Quest");
                if (c.equals("org.khronos.openxr.intent.category.IMMERSIVE_HMD")) g.headset.add("Starts as a VR app");
            }
        }
        if ("Unreal Engine".equals(g.engine)) g.notes.add("Unreal games are compiled to machine code. Their texts and Android parts were read, but the game logic cannot be turned back into source");
        if ("Godot".equals(g.engine)) g.notes.add("Godot keeps its game logic in scripts inside the data file, which was not read");
        return g.engine == null && g.headset.isEmpty() && g.loaders.isEmpty() ? null : g;
    }

    private static String unity(Investigation inv, String id) {
        try {
            Matcher m = UNITY.matcher(new String(inv.head(id, 4096), StandardCharsets.ISO_8859_1));
            return m.find() ? m.group() : null;
        } catch (IOException ex) {
            return null;
        }
    }

    public void learn(Il2Cpp code) {
        engine = "Unity";
        backend = "IL2CPP";
        metadata = code.version;
        classes = code.classes.size();
        functions = code.classes.stream().mapToInt(c -> c.methods.size()).sum();
        texts = code.texts.size();
        libraryTypes = code.libraryTypes;
        kept.addAll(code.kept);
        assemblies.addAll(code.assemblies.subList(0, Math.min(200, code.assemblies.size())));
        notes.add("Unity compiled the C# code of this game to machine code. Class names, function names and texts can be read, but not what the functions do");
        if (!code.structured) notes.add("The list of classes has a newer layout (version " + code.version + "), so only its texts were read");
    }
}
