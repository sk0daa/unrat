package dev.unrat.engine.binary;

import dev.unrat.engine.models.ClassInfo.Text;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** What is known about one Windows program or native library. */
public final class Program {
    /** {@code names} are the functions used from the library, when the file says which. */
    public record Library(String name, int functions, List<String> names) {}

    private record Mark(Pattern pattern, String label, boolean packer) {}

    public final String id;
    /** "windows" or "elf". */
    public final String format;
    public String type;
    public String architecture;
    public long size;
    /** What the file is according to its name. Names can be forged. */
    public String component;
    public final Map<String, String> version = new LinkedHashMap<>();
    public Authenticode.Result signature;
    public final List<Library> libraries = new ArrayList<>();
    public int imports;
    public int exports;
    public final List<String> exported = new ArrayList<>();
    public final List<PeFile.Section> sections = new ArrayList<>();
    public long attached;
    /** How the program was built or packed, such as "PyInstaller". */
    public final Set<String> built = new LinkedHashSet<>();
    /** Set when the real code only appears while the program runs. */
    public String packed;
    public boolean administrator;
    public boolean early;
    public String runtime;
    public String assembly;
    public final List<String> references = new ArrayList<>();
    public final List<String> notes = new ArrayList<>();
    /** Every imported function in lower case, for the rules. */
    @com.fasterxml.jackson.annotation.JsonIgnore
    public final Set<String> calls = new LinkedHashSet<>();

    private Program(String id, String format) {
        this.id = id;
        this.format = format;
    }

    private static final Map<String, String> COMPONENTS = Map.ofEntries(
            Map.entry("unityplayer.dll", "Unity engine"), Map.entry("libunity.so", "Unity engine"), Map.entry("libmain.so", "Unity start code"),
            Map.entry("gameassembly.dll", "Game code compiled by Unity"), Map.entry("libil2cpp.so", "Game code compiled by Unity"),
            Map.entry("mono-2.0-bdwgc.dll", "Mono runtime for Unity"), Map.entry("libmonobdwgc-2.0.so", "Mono runtime for Unity"), Map.entry("lib_burst_generated.so", "Game code compiled by Unity Burst"),
            Map.entry("lib_burst_generated.dll", "Game code compiled by Unity Burst"), Map.entry("libunreal.so", "Unreal Engine and game code"), Map.entry("libue4.so", "Unreal Engine and game code"),
            Map.entry("libgodot_android.so", "Godot engine"), Map.entry("libovrplugin.so", "Meta VR"), Map.entry("ovrplugin.dll", "Meta VR"), Map.entry("libvrapi.so", "Meta VR"),
            Map.entry("libovrplatformloader.so", "Meta store services"), Map.entry("libopenxr_loader.so", "OpenXR for VR headsets"), Map.entry("openxr_loader.dll", "OpenXR for VR headsets"),
            Map.entry("openvr_api.dll", "SteamVR"), Map.entry("steam_api.dll", "Steam"), Map.entry("steam_api64.dll", "Steam"), Map.entry("libc++_shared.so", "C++ runtime"),
            Map.entry("discord_game_sdk.dll", "Discord"), Map.entry("libpxr_api.so", "Pico VR"), Map.entry("libaudiopluginoculusspatializer.so", "Meta audio"),
            Map.entry("ffmpeg.dll", "Media playback"), Map.entry("d3dcompiler_47.dll", "Microsoft graphics"), Map.entry("vulkan-1.dll", "Vulkan graphics"), Map.entry("webview2loader.dll", "Microsoft WebView"));

    public static String component(String path) {
        String name = path.substring(path.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT);
        return COMPONENTS.get(name);
    }

    private static Mark m(String pattern, String label, boolean packer) {
        return new Mark(Pattern.compile(pattern), label, packer);
    }

    private static final List<Mark> MARKS = List.of(
            m("^Inno Setup Setup Data", "Inno Setup installer", false), m("NullsoftInst|Nullsoft Install System", "NSIS installer", false),
            m("_MEIPASS|PyInstaller", "PyInstaller (Python)", false), m("NUITKA_ONEFILE_PARENT", "Nuitka (Python)", false), m("ELECTRON_RUN_AS_NODE", "Electron (JavaScript)", false),
            m("AU3!EA0|This is a third-party compiled AutoIt script", "AutoIt script", false), m("^Go build ID: |^go\\.buildid", "Go", false), m("/rustc/[0-9a-f]{40}", "Rust", false),
            m("DOTNET_BUNDLE_EXTRACT_BASE_DIR", ".NET", false), m("^UnityMain$", "Unity player", false), m("launch4j", "Launch4j (Java)", false),
            m("7-Zip SFX|;!@Install@!UTF-8!", "7-Zip self-extracting archive", false), m("WinRAR SFX|winrarsfxmappingfile", "WinRAR self-extracting archive", false),
            m("\\bConfuserEx? v\\d|ConfusedByAttribute", "ConfuserEx", true), m("^SmartAssembly|PoweredByAttribute", "SmartAssembly", true), m("DotfuscatorAttribute", "Dotfuscator", false),
            m("UPX!", "UPX", true));

    private static final Map<String, String> SECTIONS = Map.ofEntries(Map.entry("UPX0", "UPX"), Map.entry("UPX1", "UPX"), Map.entry(".themida", "Themida"), Map.entry(".winlice", "WinLicense"),
            Map.entry(".vmp0", "VMProtect"), Map.entry(".vmp1", "VMProtect"), Map.entry(".aspack", "ASPack"), Map.entry("MPRESS1", "MPRESS"), Map.entry(".enigma1", "Enigma Protector"),
            Map.entry(".petite", "Petite"), Map.entry(".nsp0", "NsPack"), Map.entry(".boxstub", "BoxedApp"));

    /** Texts that say how a program was made. */
    static boolean telling(String s) {
        for (Mark m : MARKS) if (m.pattern.matcher(s).find()) return true;
        return false;
    }

    public static Program of(String id, PeFile pe) {
        Program p = new Program(id, "windows");
        p.size = pe.size;
        p.architecture = pe.architecture();
        p.component = component(id);
        p.type = (pe.clr != null ? ".NET " : "") + (pe.library ? "library" : pe.subsystem == 1 ? "driver" : pe.subsystem == 3 ? "console program" : "program");
        p.version.putAll(pe.version);
        p.signature = Authenticode.check(pe);
        Map<String, List<String>> libraries = new LinkedHashMap<>();
        for (PeFile.Import i : pe.imports) {
            libraries.computeIfAbsent(i.library(), k -> new ArrayList<>()).add(i.name());
            p.calls.add(plain(i.name()));
        }
        libraries.forEach((name, names) -> p.libraries.add(new Library(name, names.size(), List.copyOf(names.subList(0, Math.min(400, names.size()))))));
        p.imports = pe.imports.size();
        p.exports = pe.exports.size();
        pe.exports.stream().limit(400).forEach(e -> p.exported.add(e.name()));
        p.sections.addAll(pe.sections);
        p.attached = pe.overlay == null ? 0 : pe.overlay.size();
        p.administrator = pe.manifest != null && (pe.manifest.contains("requireAdministrator") || pe.manifest.contains("highestAvailable"));
        p.early = pe.earlyCode;
        for (PeFile.Section s : pe.sections) {
            String packer = SECTIONS.get(s.name());
            if (packer != null) p.pack(packer);
        }
        // Without a known name, code that looks random and brings hardly any imports is packed as well.
        PeFile.Section start = pe.section(pe.entry);
        if (p.packed == null && pe.clr == null && start != null && start.entropy() > 7.2 && pe.imports.size() < 40) p.pack("an unknown packer");
        p.notes.addAll(pe.problems);
        return p;
    }

    public static Program of(String id, ElfFile elf) {
        Program p = new Program(id, "elf");
        p.size = elf.size;
        p.architecture = elf.architecture();
        p.component = component(id);
        p.type = elf.library ? "native library" : "native program";
        for (String l : elf.libraries) p.libraries.add(new Library(l, 0, List.of()));
        p.imports = elf.imports.size();
        p.exports = elf.exports.size();
        elf.exports.stream().limit(400).forEach(p.exported::add);
        elf.imports.forEach(i -> p.calls.add(plain(i)));
        if (elf.selfModifying()) p.notes.add("Part of the file can be changed and run at the same time");
        p.notes.addAll(elf.problems);
        return p;
    }

    /** Windows offers most functions in two forms, marked by a last letter. */
    public static String plain(String name) {
        return (name.length() > 4 && (name.endsWith("A") || name.endsWith("W")) && Character.isLowerCase(name.charAt(name.length() - 2)) ? name.substring(0, name.length() - 1) : name).toLowerCase(Locale.ROOT);
    }

    private void pack(String name) {
        packed = name;
        built.add(name.startsWith("an ") ? "Packed" : name);
    }

    public void learn(List<Text> texts) {
        for (Text t : texts) {
            for (Mark m : MARKS) {
                if (built.contains(m.label) || !m.pattern.matcher(t.value()).find()) continue;
                if (m.packer) pack(m.label);
                else built.add(m.label);
            }
        }
    }
}
