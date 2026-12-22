package dev.unrat.engine.findings;

import java.util.HashMap;
import java.util.Map;

/** Titles and plain-English guidance for each detection rule. */
final class Rules {
    private Rules() {}

    record Rule(String id, String title, String category, String explanation, String legitimate, String action) {}

    private static final Map<String, Rule> ALL = new HashMap<>();

    static Rule get(String id) {
        Rule r = ALL.get(id);
        if (r == null) throw new IllegalArgumentException("Unknown rule " + id);
        return r;
    }

    private static void rule(String id, String title, String category, String explanation, String legitimate, String action) {
        ALL.put(id, new Rule(id, title, category, explanation, legitimate, action));
    }

    private static final String ACCOUNT = "If this file was ever run, sign out of all sessions at account.microsoft.com and change the password from a clean device.";
    private static final String QUARANTINE = "Do not launch the file. Quarantine it and compare it with a release from the publisher's own page.";
    private static final String REVIEW = "Open the evidence and check whether the behaviour matches what the project says it does.";

    static {
        rule("CRED-SESSION", "Reads the Minecraft session token", "Minecraft account",
                "This code asks the game for the logged-in player's access token. Whoever holds that token can act as the player until it expires.",
                "Account switchers, authentication mods and server-login helpers need the token. The game itself uses it to join servers.",
                "Confirm that the feature needs account access and that the token only goes to Mojang or Microsoft services. " + ACCOUNT);
        rule("CRED-BROWSER", "References browser credential storage", "Browser credentials",
                "Constants here name the files where browsers keep saved passwords, cookies or encryption keys. A Minecraft mod has no ordinary reason to know these paths.",
                "Rare. A tool that imports browser bookmarks or profiles might name nearby folders.",
                QUARANTINE + " If it was run, change passwords saved in the browser and end active web sessions from a clean device.");
        rule("CRED-DISCORD", "References Discord local storage", "Credential theft",
                "Constants here point at the folder where the Discord desktop app stores its login token.",
                "Rare. Discord Rich Presence uses a local socket and does not need this folder.",
                QUARANTINE + " If it was run, change the Discord password, which invalidates existing tokens.");
        rule("CRED-LAUNCHER", "References launcher account files", "Minecraft account",
                "Constants here name files in which Minecraft launchers store account data and login tokens.",
                "Launchers, instance managers and account-import tools read these files.",
                REVIEW + " " + ACCOUNT);
        rule("CRED-WALLET", "References wallet or messenger data", "Credential theft",
                "Constants here name storage used by cryptocurrency wallets, Telegram or Steam sessions.",
                "Rare in game modifications. Backup utilities may list such folders.",
                QUARANTINE + " If it was run, move wallet funds and end messenger sessions from a clean device.");
        rule("CRED-DPAPI", "Decrypts Windows-protected data", "Credential theft",
                "The code calls the Windows data-protection API that unlocks secrets saved by other programs running as the same user, including browser keys.",
                "Applications also use this API to protect their own settings.",
                REVIEW);
        rule("NET-WEBHOOK", "Contains a Discord webhook address", "Data transmission",
                "The code holds a Discord webhook URL. Webhooks accept messages from anyone who knows the address, which makes them a common destination for stolen data.",
                "Bug reporters and server-to-Discord bridges use webhooks, usually with an address the user configures.",
                "Check what is sent. A fixed webhook inside a client-side mod deserves a clear explanation from its author.");
        rule("NET-BOT", "Contacts the Telegram bot API", "Data transmission",
                "The code refers to the Telegram bot endpoint, which can be used to send messages or files to a private chat.",
                "Server administration mods may offer Telegram notifications.",
                "Check what is sent and whether the bot is something the user configures.");
        rule("NET-RAWIP", "Contacts a hard-coded IP address", "Data transmission",
                "A web address in this code uses a numeric public IP instead of a domain name, which hides who operates the server.",
                "Small projects and test builds sometimes point at a private server this way.",
                REVIEW);
        rule("NET-CHAIN", "Looks up data through a blockchain gateway", "Data transmission",
                "The code refers to a blockchain query. Some malware stores its server address in a smart contract because it cannot be taken down.",
                "Wallet or blockchain integrations use the same calls.",
                REVIEW);
        rule("NET-IPLOOKUP", "Looks up the public IP address", "Data transmission",
                "The code refers to a service that reports the computer's public IP address.",
                "Server-hosting and LAN-sharing mods use this to show a join address.",
                REVIEW);
        rule("NET-USE", "Uses network connections", "Networking",
                "The classes listed can open network connections. This entry exists so you know where network access lives.",
                "Update checks, cosmetics, multiplayer features and API lookups all need networking. It is not a sign of malware by itself.",
                "No action needed on its own. Use the list to see where connections are made.");
        rule("LOAD-REMOTE", "Network access next to class loading", "Dynamic code loading",
                "Network access and class loading meet in the same code. That can let the author, or whoever controls the server, run new code that is not in this file.",
                "Auto-updaters and library bootstrappers download code, normally from a well-known host with a checksum.",
                QUARANTINE + " Behaviour delivered this way cannot be seen by analysing this archive.");
        rule("LOAD-ENCRYPTED", "Decrypts data next to class loading", "Dynamic code loading",
                "The code uses a cipher and defines classes at runtime. If the classes come from the decrypted data, the real behaviour is hidden from inspection.",
                "Some commercial clients encrypt their classes as copy protection.",
                "Treat the hidden part as uninspected. Prefer a release whose code can be read.");
        rule("LOAD-DYNAMIC", "Loads classes at runtime", "Dynamic code loading",
                "This code can create or load classes while the program runs.",
                "Mixin, scripting engines, proxies and mod loaders generate classes routinely.",
                REVIEW);
        rule("LOAD-SCRIPT", "Evaluates scripts", "Dynamic code loading",
                "This code passes text to a script engine for execution.",
                "Macro and scripting mods do this by design.",
                "Check where the script text comes from.");
        rule("DROP-EXEC", "Network, file writing and process start together", "Remote payload",
                "The same code uses the network, writes files and starts a process. Together these steps can install other software.",
                "Installers and self-updaters follow the same pattern.",
                QUARANTINE);
        rule("DROP-FILE", "Downloads to disk", "Remote download",
                "Network access and file writing happen in the same method, so content from the internet may be saved locally.",
                "Resource downloads, caches and update checks behave this way.",
                "Check which address is contacted and where the file goes.");
        rule("EXEC-SHELL", "Runs a command shell", "Process execution",
                "The code starts a process and refers to a command shell or PowerShell.",
                "Launchers and tools that restart the game may use a shell.",
                QUARANTINE);
        rule("EXEC-PROCESS", "Starts another program", "Process execution",
                "The code can start a separate program on this computer.",
                "Opening a folder or web page, restarting the game and launching helper tools all start processes.",
                "Check which program is started and with which arguments.");
        rule("PERSIST", "References a startup location", "Persistence",
                "Constants here name places that make programs start automatically with the computer.",
                "Desktop launchers may offer a start-with-Windows option. Mods should not need it.",
                QUARANTINE + " If it was run, check startup apps and scheduled tasks.");
        rule("DEFENCE", "Refers to commands that weaken security software", "Defence evasion",
                "Constants here are commands that change Windows Defender or firewall settings.",
                "There is no normal reason for a Minecraft mod to do this.",
                QUARANTINE + " If it was run, review Windows Security exclusions and run a full scan.");
        rule("ANTI-ANALYSIS", "Names analysis tools", "Defence evasion",
                "Constants here name virtual machines, debuggers or traffic inspectors, which suggests the code may behave differently when watched.",
                "Anti-cheat and licensing code sometimes performs the same check.",
                REVIEW);
        rule("FS-JAR", "Searches for and writes JAR files", "Filesystem",
                "The code looks for JAR files and writes archives. Self-spreading malware infects other mods this way.",
                "Mod managers, remappers and development tools rewrite JAR files by design.",
                QUARANTINE + " If it was run, treat every JAR in reachable folders as suspect.");
        rule("CLIP-REPLACE", "Reads the clipboard and matches wallet addresses", "Clipboard",
                "The code reads the clipboard and contains patterns for cryptocurrency addresses. Malware swaps copied addresses this way.",
                "Rare outside wallet software.",
                QUARANTINE);
        rule("CLIP-SEND", "Reads the clipboard near network code", "Clipboard",
                "The code reads the system clipboard and can also send data over the network.",
                "Paste-to-upload and share features do this on request.",
                "Check whether the user triggers it.");
        rule("SCREEN", "Captures the screen", "Surveillance",
                "The code takes an image of the whole desktop, not just the game.",
                "Bug reporters may do this on request. The game's own screenshots do not use this API.",
                REVIEW);
        rule("NATIVE", "Loads a native library", "Native code",
                "The code loads a compiled library that Java analysis cannot see into.",
                "Graphics, audio, controller and Discord integrations ship native libraries.",
                "Check that the library is one you expect. UNRAT does not analyse native code.");
        rule("ENCODED", "Hides readable text in an encoded constant", "Obfuscation",
                "An encoded constant decodes to a web address or another recognisable value.",
                "Encoding is sometimes used for compact configuration or test data.",
                "Review the decoded value shown in the evidence.");
        rule("RES-EXE", "Contains an executable program", "Embedded payload",
                "The archive carries a native program file.",
                "Some mods bundle helper tools. Native libraries are listed separately.",
                "Find out what the program is for. UNRAT never runs or analyses it.");
        rule("RES-DISGUISED", "File content does not match its name", "Embedded payload",
                "A file's content type differs from what its name says.",
                "Custom formats sometimes reuse common container types under their own extension.",
                "Treat a program disguised as an image or text file as hostile until explained.");
        rule("RES-NATIVE", "Bundles native libraries", "Native code",
                "The archive carries compiled libraries that Java analysis cannot see into.",
                "Common for graphics, audio, compression and Discord integrations.",
                "Compare the library hashes with an official release if in doubt.");
        rule("RES-OPAQUE", "Contains opaque high-entropy data", "Embedded payload",
                "A file looks encrypted or compressed but matches no known format, so its purpose cannot be determined.",
                "Proprietary asset formats and signatures look the same.",
                "Look for code that reads the file, especially next to decryption.");
        rule("RES-UNDECLARED", "Nested archive not declared to the loader", "Embedded payload",
                "The archive contains another JAR which the mod metadata does not list.",
                "Shaded tools and development leftovers can cause this.",
                "Inspect the nested archive. UNRAT has analysed it where limits allowed.");
        rule("ARC-STRUCTURE", "Irregular archive structure", "Archive integrity",
                "The ZIP structure contains irregularities that can make tools disagree about its contents.",
                "Obfuscators and some packers create these on purpose, and broken build tools by accident.",
                "Compare with an official release.");
        rule("ARC-UNREADABLE", "Some content could not be inspected", "Coverage",
                "Parts of this archive were unreadable or exceeded a limit, so nothing can be said about them.",
                "Heavy obfuscation or damage during download.",
                "Do not read the absence of findings in these parts as a good sign.");
        rule("OBFUSCATION", "Code is heavily obfuscated", "Obfuscation",
                "Most class names carry no meaning, so the code was processed to be hard to read.",
                "Minecraft itself, commercial clients and many closed-source mods are obfuscated. This is not a sign of malware by itself.",
                "Expect lower confidence in all results for this file.");
        rule("AGENT", "Declares a Java agent", "Initialisation",
                "The manifest declares an agent class, which can rewrite other classes before they run.",
                "Profilers, development tools and some mod loaders are agents.",
                REVIEW);
        rule("MISSING-ENTRY", "Declared entrypoint is missing", "Metadata",
                "The metadata names a startup class that is not in the archive. It may be created at runtime or supplied by another mod.",
                "Packaging mistakes and optional integrations cause this.",
                "Check for encrypted or dynamically loaded code.");
    }
}
