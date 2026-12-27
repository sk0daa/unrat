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

    private static final String PHONE = "Do not install the app. If it is installed, remove its access in the settings, uninstall it, and change passwords from another device.";

    static {
        rule("CRED-SESSION", "Reads the Minecraft session token", "Minecraft account",
                "This code asks the game for the logged-in player's access token. Whoever holds that token can act as the player until it expires.",
                "Account switchers, authentication mods and server-login helpers need the token. The game itself uses it to join servers.",
                "Confirm that the feature needs account access and that the token only goes to Mojang or Microsoft services. " + ACCOUNT);
        rule("CRED-BROWSER", "References browser credential storage", "Browser credentials",
                "Constants here name the files where browsers keep saved passwords, cookies or encryption keys. A game or a mod has no ordinary reason to know these paths.",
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
                "Check what is sent. A fixed webhook inside a game or client-side mod deserves a clear explanation from its author.");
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
                "Multiplayer and server-hosting features use this to show a join address.",
                REVIEW);
        rule("NET-USE", "Uses network connections", "Networking",
                "The classes listed can open network connections. This entry exists so you know where network access lives.",
                "Update checks, cosmetics, multiplayer features and API lookups all need networking. It is not a sign of malware by itself.",
                "No action needed on its own. Use the list to see where connections are made.");
        rule("LOAD-REMOTE", "Network access next to class loading", "Dynamic code loading",
                "Network access and class loading meet in the same code. That can let the author, or whoever controls the server, run new code that is not in this file.",
                "Auto-updaters and library bootstrappers download code, normally from a well-known host with a checksum.",
                QUARANTINE + " Behaviour delivered this way cannot be seen by analysing this file.");
        rule("LOAD-ENCRYPTED", "Decrypts data next to class loading", "Dynamic code loading",
                "The code uses a cipher and defines classes at runtime. If the classes come from the decrypted data, the real behaviour is hidden from inspection.",
                "Some commercial clients encrypt their classes as copy protection.",
                "Treat the hidden part as uninspected. Prefer a release whose code can be read.");
        rule("LOAD-DYNAMIC", "Loads classes at runtime", "Dynamic code loading",
                "This code can create or load classes while the program runs.",
                "Plugin systems, scripting engines, proxies and mod loaders do this routinely.",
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
                "Launchers and chat programs may offer a start-with-Windows option. Games and mods should not need it.",
                QUARANTINE + " If it was run, check startup apps and scheduled tasks.");
        rule("DEFENCE", "Refers to commands that weaken security software", "Defence evasion",
                "Constants here are commands that change Windows Defender or firewall settings.",
                "There is no normal reason for a game or a mod to do this.",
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
                "The code takes images of the whole screen, not just of the game.",
                "Bug reporters may do this on request. The game's own screenshots do not use this API.",
                REVIEW);
        rule("NATIVE", "Loads a native library", "Native code",
                "The code loads a compiled library, which can do more than the code around it shows.",
                "Graphics, audio, controller and Discord integrations ship native libraries.",
                "Check that the library is one you expect. Its texts and the functions it uses are listed with the file.");
        rule("ENCODED", "Hides readable text in an encoded constant", "Obfuscation",
                "An encoded constant decodes to a web address or another recognisable value.",
                "Encoding is sometimes used for compact configuration or test data.",
                "Review the decoded value shown in the evidence.");
        rule("RES-EXE", "Contains an executable program", "Embedded payload",
                "The archive carries a native program file.",
                "Some mods bundle helper tools. Native libraries are listed separately.",
                "Find out what the program is for. UNRAT reads it but never runs it.");
        rule("RES-DISGUISED", "File content does not match its name", "Embedded payload",
                "A file's content type differs from what its name says.",
                "Custom formats sometimes reuse common container types under their own extension.",
                "Treat a program disguised as an image or text file as hostile until explained.");
        rule("RES-NATIVE", "Bundles native libraries", "Native code",
                "The file carries compiled libraries. Their texts and the functions they use were read, but not everything they do.",
                "Common for game engines, graphics, audio, compression and Discord integrations.",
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
                "Parts of this file were unreadable or exceeded a limit, so nothing can be said about them.",
                "Heavy obfuscation or damage during download.",
                "Do not read the absence of findings in these parts as a good sign.");
        rule("OBFUSCATION", "Code is heavily obfuscated", "Obfuscation",
                "Most class names carry no meaning, so the code was processed to be hard to read.",
                "Minecraft itself, commercial clients, most Android apps and many closed-source mods are obfuscated. This is not a sign of malware by itself.",
                "Expect lower confidence in all results for this file.");
        rule("AGENT", "Declares a Java agent", "Initialisation",
                "The manifest declares an agent class, which can rewrite other classes before they run.",
                "Profilers, development tools and some mod loaders are agents.",
                REVIEW);
        rule("MISSING-ENTRY", "Declared entrypoint is missing", "Metadata",
                "The metadata names a startup class that is not in the archive. It may be created at runtime or supplied by another mod.",
                "Packaging mistakes and optional integrations cause this.",
                "Check for encrypted or dynamically loaded code.");
        rule("NET-PASTE", "Refers to a text or file sharing site", "Data transmission",
                "The file names a site where anyone can store text or files. Malware uses such sites to fetch instructions or to drop stolen data.",
                "Debug log uploads and small update checks use them too.",
                REVIEW);
        rule("DESTROY", "Refers to commands that delete backups", "Destructive behaviour",
                "Constants here are commands that delete Windows restore points or turn off recovery. Ransomware does this so that files cannot be brought back.",
                "Rare. Backup and disk-cleaning tools may contain such commands.",
                QUARANTINE + " If it was run, disconnect the computer from the network and check whether your files still open.");
        rule("INJECT", "Can put code into other programs", "Process manipulation",
                "The file uses Windows functions that write into another running program and start code there. Malware hides inside trusted programs this way.",
                "Debuggers, overlays, anti-cheat, crash reporters and mod loaders use the same functions.",
                REVIEW + " Without a clear reason, do not run the file.");
        rule("KEYBOARD", "Can watch the keyboard", "Surveillance",
                "The file can receive key presses made in other programs, which is how keyloggers work.",
                "Games and voice chat use this for shortcuts, for example push to talk, or to block the Windows key.",
                "Check what the keys are used for, especially next to network access or file writing.");
        rule("SMS", "Reads or sends text messages", "Personal data",
                "This code works with text messages. They often contain login codes, and sending them can cost money.",
                "Messaging apps and apps that fill in a login code for you.",
                PHONE);
        rule("CONTACTS", "Reads contacts or calls", "Personal data",
                "This code reads the list of contacts or the call history.",
                "Apps that let you find or invite friends ask for contacts.",
                "Check that there is a visible feature for this and that you can refuse it.");
        rule("MICROPHONE", "Records sound", "Surveillance",
                "This code records from the microphone.",
                "Voice chat in multiplayer games needs this.",
                "Allow the microphone only if the game has voice chat, and check where the recording goes.");
        rule("LOCATION", "Finds out where the device is", "Personal data",
                "This code asks the device for its location.",
                "Older Android versions need this permission to find Bluetooth devices. Maps and some multiplayer matching use it.",
                "Refuse the location permission. A VR game works without it.");
        rule("DEVICE-ID", "Reads numbers that identify the device", "Personal data",
                "This code reads the serial number, phone number or SIM number, which can be used to recognise a person.",
                "Advertising and older analytics libraries do this.",
                REVIEW);
        rule("INSTALL", "Installs other apps", "Remote payload",
                "This code asks Android to install another app package. That app could do anything and is not part of this file.",
                "App stores, launchers and games that update themselves.",
                "Do not allow the app to install others. Check where the package comes from.");
        rule("ACCESSIBILITY", "Uses accessibility control", "Surveillance",
                "This code reads the screen or presses buttons through Android's accessibility access.",
                "Screen readers, password managers and automation apps.",
                PHONE);
        rule("DEVICE-ADMIN", "Uses device administrator rights", "Device control",
                "This code can lock the device, change its password or erase it.",
                "Company management and find-my-device apps.",
                PHONE);
        rule("ROOT", "Looks for root access", "Device control",
                "The code refers to the program that gives full control over an Android device.",
                "Many games only check for it to stop cheating, and refuse to start when they find it.",
                "Check whether it only looks for the program or runs commands with it.");
        rule("ASKS-SMS", "Asks for access to text messages", "Permissions",
                "The app's manifest asks for text messages. They often contain login codes, and sending them can cost money.",
                "Messaging apps. A VR game or any other game has no use for this.",
                PHONE);
        rule("ASKS-INSTALL", "Asks to install or remove apps", "Permissions",
                "The app wants to be allowed to install or remove other apps.",
                "App stores, launchers and games that update themselves outside a store.",
                "Refuse this permission when the app asks for it.");
        rule("ASKS-ACCESSIBILITY", "Offers itself as an accessibility service", "Permissions",
                "If you turn this on, the app can read everything on the screen and press any button. Banking trojans depend on it.",
                "Screen readers, password managers and automation apps. A game has no use for it.",
                PHONE);
        rule("ASKS-ADMIN", "Wants to become a device administrator", "Permissions",
                "As an administrator the app can lock the device and is hard to remove.",
                "Company management and find-my-device apps.",
                PHONE);
        rule("ASKS-NOTIFICATIONS", "Wants to read all notifications", "Permissions",
                "If you allow this, the app sees the notifications of every other app, including login codes.",
                "Watch and headset companion apps show your notifications elsewhere.",
                "Refuse this access unless the app has a feature that needs it.");
        rule("ASKS-PERSONAL", "Asks for personal data", "Permissions",
                "The app asks for access to contacts, calls, calendar, location or accounts.",
                "Finding friends needs contacts, and older Android versions need the location to find Bluetooth controllers.",
                "Refuse what has no visible purpose. Compare the list with the page of the game in its official store.");
        rule("ASKS-CONTROL", "Asks for far-reaching control", "Permissions",
                "The app asks for access that goes beyond its own window, such as all files or drawing over other apps.",
                "Modded games ask for all files so that they can load mods. Overlays need to draw over other apps.",
                "Allow it only if you know which feature needs it.");
        rule("STARTS-ITSELF", "Starts together with the device", "Persistence",
                "Android runs part of this app every time the device starts, without you opening it.",
                "Alarm, chat and backup apps need this, and some notification libraries add it. A game rarely does.",
                "Check what the listed part does.");
        rule("APP-DEBUGGABLE", "Built as a test version", "Metadata",
                "The app was built with debugging turned on, which stores do not accept.",
                "Developers' own builds and modded games.",
                "Get the game from its official page or store.");
        rule("APP-UNSIGNED", "The app is not signed", "App integrity",
                "Every Android app must be signed before it can be installed. This one was changed or never finished.",
                "Files on their way through modding tools.",
                "Get the game from its official page or store.");
        rule("APP-TEST-SIGNED", "Signed with a public test key", "App integrity",
                "The app carries the signature that development and modding tools use by default. Anyone can make it, so it does not show who the app is from.",
                "Developers' own builds and modded games are signed this way.",
                "If this claims to be a finished game, someone else has repacked it. Compare it with the official version.");
        rule("SIGNATURE-BROKEN", "The signature does not match the file", "App integrity",
                "The file was changed after its maker signed it, or the signature was copied from another file.",
                "Patches and modding tools change files without signing them again. Damaged downloads look the same.",
                QUARANTINE);
        rule("APP-HIDDEN", "The app's main code is missing", "Obfuscation",
                "The manifest names classes that Android starts first, but they are not in the file. A packer usually hides them and unpacks them while the app runs.",
                "Some commercial games use packers against cheating and copying. Parts of split packages can also be missing.",
                "Treat the app as not inspected. The absence of other findings means nothing here.");
        rule("APP-EXTRA-CODE", "Carries code that Android does not start itself", "Dynamic code loading",
                "Android code lies outside the usual place, so the app has to load it on its own. UNRAT has read it.",
                "Advertising libraries, plugins and mod loaders do this.",
                "Look at the classes in the listed files and at the code that loads them.");
        rule("MOD-LOADER", "Contains a mod loader or code injection tool", "Modified game",
                "The package contains files of a tool that adds code to a game. The game was changed by someone other than its maker.",
                "Modded VR games, for example Beat Saber, are made exactly like this.",
                "Make sure you trust whoever modified it. Compare the package with the official game.");
        rule("GAME-ENCRYPTED", "The game hides its code information", "Obfuscation",
                "The file in which Unity stores the names and texts of the game's code is encrypted.",
                "Games do this against cheating and copying.",
                "Treat the game code as not inspected. Look at the permissions, the Android code and where the file came from.");
        rule("GAME-PROCESS", "The game may start other programs", "Process execution",
                "Unity removes system functions that nothing uses. The one for starting programs is still there.",
                "Libraries can keep it without using it, and some games open a folder or web page with it. An Android device does not allow much here.",
                "On its own this means little.");
        rule("PROGRAM-INSIDE", "Carries another program inside", "Embedded payload",
                "A second program is stored in the resources of this one, so it can be written to disk and started.",
                "Installers, driver tools and updaters are built this way. UNRAT has read the inner program too where limits allowed.",
                "Look at the findings and the signature of the inner program.");
        rule("PACKED", "The program's code is packed", "Obfuscation",
                "The real code only appears while the program runs, so most of it could not be inspected.",
                "Copy protection of commercial games and small tools that save space.",
                "Treat the program as not inspected. The absence of other findings means nothing here.");
        rule("ADMINISTRATOR", "Asks for administrator rights", "Permissions",
                "Windows asks for permission to give this program full control over the computer when it starts.",
                "Installers, driver tools and some anti-cheat programs need this. A game itself usually does not.",
                "Refuse unless you know why it is needed.");
        rule("INSTALLER", "Installs files that were not inspected", "Coverage",
                "This is an installer or a self-extracting archive. What it installs is compressed inside and was not read.",
                "Most Windows software comes this way.",
                "Unpack it with 7-Zip without running it, put the files into a ZIP file and open that here.");
    }
}
