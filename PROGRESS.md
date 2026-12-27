# Progress

Version 0.2.0. Last updated 27 December 2026.

## Completed

- Java engine: archive reader, metadata, bytecode, source recovery, 73 detection rules, strings, graph, comparison
- Android apps and games, Windows programs, .NET, Unity and native libraries, with the same search, graph, findings, comparison, reports and source download as Java archives
- Rust backend: AppContainer sandbox, worker recovery, quarantine, replacement and undo, storage, reports, dialogs
- Interface: every view in the specification, including command palette, split editor, graph and settings
- Source download as ZIP, with a cleaned-up copy when the code is obfuscated
- Comparison with a trusted archive and with a trusted source project
- Installer, portable ZIP and third-party licence notices

## Test results

Run on 27 December 2026 on one Windows 11 Home PC (build 26300).

| Check | Result |
| --- | --- |
| Engine tests (Gradle) | 60 passed |
| Backend tests (Cargo), including the sandbox | 21 passed |
| Interface tests (Vitest) | 27 passed |
| TypeScript, `cargo clippy -D warnings`, `cargo fmt --check` | Clean |
| Production build, installer, portable ZIP | Built |

Checked with version 0.2.0 by operating the real app in its sandbox:

- A harmless synthetic app and program, and an updater, a VR streaming app, a microphone app and a Unity game (30,449 classes) from real publishers: overview, findings, evidence, Java, C#, machine code and manifest views
- Source download of a .NET program (542 files) and an Android app
- Comparing an original app with a copy in which one byte was changed: only the changed library differs, and the signature is reported as broken
- An HTML report of an Android app

The engine alone also read notepad, curl, several Unity games and Electron programs. About 1,300 deliberately damaged programs and apps are part of the tests, and none stopped it.

Measured once in the app: Steam Link VR 2.4 s, the Unity game with 30,449 classes (28 MB) 13 s.

Checked with version 0.1.0 by operating the real app:

- Import by drop, findings with evidence highlighting, graph with drill-down, strings, resources, search, definition, references, back and forward, split view, notes, bookmarks, reviews
- Comparison and side-by-side source for archives and for a source project
- Folder scan, quarantine, replacement, undo and restore. All files matched their original hashes afterwards.
- HTML, JSON and PDF reports saved through the Windows dialog, with no user name in the output
- Damaged, empty, missing and deliberately malformed files, and cancelling a long job (stopped in 86 ms, engine still usable)
- Source download through the Windows dialog: a small scrambled sample (all hidden texts decoded), Guava with all 2,002 classes scrambled (about 13 s, none failed), Fabric API (nothing to undo), and cancelling, which leaves no file behind
- A real 1,105-class client with unreadable names, disguised nested classes, 9,799 hidden texts and a custom text linker: every class recovered, and no unreadable names left in the cleaned copy. The exported ZIP opens as "Not checked".
- A real 488-class client that used to crash the worker, because one class needs more than 2 GB to decompile: exported completely, with 31,658 hidden calls and 2,065 hidden texts restored. The source shrank from about 30 MB to 3 MB. Three files still hold a method that could not be decompiled.
- Ending the worker in the middle of an export: a new worker finished it
- Leaving out libraries, with a sample that packs in part of Guava
- Installed and portable builds: launch, sandbox check, analysis and source recovery. Also a second launch and uninstall.

Measured once: Fabric API 0.119.2 (1,453 classes, 47 nested archives) was on screen 0.87 s after the drop. It had no elevated findings, and neither did Guava 33.4.0. An archive of 15,457 library classes (28 MB) took 4.0 s, and its package graph 0.6 s more.

## Not tested

- Malicious apps, programs or VR games. The warnings were tried on harmless samples and ordinary software only.
- Unreal games, `.obb` files from a real game, and x86 Android libraries
- Running the version 0.2.0 installer. Its contents match the portable build, which was started and opened six files.
- Source clean-up on more than two real obfuscated mods. Other obfuscators use other tricks.
- Windows 10, other PCs, and high-DPI or multi-monitor setups
- The installer's WebView2 download, because WebView2 was already present
- Real malware. None was downloaded, so detection accuracy is unknown.
- A real Minecraft client JAR. The 15,457-class archive stood in for one.
- Forge, NeoForge and Quilt mods in the real app. Their metadata is covered by automated tests with small fixtures.

## Known issues

- Machine code is not turned back into source. For IL2CPP and Unreal games, most of the game logic stays unread.
- A warning about permissions or recording is common in honest VR games, because voice chat needs both.
- The installer and executable are not code-signed, so SmartScreen can warn.
- The source view shows strings as they are in the code. Redaction covers the strings view, findings and reports.
- Two recovered versions of a class can differ because of the compiler or decompiler, not the author.
- The graph leaves out some nodes in very large archives, and says how many.
- Source clean-up cannot recover deleted names, and leaves calls and text behind unusual `invokedynamic` linkers, native code or a server.
- Kotlin files are matched in a source project, but recovered code is always shown as Java.
- Quilt and Fabric names stay in intermediary form, such as `class_310`. No mappings are included.

- The worker stopped by itself in 1 of 17 test exports of the same obfuscated client, for a reason that was not found. More than 20 runs of the engine alone did not repeat it. It now logs why it ended, and exports continue by themselves.
- Findings are based on the code as submitted. Calls hidden behind `invokedynamic` are not seen by the rules, so a heavily obfuscated file can look calmer than it is. The 488-class client starts PowerShell, for example, and no finding says so.

## Remaining

- Code signing
- Run the detection rules on de-obfuscated code
- Tests on Windows 10 and with real clients
- Detection tuning with a reviewed collection of real mods
