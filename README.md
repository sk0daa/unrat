# UNRAT

A file inspector, version 0.2.0, for Windows 10 and 11 (x64).

UNRAT inspects Java archives (`.jar`), Android apps and games (`.apk`) and Windows programs (`.exe`) without running them. It recovers readable source where the format allows it, explains suspicious behaviour with evidence, maps how classes relate, compares a file with a trusted copy, and helps you quarantine or replace it. Everything stays on your computer.

It reads code. It cannot prove that a file is safe, and it never says so.

## Install

`npm run package` writes these to `release/`:

| File | Use |
| --- | --- |
| `UNRAT-0.2.0-x64-setup.exe` | Installs for the current user. No administrator rights needed. |
| `UNRAT-0.2.0-x64-portable.zip` | Unpack anywhere and run `UNRAT.exe`. |
| `SHA256SUMS.txt` | Hashes of both files. |

Java is included. The Microsoft WebView2 runtime is part of Windows 11. On a Windows 10 PC without it, the installer downloads it from Microsoft, which is the only time anything needs the internet.

The files are not code-signed, so Windows SmartScreen can warn on first launch.

UNRAT keeps its data in `%LOCALAPPDATA%\dev.unrat.desktop`. Set `UNRAT_DATA_DIR` to use another folder.

## What it does

- **Import**: files from the table below, including those nested inside others. Reads Fabric, Quilt, Forge, NeoForge and legacy metadata, mixins, access wideners and manifests.
- **Source**: Java recovered with Vineflower, exact bytecode, go to definition, find references, search, tabs, split view, bookmarks and notes.
- **Findings**: 73 rules, each with evidence, an explanation, possible innocent reasons and a recommended action.
- **Contents**: for apps and programs, who signed them and whether they changed since, permissions in plain words, what starts by itself, the game engine, VR support, and what each program uses from Windows.
- **Class graph**: packages, classes, methods, entrypoints, findings, or the neighbourhood of one class.
- **Strings and resources**: categorised strings with secrets redacted, image and text previews, and a hex view.
- **Compare**: against a trusted archive, with side-by-side source.
- **Recovery**: quarantine and restore, replacement with undo, mods folder scan, source export to a folder, and comparison with a source project.
- **Source download**: the ZIP holds the recovered source. If the code is obfuscated, it is cleaned up and comes with a list of every new name with the original one. Bundled libraries that are recognised by name, and the copy from before the clean-up, can be left out. See [what the clean-up can undo](#source-clean-up).
- **Reports**: HTML, PDF and JSON, with user names, paths and secrets removed by default.

## What it can read

| File | What you get | What you do not get |
| --- | --- | --- |
| `.jar`, `.zip`, `.class` | Java source | Names that were deleted |
| `.apk`, `.xapk`, `.apks`, `.apkm`, `.dex` | Java source of the Android part, permissions, signature, libraries | Kotlin as Kotlin: it is shown as Java |
| `.exe`, `.dll` made with .NET, and Unity games that ship .NET code | C#-like listings of every class and its exact instructions | Original source files |
| Other `.exe`, `.dll` and `.so` | Signature, Windows or Android functions used, texts, addresses, packed or embedded content, machine code around the start | Source. Machine code cannot be turned back into it |
| Unity games compiled with IL2CPP, which most VR games are | Names of the game's classes and functions, and its texts, unless they are encrypted | What the functions do |
| Unreal games | Android part, texts and addresses in the native libraries | The game's own code and packed data |
| Electron programs and `.asar` | JavaScript as shipped | |

An installer only shows itself. What it installs is compressed inside and is reported as not inspected.

To check a VR game, open the `.apk` without installing it. Look at the findings, then at what it asks for under "Contents". If you can get the game from its official store too, use "Compare": it shows which parts of the copy differ. Check the signer of both under "Contents" as well: a copy signed by someone else was changed or repackaged.

## Source clean-up

"Download source" on the analysis page looks for obfuscation and undoes what it can:

- Meaningless or illegal names become readable and unique, such as `Class012_Screen` or `method034`, the same everywhere they are used. A real name is restored if the file still holds it.
- Hidden text is decoded: Base64, XOR and similar decoders, AES and other common ciphers with the key in the file, character arrays, decoders keyed by the calling method, decoding loops in the middle of other code, and text joined with values through a custom `invokedynamic` linker.
- Calls, fields and constructors hidden behind `invokedynamic` are turned back into normal ones, when the linker looks them up by a name that is in the file. Decoder parts that nothing uses any more are removed.
- Hidden numbers, conditions that are always true or false, unreachable code, pointless error handlers and misleading markers are simplified.

UNRAT works these out by reading the instructions. It never runs code from the file.

It cannot bring back names that are gone, or undo other `invokedynamic` tricks, native code or a server, nor code that runs in its own virtual machine. The clean-up can make mistakes. Clear the option in the download dialog to get the source as recovered next to it.

Libraries are recognised by package name or by being a nested archive. A library that was renamed stays in. Because a name can lie, classes with findings always stay in too, and the README in the ZIP lists what was left out.

Minecraft names such as `class_310` stay as they are.

Findings belong to the original archive. UNRAT checks compiled code, so opening an exported source ZIP shows "Not checked", not a clean result. The README in the ZIP lists the original findings.

## Shortcuts

| Keys | Action |
| --- | --- |
| Ctrl+O | Open a file |
| Ctrl+K or Ctrl+P | Command palette and class search |
| Ctrl+F / Ctrl+Shift+F | Find in file / search everything |
| F12 or Ctrl+click / Shift+F12 | Open definition / find references |
| Alt+Left / Alt+Right | Back / forward |
| Ctrl+W, Ctrl+Tab, Ctrl+\ | Close tab, next tab, split |
| Ctrl+B, Ctrl+J, Ctrl+I | Toggle explorer, bottom panel, inspector |
| Ctrl+Alt+Z | Undo a layout change |
| F11, Escape | Full screen, close overlay |

## Build from source

Needs Node 24, Rust 1.91 or newer with the MSVC toolchain, and the Windows SDK. The first build downloads a Java 21 JDK from Adoptium if none is installed, and checks its hash.

```powershell
npm install
npm run engine      # Java engine, trimmed runtime, licence notices
npm run tauri dev   # run with live reload
npm run package     # installer and portable ZIP in release/
```

## Test

```powershell
npm test
npm run typecheck
cd analysis-engine; .\gradlew.bat test
cd src-tauri; cargo test; cargo clippy --all-targets -- -D warnings
```

The test files in `fixtures/` are harmless. They contain the patterns the rules look for, but nothing that works.

## More

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the parts fit together and how untrusted files are contained
- [docs/DETECTION.md](docs/DETECTION.md): every rule, and what the analysis cannot see
- [PROGRESS.md](PROGRESS.md): status, test results and known issues
