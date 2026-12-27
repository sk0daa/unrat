# Architecture

```
React interface (WebView2)          src/
        |  typed commands
Rust backend                        src-tauri/src/
        |  length-limited JSON over pipes
Java worker in an AppContainer      analysis-engine/
```

| Part | Responsibility |
| --- | --- |
| Interface | Presentation only. It has no direct file or network access. |
| Rust backend | Files, quarantine, SQLite, reports, dialogs, and starting and stopping the worker. |
| Java worker | Reads archives with its own ZIP reader, parses classes with ASM, reads programs, Android apps and games (see below), decompiles with Vineflower, and undoes obfuscation for source downloads. The build patches Vineflower so that its loops can be stopped: Java no longer supports ending a thread from outside. When memory runs short, classes are decompiled one at a time, and a single method that still needs too much is given up. If the worker is lost anyway, a new one finishes the job with one class at a time. |

## How untrusted files are contained

1. The original is only read. The backend copies it to a private folder under its SHA-256 and works on the copy.
2. The worker runs in a Windows AppContainer with no capabilities. It cannot use the network, and it can read only its runtime, its own code and the private copies.
3. A job object limits memory, allows one process, so the worker cannot start another, and ends the worker when UNRAT closes.
4. Archive bytes are parsed as data. They are never put on a class path or given to a class loader.
5. Entry size, total size, entry count and nesting depth are limited. Anything skipped is reported and the result is marked incomplete.
6. Archive entries are never extracted to disk under their own names. Exported source is written as text, with names checked so that nothing leaves the chosen folder.
7. If the worker crashes or runs out of time, it is replaced and the open files are loaded again.

On start, UNRAT asks the worker to read a file and open a connection that must both fail. Settings shows the result.

## Programs, Android apps and games

`Modules` finds these inside the opened file and turns each into the same class and method records that Java uses, so search, graph, findings and comparison work for all of them.

- `android/`: the binary manifest, permissions, all signature schemes, and Android code. dex2jar converts one class at a time to Java bytecode in memory, which the decompiler then reads. Instruction offsets in evidence refer to the converted code. Comparison uses a fingerprint of the original instructions, because converting the same class twice can give a different order.
- `binary/`: Windows and Linux program headers, Authenticode, texts, and installers and bundles. iced-x86 lists x64 and x86 machine code. The signature check covers whether the content still matches and who signed it. It does not check whether Windows trusts the signer.
- `dotnet/`: a reader for .NET metadata and instructions, written for UNRAT. It never loads an assembly.
- `game/`: which engine a game uses, and the names and texts in Unity's IL2CPP metadata. Encrypted metadata is reported, not decrypted.

These readers treat every number in a file as wrong until checked. A part that cannot be read is listed as not inspected, and the rest is still analysed.

## Source clean-up

`analysis-engine/.../deobfuscation/` prepares cleaned copies of classes in memory and gives them to the decompiler. The copies are never loaded, run or saved as classes.

- `Names` decides which names mean nothing and picks new ones. A method and everything that overrides it get the same name. Methods that override the Java library, mixin members, records and annotations keep theirs.
- `Cleaner` simplifies constants, conditions, dead code, error handlers and flags.
- `Evaluator` works out hidden text. It is a small interpreter for numbers, text and arrays with a fixed list of library functions. Files, network, reflection and creating the archive's own objects are not on it, and any other instruction ends the attempt. Steps, memory and call depth are limited. It runs inside the same sandbox as everything else.

Readable code is left as it is: Fabric API and Guava come out unchanged.

## Data

`unrat.db` (SQLite) holds history, reviews, notes, bookmarks, settings, recovered source and the recovery record. Recovered source is keyed by archive hash and engine version, so a new engine version does not reuse old results. A quota limits private copies and recovered source.

Quarantined files are stored scrambled, so that neither Java nor Windows can load them. Restoring checks the original hash.

## Later additions

Analysis, storage and presentation are separate, so batch investigations or report branding could be added without changing the engine. Version 0.2.0 has no accounts, payments or locked features.
