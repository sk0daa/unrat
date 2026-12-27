//! File dialogs, source export, folder scans and storage housekeeping.

use std::collections::{HashMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};
use zip::write::{SimpleFileOptions, ZipWriter};

use super::investigate::{self, Cleaned};
use super::{blocking, tidy, AppState};
use crate::archive::{hash_file, import, safe_relative};
use crate::dialogs::{pick, Kind};
use crate::models::{Error, Result};
use crate::sidecar::Sample;

/// Opens a system dialog. `save` suggests a name for a new ZIP file. Returns null when the user cancels.
#[tauri::command]
pub async fn pick_path(
    app: AppHandle,
    folder: bool,
    save: Option<String>,
    title: String,
) -> Result<Option<String>> {
    let picked = tauri::async_runtime::spawn_blocking(move || {
        let kind = if let Some(name) = &save {
            Kind::Save {
                name,
                extension: "zip",
            }
        } else if folder {
            Kind::Folder
        } else {
            Kind::Open(&[
                (
                    "Java, Windows and Android files",
                    "*.jar;*.zip;*.class;*.litemod;*.disabled;*.exe;*.dll;*.scr;*.apk;*.xapk;*.apks;*.apkm;*.obb;*.dex;*.so;*.asar",
                ),
                ("All files", "*.*"),
            ])
        };
        pick(&app, &title, kind)
    })
    .await
    .map_err(|_| Error::new("internal", "The file dialog failed"))??;
    Ok(picked.map(|p| p.to_string_lossy().into_owned()))
}

#[derive(Serialize)]
pub struct Hashed {
    sha256: String,
    size: u64,
}

#[tauri::command]
pub async fn hash_path(state: AppState<'_>, path: PathBuf) -> Result<Hashed> {
    blocking(&state, move |_| {
        hash_file(&path).map(|(sha256, size)| Hashed { sha256, size })
    })
    .await
}

#[derive(Serialize)]
pub struct Scan {
    files: Vec<ScannedFile>,
    /// Number of mod files in the folder. Larger than `files` when the scan was cancelled.
    total: usize,
}

/// Folder of the default launcher, when it exists.
#[tauri::command]
pub fn default_mods_folder() -> Option<String> {
    let mods = PathBuf::from(std::env::var_os("APPDATA")?)
        .join(".minecraft")
        .join("mods");
    mods.is_dir().then(|| mods.to_string_lossy().into_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedFile {
    path: String,
    name: String,
    size: u64,
    sha256: Option<String>,
    /// Paths of files in this folder with the same content or the same mod id.
    same_content: Vec<String>,
    same_mod: Vec<String>,
    previously_quarantined: bool,
    result: Option<Value>,
    error: Option<String>,
}

fn is_mod_file(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".jar") || n.ends_with(".jar.disabled") || n.ends_with(".litemod")
}

#[tauri::command]
pub async fn scan_folder(
    handle: AppHandle,
    state: AppState<'_>,
    id: u64,
    folder: PathBuf,
) -> Result<Scan> {
    blocking(&state, move |app| {
        let stop = Arc::new(AtomicBool::new(false));
        app.scans.lock().unwrap().insert(id, stop.clone());
        let limits = app.limits()?;
        let folder = tidy(&folder);
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&folder)?
            .flatten()
            .filter(|e| {
                e.file_type().is_ok_and(|t| t.is_file())
                    && is_mod_file(&e.file_name().to_string_lossy())
            })
            .map(|e| e.path())
            .collect();
        paths.sort();
        // Originals kept after a replacement are also held, but nobody judged those harmful.
        let known: HashSet<String> = app
            .vault()
            .operations()?
            .into_iter()
            .filter(|o| o.kind == "quarantine")
            .map(|o| o.sha256)
            .collect();
        let remembered: HashSet<String> =
            app.store.history()?.into_iter().map(|i| i.sha256).collect();
        let total = paths.len();
        let mut out = Vec::with_capacity(total);
        let mut seen: HashMap<String, Value> = HashMap::new();
        for (done, path) in paths.into_iter().enumerate() {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let _ = handle.emit(
                "progress",
                json!({"request": id, "stage": "scanning", "done": done, "total": total}),
            );
            let mut file = ScannedFile {
                name: path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                path: path.to_string_lossy().into_owned(),
                size: 0,
                sha256: None,
                same_content: vec![],
                same_mod: vec![],
                previously_quarantined: false,
                result: None,
                error: None,
            };
            match import(&path, &app.samples, limits.archive) {
                Ok(i) => {
                    file.size = i.size;
                    file.previously_quarantined = known.contains(&i.sha256);
                    let result = match seen.get(&i.sha256) {
                        Some(v) => Ok(v.clone()),
                        None => {
                            let sample = Sample {
                                path: i.sample.clone(),
                                name: i.name,
                                limits: limits.engine.clone(),
                            };
                            app.engine
                                .inspect(app.engine.reserve_id(), &sample, limits.timeout)
                        }
                    };
                    match result {
                        Ok(v) => {
                            seen.insert(i.sha256.clone(), v.clone());
                            file.result = Some(v);
                        }
                        Err(e) => file.error = Some(e.message),
                    }
                    // Scan copies are temporary unless an investigation uses the same file.
                    if !app.engine.is_open(&i.sha256) && !remembered.contains(&i.sha256) {
                        let _ = std::fs::remove_file(&i.sample);
                    }
                    file.sha256 = Some(i.sha256);
                }
                Err(e) => file.error = Some(e.message),
            }
            out.push(file);
        }
        app.scans.lock().unwrap().remove(&id);
        link_duplicates(&mut out);
        Ok(Scan { files: out, total })
    })
    .await
}

fn link_duplicates(files: &mut [ScannedFile]) {
    let mod_id = |f: &ScannedFile| {
        f.result
            .as_ref()
            .and_then(|r| r["metadata"]["mods"][0]["id"].as_str().map(str::to_owned))
    };
    let keys: Vec<_> = files
        .iter()
        .map(|f| (f.path.clone(), f.sha256.clone(), mod_id(f)))
        .collect();
    for f in files.iter_mut() {
        let own = mod_id(f);
        for (path, sha, id) in &keys {
            if *path == f.path {
                continue;
            }
            if sha.is_some() && *sha == f.sha256 {
                f.same_content.push(path.clone());
            } else if id.is_some() && *id == own {
                f.same_mod.push(path.clone());
            }
        }
    }
}

#[derive(Serialize)]
pub struct Exported {
    path: String,
    written: usize,
    failed: usize,
    /// Classes that the clean-up changed.
    cleaned: usize,
}

/// Picks a relative path for a class. Windows ignores case, so "a" and "A" must not share a name.
fn source_path(class: &str, extension: &str, used: &mut HashSet<String>) -> PathBuf {
    let path = safe_relative(class.trim_end_matches(".class"));
    let stem = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut name = format!("{stem}.{extension}");
    for n in 2.. {
        let candidate = path.with_file_name(&name);
        if used.insert(candidate.to_string_lossy().to_lowercase()) {
            return candidate;
        }
        name = format!("{stem}~{n}.{extension}");
    }
    unreachable!("every number is tried")
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Folder,
    Zip,
    Compact,
}

/// Where exported files go.
enum Output {
    Folder(PathBuf),
    Zip(Box<ZipWriter<BufWriter<tempfile::NamedTempFile>>>, PathBuf),
}

impl Output {
    fn zip(target: PathBuf) -> Result<Self> {
        let parent = target
            .parent()
            .ok_or_else(|| Error::new("io", "Choose another place for the ZIP file."))?;
        // Built under a temporary name, so that a stopped export never leaves half a ZIP behind.
        let file = tempfile::Builder::new()
            .prefix(".unrat-")
            .suffix(".part")
            .tempfile_in(parent)?;
        Ok(Self::Zip(
            Box::new(ZipWriter::new(BufWriter::new(file))),
            target,
        ))
    }

    fn write(&mut self, path: &Path, text: &str) -> Result<()> {
        match self {
            Self::Folder(base) => {
                let target = base.join(path);
                std::fs::create_dir_all(target.parent().unwrap_or(base))?;
                std::fs::write(target, text)?;
            }
            Self::Zip(zip, _) => {
                let name = path.to_string_lossy().replace('\\', "/");
                zip.start_file(name, SimpleFileOptions::default())
                    .map_err(zip_error)?;
                zip.write_all(text.as_bytes())?;
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<PathBuf> {
        match self {
            Self::Folder(base) => Ok(base),
            Self::Zip(zip, target) => {
                let file = zip
                    .finish()
                    .map_err(zip_error)?
                    .into_inner()
                    .map_err(|e| Error::from(e.into_error()))?;
                file.persist(&target).map_err(|e| Error::from(e.error))?;
                Ok(target)
            }
        }
    }
}

fn zip_error(e: zip::result::ZipError) -> Error {
    Error::new("io", format!("The ZIP file could not be written: {e}"))
}

/// Writes recovered source as text, into a new folder inside `target` or as the ZIP file `target`.
/// `classes` of null means all. A compact export leaves out libraries
/// and the copy from before the clean-up.
#[tauri::command]
pub async fn export_sources(
    state: AppState<'_>,
    id: u64,
    session: String,
    classes: Option<Vec<String>>,
    target: PathBuf,
    format: Format,
    authorised: bool,
) -> Result<Exported> {
    if !authorised {
        return Err(Error::new(
            "request",
            "Confirm that you own this project or may inspect it.",
        ));
    }
    blocking(&state, move |app| {
        let summary = app.summary(&session)?;
        let target = tidy(&target);
        if summary["path"]
            .as_str()
            .is_some_and(|p| p.eq_ignore_ascii_case(&target.to_string_lossy()))
        {
            return Err(Error::new(
                "request",
                "That is the file you are inspecting. Choose another name.",
            ));
        }
        let zip = format != Format::Folder;
        let compact = format == Format::Compact && classes.is_none();
        let mut problem = None;
        let mut undo = || {
            investigate::clean(app, id, &session, classes.as_deref(), compact).or_else(|e| {
                if e.code == "cancelled" {
                    return Err(e);
                }
                // The source as recovered is still worth having.
                problem = Some(e.message);
                Ok(Cleaned::default())
            })
        };
        let mut clean = Cleaned::default();
        if compact {
            clean = undo()?;
        }
        let mut left = Value::Null;
        let ids: Vec<String> = match &classes {
            Some(c) => c.clone(),
            None => {
                let all = investigate::decompile_all(app, id, &session, compact, &clean)?;
                if all["cancelled"] == true {
                    return Err(Error::new("cancelled", "The export was cancelled."));
                }
                left = all["left"].clone();
                let units = all["units"].as_array().into_iter().flatten();
                units
                    .filter_map(|c| c.as_str().map(str::to_owned))
                    .collect()
            }
        };
        if zip && !compact {
            clean = undo()?;
        }
        let mut output = if zip {
            Output::zip(target)?
        } else {
            let stem = file_stem(&summary);
            let base = (0..1000)
                .map(|n| match n {
                    0 => target.join(format!("{stem}-recovered-source")),
                    _ => target.join(format!("{stem}-recovered-source-{n}")),
                })
                .find(|p| !p.exists())
                .ok_or_else(|| Error::new("io", "Choose another folder for the export."))?;
            std::fs::create_dir(&base)?;
            Output::Folder(base)
        };
        let extension = if zip { "" } else { ".txt" };
        let sharp: HashSet<&str> = summary["classes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["language"] == "dotnet" || c["language"] == "il2cpp")
            .filter_map(|c| c["id"].as_str())
            .collect();
        let both = !clean.units.is_empty();
        let mut plain = Tree::new(if both { "as-recovered" } else { "" }, extension);
        let mut cleaned = Tree::new(if compact { "" } else { "cleaned" }, extension);
        let mut written = 0;
        let mut failed = Vec::new();
        for class in ids {
            let language = if sharp.contains(class.as_str()) {
                "cs"
            } else {
                "java"
            };
            let better = clean.units.get(&class);
            let better = better.and_then(|(path, text)| Some((path.as_str(), text.as_deref()?)));
            let source = match better {
                Some(_) if compact => None,
                _ => investigate::source(app, &session, &class).ok(),
            };
            let text = source.as_ref().and_then(|s| s["text"].as_str());
            if let Some(text) = text.filter(|_| !compact || !both) {
                plain.write(&mut output, &class, language, text)?;
            }
            let best = better.or(text.map(|t| (class.as_str(), t)));
            match best {
                Some((path, text)) => {
                    if both {
                        cleaned.write(&mut output, path, language, text)?;
                    }
                    written += 1;
                }
                None => failed.push(class),
            }
        }
        if !clean.names.is_empty() {
            output.write(
                Path::new("names.txt"),
                &format!(
                    "New name = original name, for everything that the clean-up renamed.\n\n{}",
                    clean.names
                ),
            )?;
        }
        let about = About {
            session: &session,
            whole: classes.is_none(),
            zip,
            clean: &clean,
            problem: problem.as_deref(),
            failed: &failed,
            findings: &summary["findings"],
            compact,
            left: &left,
        };
        output.write(Path::new("README.txt"), &about.text())?;
        Ok(Exported {
            path: output.finish()?.to_string_lossy().into_owned(),
            written,
            failed: failed.len(),
            cleaned: clean.units.len(),
        })
    })
    .await
}

/// One folder of source inside an export.
struct Tree {
    folder: &'static str,
    extension: &'static str,
    used: HashSet<String>,
}

impl Tree {
    fn new(folder: &'static str, extension: &'static str) -> Self {
        let used = HashSet::from(["readme.txt".to_owned(), "names.txt".to_owned()]);
        Self {
            folder,
            extension,
            used,
        }
    }

    fn write(
        &mut self,
        output: &mut Output,
        class: &str,
        language: &str,
        text: &str,
    ) -> Result<()> {
        let path = source_path(
            class,
            &format!("{language}{}", self.extension),
            &mut self.used,
        );
        output.write(&Path::new(self.folder).join(path), text)
    }
}

/// The README of an export.
struct About<'a> {
    session: &'a str,
    whole: bool,
    zip: bool,
    clean: &'a Cleaned,
    problem: Option<&'a str>,
    failed: &'a [String],
    /// Findings on the archive itself, which source text cannot be checked for again.
    findings: &'a Value,
    compact: bool,
    /// Libraries that were left out, with their number of classes.
    left: &'a Value,
}

impl About<'_> {
    fn text(&self) -> String {
        let mut lines = vec![
            format!(
                "Reconstructed by UNRAT from compiled code ({}).",
                if self.whole { "the whole archive" } else { "selected classes" }
            ),
            format!("Source archive SHA-256: {}", self.session),
            "This is not the original source. Names, comments and structure can differ.".into(),
            "It can contain passwords, tokens or addresses that were in the archive. Check it before you share it.".into(),
        ];
        if !self.zip {
            lines.push("The files end in .txt so that no tool compiles them by accident.".into());
        } else if let Some(problem) = self.problem {
            lines.push(format!(
                "\nThe clean-up did not work, so this is the source as recovered: {problem}"
            ));
        } else if self.clean.units.is_empty() {
            lines.push("\nNo obfuscation was found that UNRAT can undo, so there is one copy of the source.".into());
        } else {
            lines.push(self.cleaning());
        }
        match self.left.as_object().filter(|l| !l.is_empty()) {
            Some(left) => lines.push(left_out(left)),
            None if self.compact => lines.push(
                "\nNo bundled libraries were left out: none could be recognised by name, or they have findings."
                    .into(),
            ),
            None => {}
        }
        lines.push(self.review());
        if !self.failed.is_empty() {
            lines.push(format!("\nNot recovered:\n{}", self.failed.join("\n")));
        }
        lines.push(String::new());
        lines.join("\n").replace('\n', "\r\n")
    }

    fn review(&self) -> String {
        let mut out = String::from(
            "\nFindings on the original archive:\n  \
             UNRAT checks compiled code, not source text. Opening this export shows no findings,\n  \
             which does not make the original safe.\n",
        );
        let rows = self.findings.as_array().map_or(&[][..], Vec::as_slice);
        for f in rows.iter().take(100) {
            let severity = f["severity"].as_str().unwrap_or("UNKNOWN");
            let title = f["title"].as_str().unwrap_or_default();
            let place = f["evidence"][0]["targetId"]
                .as_str()
                .and_then(|id| self.place(id));
            let place = place.map(|p| format!(" ({p})")).unwrap_or_default();
            out.push_str(&format!("  {severity}: {title}{place}\n"));
        }
        if rows.is_empty() {
            out.push_str("  None. That does not prove that the original is safe either.\n");
        } else if rows.len() > 100 {
            out.push_str(&format!("  And {} more.\n", rows.len() - 100));
        }
        out.trim_end().to_owned()
    }

    /// Where to find a class in this export.
    fn place(&self, id: &str) -> Option<String> {
        let mut unit = id.strip_suffix(".class")?;
        loop {
            if let Some((path, _)) = self.clean.units.get(&format!("{unit}.class")) {
                return Some(path.trim_end_matches(".class").to_owned());
            }
            match unit.rfind('$') {
                Some(at) => unit = &unit[..at],
                None => return Some(id.trim_end_matches(".class").to_owned()),
            }
        }
    }

    fn cleaning(&self) -> String {
        let mut out = String::from(if self.compact {
            "\nThis is the cleaned-up source, with the obfuscation undone where possible. To compare it with\n\
             the code before the clean-up, download the source again without leaving anything out.\n"
        } else {
            "\ncleaned/       Easier to read, with the obfuscation undone where possible. Start here.\n\
             as-recovered/  The same code before the clean-up. Trust this one when the two disagree.\n"
        });
        if !self.clean.names.is_empty() {
            out.push_str("names.txt      Every new name with the original one.\n");
        }
        out.push_str("\nUndone:\n");
        for (key, what) in [
            ("classes", "Classes and packages given readable names"),
            ("members", "Methods and fields given readable names"),
            ("strings", "Hidden texts decoded"),
            ("calls", "Hidden calls turned back into normal ones"),
            (
                "removed",
                "Decoder parts removed that nothing uses any more",
            ),
            ("numbers", "Hidden numbers worked out"),
            (
                "branches",
                "Fake conditions and unreachable pieces of code removed",
            ),
            ("traps", "Error handlers without a purpose removed"),
            ("flags", "Misleading markers removed"),
        ] {
            if let Some(n) = self.clean.summary[key].as_u64().filter(|n| *n > 0) {
                out.push_str(&format!("  {what}: {n}\n"));
            }
        }
        if let Some(n) = self.clean.summary["skipped"].as_u64().filter(|n| *n > 0) {
            out.push_str(&format!(
                "  Classes too unusual to clean, apart from names: {n}\n"
            ));
        }
        out.push_str(
            "\nLimits:\n  \
             Obfuscation deletes the original names. Unless the file still held one, a new name\n  \
             such as Class012 or method034 only says what something is, not what it was called.\n  \
             Texts were decoded by reading the instructions, without running any code from the\n  \
             archive. Texts hidden in ways that need the real program are left as they were.",
        );
        out
    }
}

fn left_out(left: &serde_json::Map<String, Value>) -> String {
    let mut out = String::from(
        "\nLeft out, because the names say that they are libraries:\n  \
         A name can lie, so every class with a finding is included, however low its rating. To see\n  \
         everything, download the source again without leaving anything out.\n",
    );
    for (name, classes) in left {
        out.push_str(&format!("  {name}: {classes} source files\n"));
    }
    out.trim_end().to_owned()
}

fn file_stem(summary: &Value) -> String {
    safe_relative(summary["fileName"].as_str().unwrap_or("archive"))
        .to_string_lossy()
        .replace('\\', "_")
}

#[derive(Serialize)]
pub struct Usage {
    samples: u64,
    sources: i64,
    quarantine: u64,
}

#[tauri::command]
pub async fn storage_usage(state: AppState<'_>) -> Result<Usage> {
    blocking(&state, |app| {
        let folder = |p: &PathBuf| {
            std::fs::read_dir(p)
                .map(|d| {
                    d.flatten()
                        .filter_map(|e| e.metadata().ok())
                        .map(|m| m.len())
                        .sum()
                })
                .unwrap_or(0)
        };
        Ok(Usage {
            samples: folder(&app.samples),
            sources: app.store.source_bytes()?,
            quarantine: folder(&app.vault),
        })
    })
    .await
}

/// Clears cached source and private copies. Quarantine and history stay.
#[tauri::command]
pub async fn clear_cache(state: AppState<'_>) -> Result<()> {
    blocking(&state, |app| {
        app.store.clear_sources()?;
        crate::archive::trim_samples(&app.samples, 0, |s| app.engine.is_open(s))?;
        Ok(())
    })
    .await
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn zip_holds_safe_unique_names_and_appears_only_when_finished() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out.zip");
        let mut used = HashSet::from(["readme.txt".to_owned()]);
        let mut out = Output::zip(target.clone()).unwrap();
        for (class, text) in [
            ("a/b/One.class", "one"),
            ("a/b/one.class", "two"),
            ("../../evil.class", "three"),
            ("lib.jar!/c/D.class", "four"),
        ] {
            out.write(&source_path(class, "java", &mut used), text)
                .unwrap();
        }
        assert!(!target.exists());
        out.finish().unwrap();
        let mut zip = zip::ZipArchive::new(std::fs::File::open(&target).unwrap()).unwrap();
        let mut found = Vec::new();
        for i in 0..zip.len() {
            let mut f = zip.by_index(i).unwrap();
            let mut text = String::new();
            std::io::Read::read_to_string(&mut f, &mut text).unwrap();
            found.push(format!("{}={text}", f.name().unwrap()));
        }
        assert_eq!(
            found,
            [
                "a/b/One.java=one",
                "a/b/one~2.java=two",
                "evil.java=three",
                "lib.jar/c/D.java=four"
            ]
        );
    }

    #[test]
    fn stopped_zip_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = Output::zip(dir.path().join("out.zip")).unwrap();
        out.write(Path::new("a.java"), "x").unwrap();
        drop(out);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn readme_reports_only_what_happened() {
        let clean = Cleaned {
            units: HashMap::from([("a.class".into(), ("Class001.class".into(), None))]),
            names: "Class001 = a".into(),
            summary: json!({"classes": 1, "members": 0, "strings": 3, "skipped": 0}),
        };
        let mut about = About {
            session: "abc",
            whole: true,
            zip: true,
            clean: &clean,
            problem: None,
            failed: &["b.class".into()],
            findings: &json!([{"severity": "HIGH", "title": "Starts a program", "evidence": [{"targetId": "a$1.class"}]}]),
            compact: false,
            left: &json!({"Gson": 12}),
        };
        let text = about.text();
        assert!(text.contains("Hidden texts decoded: 3\r\n"));
        assert!(text.contains("Gson: 12 source files"));
        assert!(text.contains("HIGH: Starts a program (Class001)\r\n"));
        assert!(text.contains("names.txt") && text.contains("Not recovered:\r\nb.class"));
        assert!(!text.contains("Methods and fields") && !text.contains("too unusual"));
        let nothing = Cleaned::default();
        about.clean = &nothing;
        assert!(about.text().contains("No obfuscation was found"));
        about.problem = Some("out of memory");
        assert!(about.text().contains("did not work") && !about.text().contains("cleaned/"));
    }
}
