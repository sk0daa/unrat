//! Matching an archive against a source project that the user trusts. Files are only ever read as text.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use super::{blocking, tidy, AppState};
use crate::models::{Error, Result};

const MAX_FILES: usize = 60_000;
const MAX_DEPTH: usize = 32;
const MAX_SOURCE: u64 = 4 << 20;
/// Build output and tooling, which never hold the project's own source.
const SKIPPED: [&str; 5] = ["build", "out", "target", "node_modules", "run"];

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Matched {
    class_id: String,
    name: String,
    /// Path inside the project folder.
    path: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Missing {
    class_id: String,
    name: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectMatch {
    pub folder: PathBuf,
    /// Source files found in the folder.
    pub files: usize,
    /// The folder held more files than the limit, so classes may be listed as missing wrongly.
    pub truncated: bool,
    pub matched: Vec<Matched>,
    pub missing: Vec<Missing>,
}

/// Lists Java and Kotlin files by file name. Links are not followed.
fn sources(root: &Path) -> Result<(HashMap<String, Vec<PathBuf>>, usize, bool)> {
    let mut found: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut count = 0;
    let mut pending = vec![(root.to_path_buf(), 0)];
    std::fs::read_dir(root)?;
    while let Some((folder, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                if depth < MAX_DEPTH && !name.starts_with('.') && !SKIPPED.contains(&name.as_str())
                {
                    pending.push((entry.path(), depth + 1));
                }
            } else if kind.is_file() && (name.ends_with(".java") || name.ends_with(".kt")) {
                if count == MAX_FILES {
                    return Ok((found, count, true));
                }
                count += 1;
                found.entry(name).or_default().push(entry.path());
            }
        }
    }
    Ok((found, count, false))
}

fn compare(root: &Path, summary: &Value) -> Result<ProjectMatch> {
    let (found, files, truncated) = sources(root)?;
    let mut matched = Vec::new();
    let mut missing = Vec::new();
    for class in summary["classes"].as_array().into_iter().flatten() {
        let (Some(id), Some(name)) = (class["id"].as_str(), class["name"].as_str()) else {
            continue;
        };
        // Inner classes share a file with their parent, and bundled libraries have their own projects.
        if name.contains('$') || id.contains("!/") {
            continue;
        }
        let simple = name.rsplit('/').next().unwrap_or(name);
        let path = ["java", "kt"].iter().find_map(|extension| {
            let wanted: PathBuf = format!("{name}.{extension}").split('/').collect();
            found
                .get(&format!("{simple}.{extension}"))?
                .iter()
                .find(|p| p.ends_with(&wanted))
        });
        let (class_id, name) = (id.to_owned(), name.to_owned());
        match path {
            Some(p) => matched.push(Matched {
                class_id,
                name,
                path: p
                    .strip_prefix(root)
                    .unwrap_or(p)
                    .to_string_lossy()
                    .into_owned(),
            }),
            None => missing.push(Missing { class_id, name }),
        }
    }
    Ok(ProjectMatch {
        folder: root.to_path_buf(),
        files,
        truncated,
        matched,
        missing,
    })
}

/// Finds the source file for each class of an open archive.
#[tauri::command]
pub async fn match_project(
    state: AppState<'_>,
    session: String,
    folder: PathBuf,
) -> Result<ProjectMatch> {
    blocking(&state, move |app| {
        let result = compare(&tidy(&folder), &*app.summary(&session)?)?;
        app.projects.lock().unwrap().insert(session, result.clone());
        Ok(result)
    })
    .await
}

/// Reads one matched source file. Only files found by `match_project` can be read.
#[tauri::command]
pub async fn project_source(state: AppState<'_>, session: String, class: String) -> Result<String> {
    blocking(&state, move |app| {
        let path = {
            let projects = app.projects.lock().unwrap();
            let project = projects.get(&session);
            project.and_then(|p| {
                let file = p.matched.iter().find(|m| m.class_id == class)?;
                Some(p.folder.join(&file.path))
            })
        }
        .ok_or_else(|| Error::new("request", "Choose the project folder again."))?;
        read(&path)
    })
    .await
}

fn read(path: &Path) -> Result<String> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SOURCE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SOURCE {
        return Err(Error::new(
            "limit",
            "This source file is too large to show.",
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_classes_by_package_and_ignores_build_output() {
        let dir = tempfile::tempdir().unwrap();
        let write = |path: &str| {
            let file = dir.path().join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "class X {}").unwrap();
        };
        write("src/main/java/a/b/Known.java");
        write("src/main/kotlin/a/b/Other.kt");
        write("src/main/java/wrong/Moved.java");
        write("build/generated/a/b/Injected.java");
        let summary = json!({"classes": [
            {"id": "a/b/Known.class", "name": "a/b/Known"},
            {"id": "a/b/Known$Inner.class", "name": "a/b/Known$Inner"},
            {"id": "a/b/Other.class", "name": "a/b/Other"},
            {"id": "a/b/Moved.class", "name": "a/b/Moved"},
            {"id": "a/b/Injected.class", "name": "a/b/Injected"},
            {"id": "lib.jar!/c/Lib.class", "name": "c/Lib"},
        ]});
        let m = compare(dir.path(), &summary).unwrap();
        let names = |v: Vec<&String>| {
            v.into_iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            names(m.matched.iter().map(|x| &x.name).collect()),
            "a/b/Known a/b/Other"
        );
        assert_eq!(
            names(m.missing.iter().map(|x| &x.name).collect()),
            "a/b/Moved a/b/Injected"
        );
        assert_eq!((m.files, m.truncated), (3, false));
        assert_eq!(
            read(&dir.path().join(&m.matched[0].path)).unwrap(),
            "class X {}"
        );
    }
}
