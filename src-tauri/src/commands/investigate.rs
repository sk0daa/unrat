//! Opening archives and querying them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use std::sync::Arc;

use super::{blocking, tidy, App, AppState, ENGINE_VERSION};
use crate::archive::{hash_file, import, Imported};
use crate::models::{now, Error, Result};
use crate::sidecar::Sample;
use crate::storage::{Bookmark, Investigation, Note, Review, SourceMatch};

const QUERY: Duration = Duration::from_secs(120);

/// Read-only engine methods the interface may call directly.
const QUERIES: [&str; 7] = [
    "class",
    "bytecode",
    "resource",
    "strings",
    "search",
    "references",
    "graph",
];

fn analyse(app: &App, id: u64, imported: Imported, path: String) -> Result<Value> {
    let limits = app.limits()?;
    let sample = Sample {
        path: imported.sample,
        name: imported.name.clone(),
        limits: limits.engine,
    };
    let mut summary = app
        .engine
        .open(id, &imported.sha256, sample, limits.timeout)?;
    if summary["sha256"] != imported.sha256.as_str() {
        app.engine.close(&imported.sha256);
        return Err(Error::new(
            "verify",
            "The analysed copy does not match the imported file.",
        ));
    }
    let first = &summary["metadata"]["mods"][0];
    app.store.record(&Investigation {
        sha256: imported.sha256.clone(),
        file_name: imported.name,
        path: path.clone(),
        size: imported.size as i64,
        first_opened: String::new(),
        last_opened: now(),
        priority: summary["priority"].as_str().unwrap_or("low").into(),
        complete: summary["complete"].as_bool().unwrap_or(false),
        overview: json!({"mod": first["name"], "version": first["version"], "loaders": summary["metadata"]["loaders"], "severities": summary["severities"]}),
        reviewed: 0,
    })?;
    summary["path"] = path.into();
    app.summaries
        .lock()
        .unwrap()
        .insert(imported.sha256, Arc::new(summary.clone()));
    app.trim()?;
    Ok(summary)
}

#[tauri::command]
pub async fn open_archive(state: AppState<'_>, id: u64, path: PathBuf) -> Result<Value> {
    blocking(&state, move |app| {
        let path = tidy(&path);
        let imported = import(&path, &app.samples, app.limits()?.archive)?;
        analyse(app, id, imported, path.to_string_lossy().into_owned())
    })
    .await
}

/// Opens a file from history: the original when unchanged, otherwise the private copy.
#[tauri::command]
pub async fn reopen(state: AppState<'_>, id: u64, sha256: String) -> Result<Value> {
    blocking(&state, move |app| {
        let known = app.store.history()?.into_iter().find(|i| i.sha256 == sha256).ok_or_else(|| Error::new("request", "This investigation is not in the history"))?;
        let original = Path::new(&known.path);
        let sample = app.samples.join(format!("{sha256}.sample"));
        let imported = if sample.is_file() && hash_file(&sample)?.0 == sha256 {
            Imported { sha256, size: known.size as u64, sample, name: known.file_name }
        } else if original.is_file() && hash_file(original)?.0 == sha256 {
            import(original, &app.samples, app.limits()?.archive)?
        } else {
            return Err(Error::new("missing", "The original file changed or moved and its private copy was cleared. Open the file again from its new location."));
        };
        analyse(app, id, imported, known.path)
    })
    .await
}

#[tauri::command]
pub async fn close_investigation(state: AppState<'_>, session: String) -> Result<()> {
    blocking(&state, move |app| {
        app.summaries.lock().unwrap().remove(&session);
        app.comparisons.lock().unwrap().remove(&session);
        app.projects.lock().unwrap().remove(&session);
        app.engine.close(&session);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn engine_query(
    state: AppState<'_>,
    session: String,
    method: String,
    mut params: Value,
) -> Result<Value> {
    if !QUERIES.contains(&method.as_str()) || !params.is_object() {
        return Err(Error::new("request", "Unknown query"));
    }
    params["session"] = session.into();
    blocking(&state, move |app| {
        app.engine
            .query(app.engine.reserve_id(), &method, &params, QUERY)
    })
    .await
}

#[tauri::command]
pub async fn compare(
    state: AppState<'_>,
    session: String,
    reference: String,
    basis: String,
) -> Result<Value> {
    if basis.trim().is_empty() {
        return Err(Error::new(
            "request",
            "State why the reference file is trusted.",
        ));
    }
    blocking(&state, move |app| {
        let params = json!({"session": session, "reference": reference});
        let mut result = app.engine.query(
            app.engine.reserve_id(),
            "compare",
            &params,
            Duration::from_secs(300),
        )?;
        result["trustBasis"] = basis.into();
        app.comparisons
            .lock()
            .unwrap()
            .insert(session, Arc::new(result.clone()));
        Ok(result)
    })
    .await
}

pub(super) fn source(app: &App, session: &str, class: &str) -> Result<Value> {
    if let Some(cached) = app.store.source(session, ENGINE_VERSION, class)? {
        return Ok(cached);
    }
    let params = json!({"session": session, "class": class});
    let payload = app.engine.query(
        app.engine.reserve_id(),
        "source",
        &params,
        Duration::from_secs(330),
    )?;
    app.store
        .put_source(session, ENGINE_VERSION, class, &payload)?;
    Ok(payload)
}

#[tauri::command]
pub async fn get_source(state: AppState<'_>, session: String, class: String) -> Result<Value> {
    blocking(&state, move |app| source(app, &session, &class)).await
}

/// Recovers every class that is not stored yet. `own_only` passes over bundled libraries and `cleaned`
/// holds classes whose cleaned-up source makes this one unnecessary.
pub(super) fn decompile_all(
    app: &App,
    id: u64,
    session: &str,
    own_only: bool,
    cleaned: &Cleaned,
) -> Result<Value> {
    app.engine
        .persist(id, "decompileAll", Duration::from_secs(3600), || {
            let mut skip = app.store.cached_sources(session, ENGINE_VERSION)?;
            if own_only {
                let done = cleaned.units.iter().filter(|(_, (_, text))| text.is_some());
                skip.extend(done.map(|(class, _)| class.clone()));
            }
            Ok(json!({"session": session, "skip": skip, "ownOnly": own_only}))
        })
}

/// Source after undoing obfuscation. Only classes that this changes are listed.
#[derive(Default)]
pub(super) struct Cleaned {
    /// Class id to the path of its new name and its source, if that could be recovered.
    pub units: HashMap<String, (String, Option<String>)>,
    /// New names with the original ones, as text.
    pub names: String,
    pub summary: Value,
}

pub(super) fn clean(
    app: &App,
    id: u64,
    session: &str,
    classes: Option<&[String]>,
    own_only: bool,
) -> Result<Cleaned> {
    let reply = app
        .engine
        .persist(id, "clean", Duration::from_secs(3600), || {
            // The new names have to come from one run, so this starts over.
            app.cleaned.lock().unwrap().insert(id, Vec::new());
            Ok(json!({"session": session, "classes": classes, "ownOnly": own_only}))
        });
    let units = app.cleaned.lock().unwrap().remove(&id).unwrap_or_default();
    let mut reply = reply?;
    if reply["cancelled"] == true {
        return Err(Error::new("cancelled", "Cancelled"));
    }
    let text = |v: &mut Value| match v.take() {
        Value::String(s) => Some(s),
        _ => None,
    };
    Ok(Cleaned {
        units: units
            .into_iter()
            .filter_map(|mut u| {
                Some((
                    text(&mut u["class"])?,
                    (text(&mut u["path"])?, text(&mut u["text"])),
                ))
            })
            .collect(),
        names: text(&mut reply["names"]).unwrap_or_default(),
        summary: reply["summary"].take(),
    })
}

/// Recovers every class in the background so that source search covers the whole archive.
#[tauri::command]
pub async fn recover_all_sources(state: AppState<'_>, id: u64, session: String) -> Result<Value> {
    blocking(&state, move |app| {
        decompile_all(app, id, &session, false, &Cleaned::default())
    })
    .await
}

#[derive(serde::Serialize)]
pub struct SourceSearch {
    items: Vec<SourceMatch>,
    /// Number of files the search covered.
    searched: usize,
}

#[tauri::command]
pub async fn search_source(
    state: AppState<'_>,
    session: String,
    query: String,
    match_case: bool,
) -> Result<SourceSearch> {
    blocking(&state, move |app| {
        Ok(SourceSearch {
            items: app
                .store
                .search_sources(&session, ENGINE_VERSION, &query, match_case, 1000)?,
            searched: app
                .store
                .cached_sources(&session, ENGINE_VERSION)?
                .iter()
                .filter(|c| !c.contains('$'))
                .count(),
        })
    })
    .await
}

#[derive(serde::Serialize)]
pub struct Annotations {
    reviews: Vec<Review>,
    bookmarks: Vec<Bookmark>,
    notes: Vec<Note>,
}

fn annotations(app: &App, sha: &str) -> Result<Annotations> {
    Ok(Annotations {
        reviews: app.store.reviews(sha)?,
        bookmarks: app.store.bookmarks(sha)?,
        notes: app.store.notes(sha)?,
    })
}

#[tauri::command]
pub async fn get_annotations(state: AppState<'_>, session: String) -> Result<Annotations> {
    blocking(&state, move |app| annotations(app, &session)).await
}

#[tauri::command]
pub async fn set_review(
    state: AppState<'_>,
    session: String,
    finding: String,
    review: String,
    note: String,
) -> Result<Annotations> {
    blocking(&state, move |app| {
        app.store.set_review(&session, &finding, &review, &note)?;
        annotations(app, &session)
    })
    .await
}

#[tauri::command]
pub async fn toggle_bookmark(
    state: AppState<'_>,
    session: String,
    target: String,
    member: Option<String>,
    label: String,
) -> Result<Annotations> {
    blocking(&state, move |app| {
        app.store
            .toggle_bookmark(&session, &target, member.as_deref(), &label)?;
        annotations(app, &session)
    })
    .await
}

#[tauri::command]
pub async fn set_note(
    state: AppState<'_>,
    session: String,
    target: String,
    body: String,
) -> Result<Annotations> {
    blocking(&state, move |app| {
        app.store.set_note(&session, &target, &body)?;
        annotations(app, &session)
    })
    .await
}

#[tauri::command]
pub async fn history(state: AppState<'_>) -> Result<Vec<Investigation>> {
    blocking(&state, |app| app.store.history()).await
}

#[tauri::command]
pub async fn forget_history(state: AppState<'_>, sha256: Option<String>) -> Result<()> {
    blocking(&state, move |app| {
        app.store.forget(sha256.as_deref())?;
        match &sha256 {
            Some(sha) if !app.engine.is_open(sha) => {
                let _ = std::fs::remove_file(app.samples.join(format!("{sha}.sample")));
            }
            None => {
                crate::archive::trim_samples(&app.samples, 0, |s| app.engine.is_open(s))?;
            }
            _ => {}
        }
        Ok(())
    })
    .await
}
